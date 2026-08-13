import { z } from "zod";
import type { LookupStatus, Severity, Vulnerability } from "../cognodb/types";

const batchResponseSchema = z.object({
  results: z.array(z.object({
    vulns: z.array(z.object({ id: z.string().min(1) })).optional(),
    next_page_token: z.string().optional(),
  })),
});

const vulnerabilitySchema = z.object({
  id: z.string().min(1),
  summary: z.string().optional(),
  modified: z.string().optional(),
  published: z.string().optional(),
  database_specific: z.object({ severity: z.string().optional() }).passthrough().optional(),
}).passthrough();

type PackageKey = { name: string; version: string; key: string; pageToken?: string };
export interface OsvResult {
  matches: Map<string, Set<string>>;
  vulnerabilities: Vulnerability[];
  status: LookupStatus;
}

const qualitativeSeverities = new Set<Severity>(["LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"]);

function normalizeVulnerability(record: z.infer<typeof vulnerabilitySchema>): Vulnerability {
  const candidate = record.database_specific?.severity?.toUpperCase();
  const severity = candidate && qualitativeSeverities.has(candidate as Severity) ? candidate as Severity : undefined;
  return {
    id: record.id,
    summary: record.summary?.trim() ?? "",
    modified: record.modified ?? "",
    published: record.published ?? "",
    ...(severity ? { severity } : {}),
  };
}

async function fetchWithRetry(url: string, init?: RequestInit, timeoutMs = 15_000): Promise<Response> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, { ...init, signal: controller.signal });
      if (!response.ok) throw new Error(`OSV returned ${response.status}.`);
      return response;
    } catch (error) {
      lastError = error;
    } finally {
      clearTimeout(timeout);
    }
  }
  throw lastError;
}

async function runBatch(queries: PackageKey[]) {
  const response = await fetchWithRetry("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      queries: queries.map((query) => ({
        package: { ecosystem: "npm", name: query.name },
        version: query.version,
        ...(query.pageToken ? { page_token: query.pageToken } : {}),
      })),
    }),
  });
  const parsed = batchResponseSchema.parse(await response.json());
  if (parsed.results.length !== queries.length) throw new Error("OSV returned an incomplete batch.");
  return parsed.results;
}

async function fetchDetails(ids: string[], concurrency = 8) {
  const records = new Map<string, Vulnerability>();
  let failed = false;
  for (let start = 0; start < ids.length; start += concurrency) {
    const results = await Promise.allSettled(ids.slice(start, start + concurrency).map(async (id) => {
      const response = await fetchWithRetry(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
      return normalizeVulnerability(vulnerabilitySchema.parse(await response.json()));
    }));
    results.forEach((result, index) => {
      const id = ids[start + index];
      if (result.status === "fulfilled") records.set(id, result.value);
      else {
        failed = true;
        records.set(id, { id, summary: "", modified: "", published: "" });
      }
    });
  }
  return { records: [...records.values()], failed };
}

export async function queryOsv(
  packages: Array<{ name: string; version: string }>,
  batchSize = 500,
): Promise<OsvResult> {
  const unique = new Map<string, PackageKey>();
  for (const pkg of packages) {
    const key = `${pkg.name}\u0000${pkg.version}`;
    unique.set(key, { ...pkg, key });
  }

  const matches = new Map<string, Set<string>>();
  let successfulBatches = 0;
  let failedBatches = 0;
  const all = [...unique.values()];
  for (let start = 0; start < all.length; start += batchSize) {
    let pending = all.slice(start, start + batchSize);
    while (pending.length) {
      try {
        const results = await runBatch(pending);
        successfulBatches += 1;
        const next: PackageKey[] = [];
        results.forEach((result, index) => {
          const query = pending[index];
          const ids = matches.get(query.key) ?? new Set<string>();
          for (const vulnerability of result.vulns ?? []) ids.add(vulnerability.id);
          matches.set(query.key, ids);
          if (result.next_page_token) next.push({ ...query, pageToken: result.next_page_token });
        });
        pending = next;
      } catch {
        failedBatches += 1;
        break;
      }
    }
  }

  if (!successfulBatches) return { matches, vulnerabilities: [], status: "failed" };
  const ids = [...new Set([...matches.values()].flatMap((items) => [...items]))].sort();
  const details = await fetchDetails(ids);
  return {
    matches,
    vulnerabilities: details.records,
    status: failedBatches || details.failed ? "partial" : "complete",
  };
}
