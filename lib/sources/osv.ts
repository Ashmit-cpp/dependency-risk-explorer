import { z } from "zod";
import { packageVersionId } from "../dependency-risk/normalize";

const batchResponseSchema = z.object({
  results: z.array(z.object({
    vulns: z.array(z.object({ id: z.string(), modified: z.string().optional() })).optional(),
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

export type OsvVulnerability = z.infer<typeof vulnerabilitySchema>;
type PackageQuery = { name: string; version: string; packageId: string; pageToken?: string };

async function runBatch(queries: PackageQuery[]) {
  const response = await fetch("https://api.osv.dev/v1/querybatch", {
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
  if (!response.ok) throw new Error(`OSV querybatch returned ${response.status}.`);
  const parsed = batchResponseSchema.parse(await response.json());
  if (parsed.results.length !== queries.length) throw new Error("OSV returned an unexpected number of batch results.");
  return parsed.results;
}

export async function queryOsvForPackages(
  packages: Array<{ name: string; version: string }>,
  batchSize = 500,
): Promise<Map<string, Set<string>>> {
  const matches = new Map<string, Set<string>>();
  const initial: PackageQuery[] = packages.map((pkg) => ({
    ...pkg,
    packageId: packageVersionId(pkg.name, pkg.version),
  }));

  for (let start = 0; start < initial.length; start += batchSize) {
    let pending = initial.slice(start, start + batchSize);
    while (pending.length) {
      const results = await runBatch(pending);
      const next: PackageQuery[] = [];
      results.forEach((result, index) => {
        const query = pending[index];
        const ids = matches.get(query.packageId) ?? new Set<string>();
        for (const vulnerability of result.vulns ?? []) ids.add(vulnerability.id);
        if (ids.size) matches.set(query.packageId, ids);
        if (result.next_page_token) next.push({ ...query, pageToken: result.next_page_token });
      });
      pending = next;
    }
  }
  return matches;
}

export async function fetchVulnerability(id: string): Promise<OsvVulnerability> {
  const response = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
  if (!response.ok) throw new Error(`OSV returned ${response.status} for ${id}.`);
  return vulnerabilitySchema.parse(await response.json());
}

export async function fetchVulnerabilityDetails(ids: string[], concurrency = 10): Promise<OsvVulnerability[]> {
  const records: OsvVulnerability[] = [];
  for (let start = 0; start < ids.length; start += concurrency) {
    records.push(...await Promise.all(ids.slice(start, start + concurrency).map(fetchVulnerability)));
  }
  return records;
}
