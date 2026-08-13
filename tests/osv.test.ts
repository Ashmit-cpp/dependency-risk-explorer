import assert from "node:assert/strict";
import test from "node:test";
import { queryOsv } from "../lib/sources/osv";

test("deduplicates exact package/version queries and normalizes severity", async () => {
  const original = globalThis.fetch;
  const calls: Array<{ url: string; body?: string }> = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, body: init?.body as string | undefined });
    if (url.endsWith("querybatch")) return new Response(JSON.stringify({ results: [{ vulns: [{ id: "GHSA-test" }] }] }), { status: 200 });
    return new Response(JSON.stringify({ id: "GHSA-test", summary: "Example", database_specific: { severity: "HIGH" } }), { status: 200 });
  }) as typeof fetch;
  try {
    const result = await queryOsv([{ name: "a", version: "1.0.0" }, { name: "a", version: "1.0.0" }]);
    const batchBody = JSON.parse(calls.find((call) => call.url.endsWith("querybatch"))!.body!);
    assert.equal(batchBody.queries.length, 1);
    assert.equal(result.status, "complete");
    assert.equal(result.vulnerabilities[0].severity, "HIGH");
  } finally {
    globalThis.fetch = original;
  }
});

test("reports failed instead of claiming zero vulnerabilities when OSV is unavailable", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => new Response("unavailable", { status: 503 })) as typeof fetch;
  try {
    const result = await queryOsv([{ name: "a", version: "1.0.0" }]);
    assert.equal(result.status, "failed");
    assert.equal(result.vulnerabilities.length, 0);
  } finally {
    globalThis.fetch = original;
  }
});

test("distinguishes a successful empty OSV result from lookup failure", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => new Response(JSON.stringify({ results: [{}] }), { status: 200 })) as typeof fetch;
  try {
    const result = await queryOsv([{ name: "clean-package", version: "1.0.0" }]);
    assert.equal(result.status, "complete");
    assert.equal(result.vulnerabilities.length, 0);
  } finally {
    globalThis.fetch = original;
  }
});
