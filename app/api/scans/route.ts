import { LockfileError } from "@/lib/lockfile/errors";
import { MAX_LOCKFILE_BYTES, processScan } from "@/lib/scan/process-scan";
import { DatabaseUnavailableError, GraphQueryError } from "@/lib/cognodb/client";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function safeError(error: unknown): { code: string; message: string } {
  if (error instanceof LockfileError) return { code: error.code, message: error.message };
  if (error instanceof DatabaseUnavailableError) return { code: "DATABASE_UNAVAILABLE", message: "CognoDB is unavailable. Check the server connection and try again." };
  if (error instanceof GraphQueryError) return { code: "DATABASE_QUERY_FAILED", message: "CognoDB could not complete the scan write. Please try again." };
  return { code: "SCAN_FAILED", message: "The dependency scan could not be completed. Please try again." };
}

export async function POST(request: Request) {
  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    async start(controller) {
      const send = (event: object) => controller.enqueue(encoder.encode(`${JSON.stringify(event)}\n`));
      try {
        send({ type: "stage", stage: "reading" });
        const form = await request.formData();
        const file = form.get("lockfile");
        const pasted = form.get("lockfileJson");
        const hasFile = file instanceof File && file.size > 0;
        const hasPaste = typeof pasted === "string" && pasted.trim().length > 0;
        if (hasFile === hasPaste) throw new LockfileError("INVALID_FILE", "Provide either one package-lock.json file or pasted JSON.");
        if (hasFile && file.name !== "package-lock.json") throw new LockfileError("INVALID_FILE", "The uploaded file must be named package-lock.json.");
        if (hasFile && file.size > MAX_LOCKFILE_BYTES) throw new LockfileError("FILE_TOO_LARGE", "package-lock.json must be 10 MiB or smaller.");
        const json = hasFile ? await file.text() : pasted as string;
        const graph = await processScan(json, { onStage: (stage) => send({ type: "stage", stage }) });
        send({ type: "complete", scanId: graph.scan.id });
      } catch (error) {
        send({ type: "error", ...safeError(error) });
      } finally {
        controller.close();
      }
    },
  });
  return new Response(stream, {
    headers: { "content-type": "application/x-ndjson; charset=utf-8", "cache-control": "no-store" },
  });
}
