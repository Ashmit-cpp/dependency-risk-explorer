import { z } from "zod";
import { deleteScan } from "@/lib/cognodb/writes";
import { apiError } from "@/lib/api";

const idSchema = z.string().min(1).max(100);

export const runtime = "nodejs";

export async function DELETE(_request: Request, context: RouteContext<"/api/scans/[scanId]">) {
  try {
    const { scanId } = await context.params;
    await deleteScan(idSchema.parse(scanId));
    return Response.json({ deleted: true });
  } catch (error) {
    return apiError(error);
  }
}
