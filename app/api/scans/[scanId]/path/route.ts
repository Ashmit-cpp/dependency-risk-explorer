import { z } from "zod";
import { getDependencyPath } from "@/lib/cognodb/queries";
import { apiError } from "@/lib/api";

const querySchema = z.object({
  targetPackageId: z.string().min(1).max(1_000),
  vulnerabilityId: z.string().min(1).max(250).optional(),
});

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: Request, context: RouteContext<"/api/scans/[scanId]/path">) {
  try {
    const { scanId } = await context.params;
    const url = new URL(request.url);
    const query = querySchema.parse(Object.fromEntries(url.searchParams));
    return Response.json(await getDependencyPath(scanId, query.targetPackageId, query.vulnerabilityId));
  } catch (error) {
    return apiError(error);
  }
}
