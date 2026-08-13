import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { apiError } from "@/lib/api";
import { getDependencyPath } from "@/lib/cognodb/queries";

const schema = z.object({
  rootPackageId: z.string().trim().min(1).max(220),
  targetPackageId: z.string().trim().min(1).max(220),
});

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  try {
    const input = schema.parse(Object.fromEntries(request.nextUrl.searchParams));
    return NextResponse.json(await getDependencyPath(input.rootPackageId, input.targetPackageId));
  } catch (error) {
    return apiError(error);
  }
}
