import { NextResponse } from "next/server";
import { ZodError } from "zod";
import { DatabaseUnavailableError, safeDatabaseMessage } from "./cognodb/client";

export function apiError(error: unknown): NextResponse {
  if (error instanceof ZodError) {
    return NextResponse.json({ error: "The request parameters are invalid." }, { status: 400 });
  }
  return NextResponse.json(
    { error: safeDatabaseMessage(error) },
    { status: error instanceof DatabaseUnavailableError ? 503 : 500 },
  );
}
