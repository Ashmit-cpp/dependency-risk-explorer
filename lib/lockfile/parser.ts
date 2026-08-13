import { z } from "zod";
import { LockfileError } from "./errors";
import type { ParsedLockfile } from "./types";

const dependencyMap = z.record(z.string(), z.string());
const packageEntry = z.object({
  name: z.string().min(1).optional(),
  version: z.string().min(1).optional(),
  resolved: z.string().min(1).optional(),
  link: z.boolean().optional(),
  dependencies: dependencyMap.optional(),
  devDependencies: dependencyMap.optional(),
  optionalDependencies: dependencyMap.optional(),
  peerDependencies: dependencyMap.optional(),
  peerDependenciesMeta: z.record(z.string(), z.object({ optional: z.boolean().optional() }).passthrough()).optional(),
}).passthrough();

const schema = z.object({
  name: z.string().min(1).optional(),
  lockfileVersion: z.number().int().optional(),
  packages: z.record(z.string(), packageEntry).optional(),
}).passthrough();

export function parsePackageLock(input: string): ParsedLockfile {
  let value: unknown;
  try {
    value = JSON.parse(input);
  } catch {
    throw new LockfileError("INVALID_JSON", "The file is not valid JSON.");
  }

  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new LockfileError("MALFORMED_LOCKFILE", "The package-lock.json structure is malformed.");
  if (parsed.data.lockfileVersion == null) {
    throw new LockfileError("MISSING_LOCKFILE_VERSION", "The lockfile is missing lockfileVersion.");
  }
  if (parsed.data.lockfileVersion !== 2 && parsed.data.lockfileVersion !== 3) {
    throw new LockfileError("UNSUPPORTED_LOCKFILE_VERSION", "Only npm package-lock versions 2 and 3 are supported.");
  }
  if (!parsed.data.packages || !parsed.data.packages[""]) {
    throw new LockfileError("MALFORMED_LOCKFILE", "The lockfile must include the root packages entry.");
  }
  if (Object.keys(parsed.data.packages).length < 2) {
    throw new LockfileError("NO_DEPENDENCIES", "The lockfile contains no installed dependencies.");
  }

  return {
    projectName: parsed.data.packages[""].name ?? parsed.data.name ?? "Uploaded npm project",
    lockfileVersion: parsed.data.lockfileVersion,
    packages: parsed.data.packages,
  };
}
