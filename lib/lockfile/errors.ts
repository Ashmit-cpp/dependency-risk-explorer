export type LockfileErrorCode =
  | "INVALID_JSON"
  | "MISSING_LOCKFILE_VERSION"
  | "UNSUPPORTED_LOCKFILE_VERSION"
  | "MALFORMED_LOCKFILE"
  | "NO_DEPENDENCIES"
  | "DEPENDENCY_RESOLUTION_FAILED"
  | "FILE_TOO_LARGE"
  | "INVALID_FILE";

export class LockfileError extends Error {
  constructor(public readonly code: LockfileErrorCode, message: string) {
    super(message);
    this.name = "LockfileError";
  }
}
