import neo4j, { type Driver, type ManagedTransaction, type QueryResult, type RecordShape } from "neo4j-driver";

type DriverCache = typeof globalThis & { __dependencyRiskDriver?: Driver };

const cache = globalThis as DriverCache;

export class DatabaseUnavailableError extends Error {
  constructor() {
    super("The graph database is unavailable.");
    this.name = "DatabaseUnavailableError";
  }
}

export class GraphQueryError extends Error {
  constructor() {
    super("The graph query could not be completed.");
    this.name = "GraphQueryError";
  }
}

function graphError(error: unknown): DatabaseUnavailableError | GraphQueryError {
  if (error instanceof DatabaseUnavailableError || error instanceof GraphQueryError) return error;
  const details = error && typeof error === "object"
    ? `${"code" in error ? String(error.code) : ""} ${"message" in error ? String(error.message) : ""}`
    : String(error);
  return /ServiceUnavailable|SessionExpired|ECONNRESET|ECONNREFUSED|Failed to connect|Connection acquisition timed out/i.test(details)
    ? new DatabaseUnavailableError()
    : new GraphQueryError();
}

function getDriver(): Driver {
  if (cache.__dependencyRiskDriver) return cache.__dependencyRiskDriver;

  const uri = process.env.COGNODB_URI;
  const username = process.env.COGNODB_USERNAME ?? "cognodb";
  const password = process.env.COGNODB_PASSWORD;

  if (!uri || !password) throw new DatabaseUnavailableError();

  cache.__dependencyRiskDriver = neo4j.driver(uri, neo4j.auth.basic(username, password), {
    connectionTimeout: 8_000,
    maxConnectionPoolSize: 20,
  });
  return cache.__dependencyRiskDriver;
}

export async function executeRead<T extends RecordShape = RecordShape>(
  cypher: string,
  parameters: Record<string, unknown> = {},
): Promise<QueryResult<T>> {
  const session = getDriver().session({ defaultAccessMode: neo4j.session.READ });
  try {
    return await session.executeRead(
      (transaction) => transaction.run<T>(cypher, parameters),
      { timeout: 10_000 },
    );
  } catch (error) {
    throw graphError(error);
  } finally {
    await session.close();
  }
}

export async function executeWrite(
  cypher: string,
  parameters: Record<string, unknown> = {},
): Promise<void> {
  const session = getDriver().session({ defaultAccessMode: neo4j.session.WRITE });
  try {
    await session.executeWrite((transaction) => transaction.run(cypher, parameters), { timeout: 30_000 });
  } catch (error) {
    throw graphError(error);
  } finally {
    await session.close();
  }
}

export async function executeWriteTransaction<T>(
  work: (transaction: ManagedTransaction) => Promise<T>,
): Promise<T> {
  const session = getDriver().session({ defaultAccessMode: neo4j.session.WRITE });
  try {
    return await session.executeWrite(work, { timeout: 30_000 });
  } catch (error) {
    throw graphError(error);
  } finally {
    await session.close();
  }
}

export function toNative(value: unknown): unknown {
  if (neo4j.isInt(value)) return value.inSafeRange() ? value.toNumber() : value.toString();
  if (Array.isArray(value)) return value.map(toNative);
  if (value && typeof value === "object") {
    if ("properties" in value && typeof value.properties === "object") {
      return toNative(value.properties);
    }
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, toNative(item)]));
  }
  return value;
}

export function safeDatabaseMessage(error: unknown): string {
  if (error instanceof DatabaseUnavailableError) {
    return "Dependency Risk could not reach CognoDB. Check the server credentials and try again.";
  }
  return "The dependency report query could not be completed. Try again or check the server logs.";
}

export async function closeDriver(): Promise<void> {
  if (!cache.__dependencyRiskDriver) return;
  await cache.__dependencyRiskDriver.close();
  delete cache.__dependencyRiskDriver;
}
