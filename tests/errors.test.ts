import assert from "node:assert/strict";
import test from "node:test";
import { DatabaseUnavailableError, GraphQueryError, safeDatabaseMessage } from "../lib/cognodb/client";

test("database failures are converted to a credential-free message", () => {
  const message = safeDatabaseMessage(new DatabaseUnavailableError());
  assert.match(message, /could not reach CognoDB/);
  assert.doesNotMatch(message, /bolt|password|URI/i);
});

test("query failures are distinct and sanitized", () => {
  const message = safeDatabaseMessage(new GraphQueryError());
  assert.match(message, /query could not be completed/);
  assert.doesNotMatch(message, /cypher|MATCH|password/i);
});
