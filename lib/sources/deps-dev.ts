import { z } from "zod";

const versionKeySchema = z.object({
  system: z.literal("NPM"),
  name: z.string().min(1),
  version: z.string().min(1),
});

const graphSchema = z.object({
  nodes: z.array(z.object({
    versionKey: versionKeySchema,
    relation: z.enum(["SELF", "DIRECT", "INDIRECT"]).optional(),
    bundled: z.boolean().optional(),
    errors: z.array(z.string()).optional(),
  })),
  edges: z.array(z.object({
    fromNode: z.number().int().nonnegative(),
    toNode: z.number().int().nonnegative(),
    requirement: z.string().optional(),
  })),
  error: z.string().optional(),
});

export type DepsDevGraph = z.infer<typeof graphSchema>;

export async function fetchDependencyGraph(name: string, version: string): Promise<DepsDevGraph> {
  const packageSegment = encodeURIComponent(name);
  const versionSegment = encodeURIComponent(version);
  const response = await fetch(
    `https://api.deps.dev/v3/systems/npm/packages/${packageSegment}/versions/${versionSegment}:dependencies`,
  );
  if (!response.ok) throw new Error(`deps.dev returned ${response.status} for ${name}@${version}.`);
  const graph = graphSchema.parse(await response.json());
  if (graph.error) throw new Error(`deps.dev could not resolve ${name}@${version}: ${graph.error}`);
  return graph;
}
