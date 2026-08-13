# Dependency Risk

Dependency Risk turns an npm `package-lock.json` into an explainable dependency-risk report. A user supplies the exact installed tree; the application reconstructs npm's installed package relationships, checks exact versions against [OSV.dev](https://osv.dev), writes an isolated graph to CognoDB, and uses bounded graph traversals to explain where vulnerable packages came from.

## Live demo

[Open Dependency Risk](https://dependency-risk-explorer-six.vercel.app/)

## Why package-lock.json?

`package.json` describes direct dependency intent and version ranges. It does not tell us which versions npm actually installed, where duplicated versions live, or which packages were hoisted. npm lockfile versions 2 and 3 expose this information through the `packages` object, making instance-level analysis possible.

```text
package-lock.json
      ↓
parse + resolve installed paths
      ↓
cycle-safe BFS analysis in memory
      ↓
exact package/version checks in OSV
      ↓
write graph + calculated metadata to CognoDB
      ↓
indexed report lookups
```

The browser never connects to CognoDB. Upload processing, OSV requests, credentials, and graph writes remain on the Next.js server. Raw lockfiles are not stored.

## Graph model

```mermaid
graph LR
  S[ProjectScan] -->|HAS_PACKAGE| A[InstalledPackage]
  S -->|ROOT_DEPENDENCY| A
  A -->|DEPENDS_ON| B[InstalledPackage]
  B -->|DEPENDS_ON| C[InstalledPackage]
  A -.->|PATH_DEPENDS_ON| B
  B -.->|PATH_DEPENDS_ON| C
  C -->|AFFECTED_BY| V[Vulnerability]
```

- `ProjectScan` isolates each upload with an ID, timestamp, lockfile version, OSV lookup status, and analysis version.
- `InstalledPackage` represents one installed location. Its ID combines the scan ID and `packagePath`; two copies of the same name/version remain separate instances. Its minimum project depth is calculated during ingestion.
- `Vulnerability` stores OSV advisory fields. Advisory nodes may be shared, while all report queries enter through the selected scan.
- `DEPENDS_ON` preserves the complete graph and stores the declared requirement and dependency kind. `ROOT_DEPENDENCY` stores production, development, or optional classification plus calculated reachability, vulnerability, and maximum-depth metrics.
- `PATH_DEPENDS_ON` stores one deterministic shortest-parent edge per package. These edges form an acyclic explanation tree and are used only for a selected package's “Why is this package here?” path.

## Why a graph database?

Dependency provenance is fundamentally about connections: one installed package depends on another, the same package version can appear at multiple paths, and a vulnerability can be reachable through several direct dependencies. CognoDB represents those facts directly as typed relationships, so the application can return an ordered multi-hop answer to “Why is this package here?” without reconstructing a path from recursive joins.

A relational database could store the report aggregates, but recursive dependency-path queries and instance-level provenance would require recursive CTEs and more translation between the storage model and the domain. CognoDB keeps the normalized dependency graph natural to inspect while the upload-time analysis keeps routine report queries predictable. The complete graph remains available for deliberately bounded explanation traversals.

## Upload-time dependency analysis

After resolution, one queue processes `(direct root, installed package)` states. Each pair is visited at most once, so shared subgraphs contribute to every relevant direct dependency while cycles terminate without enumerating paths. Sorted roots and edges make tie-breaking deterministic.

The analysis calculates minimum project depth, one shortest parent, distinct reachability per direct dependency, transitive footprint, and maximum depth. OSV matches are then combined with those reachability sets to calculate vulnerable instances and unique vulnerabilities per direct dependency. The report reads these stored values; it never runs a variable-length traversal over the complete `DEPENDS_ON` graph.

## Lockfile parsing and npm resolution

The parser accepts npm lockfile versions 2 and 3 and treats `packages` as the source of installed locations. Each `node_modules/...` entry becomes one installed package instance. Workspace link entries use their resolved package metadata while retaining the installed link path.

For each declared dependency, the resolver checks:

1. the requesting package's own `node_modules` directory;
2. each ancestor package's `node_modules` directory;
3. the project root `node_modules` directory.

This models nested installs and hoisting without connecting packages merely because their names match. Required unresolved dependencies fail the scan; absent optional and peer dependencies are skipped. Root production, development, and optional dependencies come only from the root lockfile metadata.

## OSV enrichment

Installed instances are deduplicated by npm package name plus exact version before calling OSV's batch endpoint. Each advisory is fetched once and connected to every matching instance. Requests have timeouts, one retry, and bounded concurrency.

The scan records whether lookup was complete, partial, or failed. A failed lookup is never presented as “zero vulnerabilities.” Qualitative severity is shown only when OSV supplies a recognized value; otherwise the report says “Severity unavailable.”

## Interesting CognoDB queries

All request values are Cypher parameters, all traversals are scoped by `scanId`, and dependency traversals stop at 20 package levels. The application uses no APOC or Graph Data Science procedures.

### Explain an installed package

```cypher
MATCH path=(scan:ProjectScan {id: $scanId})-[:ROOT_DEPENDENCY]
  ->(direct:InstalledPackage)-[:PATH_DEPENDS_ON*0..19]
  ->(target:InstalledPackage {id: $targetPackageId, scanId: $scanId})
WITH path ORDER BY length(path) ASC LIMIT 1
RETURN nodes(path), relationships(path)
```

### Vulnerability exposure

```cypher
MATCH (scan:ProjectScan {id: $scanId})-[:HAS_PACKAGE]
  ->(package:InstalledPackage)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
RETURN package, vulnerability
```

### Direct dependency impact

```cypher
MATCH (:ProjectScan {id: $scanId})-[impact:ROOT_DEPENDENCY]->(direct:InstalledPackage)
RETURN direct,
  impact.transitivePackages,
  impact.vulnerablePackages,
  impact.uniqueVulnerabilities,
  impact.maxDepth
ORDER BY impact.vulnerablePackages DESC, impact.uniqueVulnerabilities DESC,
  impact.transitivePackages DESC
```

## Product routes

- `/` — upload, drag-and-drop, or paste a `package-lock.json`.
- `/scan/[scanId]` — scan summary, vulnerable packages, paths, direct-dependency impact, footprint, duplicates, and deletion.
- `/api/scans` — streamed server-side scan processing.
- `/api/scans/[scanId]/path` — validated, parameterized dependency-path lookup.
- `/api/scans/[scanId]` — scan deletion.

## Setup

Requirements: Node.js 20.9 or later and a CognoDB instance reachable over Bolt.

### Create a CognoDB Cloud instance

1. Create an account at [console.cognodb.com/signup](https://console.cognodb.com/signup).
2. Create a free `c0` instance and select a region near the application deployment.
3. Copy the generated `bolt+s://` connection URI and the password for the `cognodb` user. The generated password is displayed only once, so store it securely.
4. Add the connection values to `.env.local` for development and to the hosting provider's encrypted environment variables for deployment. Never commit the real values.

### Install and run

```bash
npm install
cp .env.example .env.local
```

Configure server-only credentials:

| Variable | Purpose |
| --- | --- |
| `COGNODB_URI` | CognoDB Bolt URI, normally beginning with `bolt+s://` |
| `COGNODB_USERNAME` | Database username; defaults to `cognodb` |
| `COGNODB_PASSWORD` | Database password |
| `NEXT_PUBLIC_SITE_URL` | Public deployment origin used for social preview metadata |

Seed the included npm v3 demo lockfile and start development:

```bash
npm run seed
npm run dev
```

The demo uses the real package chain `mkdirp@0.5.1 → minimist@0.0.8`, allowing OSV and multi-hop path verification. The fixture is generated representative lockfile data for packages published on the public npm registry; it contains no private project information.

Validation:

```bash
npm test
npm run verify
npm run lint
npm run build
```

Scans written before analysis version 2 are not served through legacy traversal queries. Backfill them idempotently from their stored package nodes and one-hop relationships:

```bash
npm run migrate:analysis
# or migrate selected scans
npm run migrate:analysis -- <scan-id> [scan-id...]
```

For deployment, use a Node.js-compatible host that allows outbound HTTPS access to OSV, outbound Bolt access to CognoDB, request streaming, and enough execution time for synchronous ingestion. Keep all CognoDB credentials in server environment variables.

The hosted deployment uses `NEXT_PUBLIC_SITE_URL=https://dependency-risk-explorer-six.vercel.app` for absolute social-preview metadata.

## Privacy and retention

The original uploaded JSON is discarded after processing. Scan metadata and the normalized graph remain until the user chooses **Delete scan**. A production deployment should periodically delete scans older than its documented retention period.

## Screenshots

| Upload a lockfile | Streamed scan progress |
| --- | --- |
| ![Dependency Risk upload screen](docs/screenshots/home.png) | ![Dependency Risk scan progress](docs/screenshots/processing.png) |

| Dependency-risk report | Multi-hop path explanation |
| --- | --- |
| ![Dependency Risk vulnerability report](docs/screenshots/vulnerabilities.png) | ![Dependency Risk package path explanation](docs/screenshots/explorer.png) |

## Trade-offs

- npm package-lock versions 2 and 3 only; no yarn, pnpm, Bun, or lockfile v1 support.
- OSV covers publicly known vulnerabilities and is not a guarantee that a package is safe.
- Ingestion is synchronous. Large enterprise lockfiles would benefit from a background job and durable progress state.
- Scans are point-in-time reports and are not continuously monitored.
- The only variable-length report traversal follows the derived acyclic `PATH_DEPENDS_ON` explanation edges and is bounded to 20 package levels.
- Production operation would add scheduled retention cleanup, observability, rate controls, and pagination as volume required.
