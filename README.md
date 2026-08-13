# Dependency Risk Explorer

Dependency Risk Explorer imports real resolved npm dependency graphs from [deps.dev](https://deps.dev), augments exact package versions with known vulnerabilities from [OSV.dev](https://osv.dev), and stores the resulting relationship graph in CognoDB. The application then uses bounded CognoDB traversals to explain transitive dependency and vulnerability paths.

The core question is deliberately narrow: **what does this exact npm package version depend on, and which known vulnerabilities are reachable through that dependency tree?**

## Data sources

- **deps.dev stable v3 API** supplies the resolved dependency graph for each configured npm package version. The importer preserves the returned nodes, exact `fromNode → toNode` edges, and declared dependency requirements. It does not infer edges from node co-occurrence.
- **OSV.dev REST API** supplies vulnerability matches for exact npm name/version pairs through `POST /v1/querybatch`. The importer fetches each matched vulnerability record once and stores its ID, summary, timestamps, and an OSV-provided qualitative severity when available.

The web application does not proxy these APIs at page load. Public data is fetched at import time and every displayed analysis is read from CognoDB.

## Data ingestion

```text
deps.dev + OSV.dev
        ↓
normalization
        ↓
     CognoDB
```

The source-data boundary is intentionally visible:

- `lib/sources/deps-dev.ts` retrieves and validates resolved dependency graphs.
- `lib/sources/osv.ts` batch-queries exact package versions and retrieves advisory details.
- `lib/dependency-risk/normalize.ts` converts external records into the small domain model.
- `scripts/import.ts` replaces the modeled CognoDB snapshot atomically.
- `lib/cognodb/queries.ts` contains the bounded, parameterized traversals used by the UI.

The configured roots are:

| Package | Exact version |
| --- | --- |
| `express` | `4.18.2` |
| `serve` | `14.2.0` |
| `webpack` | `5.88.2` |
| `vite` | `4.4.9` |

The importer is repeatable. Two consecutive verified runs produced the same committed counts:

| Graph element | Count |
| --- | ---: |
| `PackageVersion` nodes | 255 |
| `Vulnerability` nodes | 39 |
| `DEPENDS_ON` relationships | 366 |
| `AFFECTED_BY` relationships | 40 |

OSV is continuously updated, so later imports may legitimately change these counts.

## Graph model

```mermaid
graph LR
  A["PackageVersion<br/>id, ecosystem, name, version, isRoot"] -->|"DEPENDS_ON<br/>requirement"| B["PackageVersion"]
  B -->|DEPENDS_ON| C["PackageVersion"]
  C -->|AFFECTED_BY| V["Vulnerability<br/>id, summary, published, modified, severity?"]
```

Package versions are modeled instead of package names because dependencies and vulnerability exposure are version-specific. `foo@1.0.0` and `foo@2.0.0` can resolve to different graphs and have different known vulnerabilities. IDs use the stable form `npm:<name>@<version>`.

## Why a graph database?

Simple package and vulnerability lookups could absolutely live in PostgreSQL. The value of CognoDB here is in variable-depth questions such as “Why is package X present?” and “Which vulnerabilities are reachable from this root through an unknown number of dependency levels?”

A relational implementation is possible, but these operations increasingly require recursive CTEs or repeated self-joins as traversal depth changes. In the graph model, dependency edges are first-class relationships and the query mirrors the problem. This project does not claim that a graph database is always faster or that a relational database cannot solve it.

## Interesting queries

All request values are Cypher parameters. Traversals are capped at eight dependency hops and use no APOC or Graph Data Science procedures.

### Reachable dependencies and minimum depth

```cypher
MATCH (root:PackageVersion {id: $rootPackageId, isRoot: true})
MATCH path=(root)-[:DEPENDS_ON*1..8]->(dependency:PackageVersion)
WITH dependency, min(length(path)) AS depth
RETURN dependency, depth
ORDER BY depth, toLower(dependency.name)
LIMIT $limit
```

### Why is this dependency here?

```cypher
MATCH path=(root:PackageVersion {id: $rootPackageId, isRoot: true})
  -[:DEPENDS_ON*1..8]->
  (target:PackageVersion {id: $targetPackageId})
WITH path ORDER BY length(path) ASC LIMIT 1
RETURN nodes(path), relationships(path)
```

The application describes this as the smallest returned bounded path, not as a native shortest-path function.

### Vulnerability exposure

```cypher
MATCH (root:PackageVersion {id: $rootPackageId, isRoot: true})
MATCH path=(root)-[:DEPENDS_ON*1..8]->(dependency:PackageVersion),
  (dependency)-[:AFFECTED_BY]->(vulnerability:Vulnerability)
RETURN vulnerability, dependency, min(length(path)) AS depth
```

A verified real multi-hop result is:

```text
serve@14.2.0
  → compression@1.7.4
  → on-headers@1.0.2
  → GHSA-76c9-3jph-rj3q
```

## Architecture

```text
IMPORT TIME

deps.dev ─┐
          ├→ importer → CognoDB
OSV.dev ──┘

APPLICATION TIME

Browser
   ↓
Next.js App Router server
   ↓
official neo4j-driver
   ↓
CognoDB
```

## Product routes

- `/` — imported root packages, graph counts, and data provenance.
- `/explorer?rootPackageId=…` — root summary, vulnerability exposure, dependency filtering, and ordered dependency paths.
- `/vulnerabilities` — imported OSV advisories, affected package-version counts, and reachable roots.
- `/api/dependency-path` — the single interactive API, validated with Zod and backed by a parameterized CognoDB traversal.

## Setup

Requirements: Node.js 20.9 or later and a CognoDB instance reachable over Bolt.

```bash
npm install
cp .env.example .env.local
```

Set the server-only credentials in `.env.local`:

| Variable | Purpose |
| --- | --- |
| `COGNODB_URI` | CognoDB Bolt URI, normally beginning with `bolt+s://` |
| `COGNODB_USERNAME` | Database username; defaults to `cognodb` |
| `COGNODB_PASSWORD` | Database password |

Import the public dataset and start the application:

```bash
npm run import
npm run dev
```

`npm run seed` is retained as an alias for the importer. Import replaces the modeled graph snapshot in the configured database, so use a dedicated assessment instance.

Verification commands:

```bash
npm test
npm run verify
npm run lint
npm run build
```

## Screenshots

| Imported packages | Package analysis |
| --- | --- |
| ![Imported root packages](docs/screenshots/home.png) | ![Package analysis and dependency path](docs/screenshots/explorer.png) |

| Vulnerability index |
| --- |
| ![Known vulnerabilities](docs/screenshots/vulnerabilities.png) |

## Trade-offs

- The implementation supports npm only.
- Data is imported rather than continuously synchronized and is only as current as the last import.
- Traversal depth is bounded at eight hops for predictable query cost.
- Dependency results are capped at 250 rows in the browser.
- A production system would schedule refresh jobs and add pagination, caching, query timeouts, and observability as dataset size required.
