# AttackPath — Frozen Architecture & Interface Contracts

> **Status:** FROZEN (v1.0)
> **Rule:** No implementation code may deviate from the stack, database schema, API endpoints, or environment variables defined in this document without updating `CONTRACTS.md` first.

---

## 1. Tech Stack

### Backend (`/backend`)
- **Runtime:** Python `3.11+`
- **Web Framework:** FastAPI (async)
- **ORM & DB Driver:** SQLAlchemy `2.0` (`asyncpg`), Alembic-free `init_db()` executed on startup
- **Database:** PostgreSQL `16` with `pgvector` and `tsvector`
- **Cache / Queue / Rate Limiter:** Redis `7`
- **Async Worker:** ARQ worker
- **Graph Engine:** NetworkX
- **Embeddings:** `sentence-transformers` (`all-MiniLM-L6-v2`, `384`-dim embeddings)

### Frontend (`/frontend`)
- **Framework:** React + TypeScript + Vite
- **Styling:** Tailwind CSS
- **Graph Visualization:** React Flow
- **Icons:** Lucide React

---

## 2. Database Tables (Exact Columns)

Extensions required by `init_db()` on startup:
- `vector` (`pgvector`)
- `pgcrypto` (optional for UUID generation if generated server-side)

### 2.1 `assets`
| Column | Type | Constraints / Notes |
|---|---|---|
| `id` | `UUID` | Primary Key |
| `name` | `VARCHAR` | Not null |
| `cpe_uri` | `VARCHAR` | Not null |
| `vendor` | `VARCHAR` | Not null |
| `product` | `VARCHAR` | Not null |
| `version` | `VARCHAR` | Not null |
| `criticality` | `ENUM('low', 'medium', 'high', 'critical')` | Not null |
| `created_at` | `TIMESTAMPTZ` | Not null, default `NOW()` |

### 2.2 `cves`
| Column | Type | Constraints / Notes |
|---|---|---|
| `id` | `VARCHAR` | Primary Key (e.g. `CVE-2024-1234`) |
| `description` | `TEXT` | Not null |
| `cvss_score` | `FLOAT` | Nullable/numeric CVSS score |
| `severity` | `VARCHAR` | e.g. `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `cwe_ids` | `JSONB` | List of strings (e.g. `["CWE-918"]`), default `[]` |
| `cpe_matches` | `JSONB` | List of strings (CPE URIs), default `[]` |
| `has_exploit` | `BOOLEAN` | Not null, default `FALSE` |
| `exploit_url` | `VARCHAR` | Nullable |
| `published_at` | `TIMESTAMPTZ` | Nullable |
| `last_modified_at` | `TIMESTAMPTZ` | Nullable |
| `embedding` | `vector(384)` | `all-MiniLM-L6-v2` embedding |
| `tsv` | `tsvector` | Generated/indexed from `id \|\| ' ' \|\| description \|\| ' ' \|\| cwe_ids` |

Required indexes on `cves`:
- `GIN` index on `tsv`
- `HNSW` (cosine) index on `embedding`
- B-tree index on `last_modified_at`

### 2.3 `mitre_techniques`
| Column | Type | Constraints / Notes |
|---|---|---|
| `id` | `VARCHAR` | Primary Key (e.g. `T1190`) |
| `name` | `VARCHAR` | Not null |
| `tactic` | `VARCHAR` | Not null |
| `description` | `TEXT` | Not null |
| `cwe_ids` | `JSONB` | List of strings, default `[]` |
| `kill_chain_order` | `INTEGER` | Not null |

### 2.4 `sync_state`
| Column | Type | Constraints / Notes |
|---|---|---|
| `source` | `VARCHAR` | Primary Key: `'nvd' \| 'mitre' \| 'exploitdb'` |
| `last_cursor` | `VARCHAR` | Nullable |
| `records_processed` | `INTEGER` | Not null, default `0` |
| `status` | `VARCHAR` | `'idle' \| 'running' \| 'failed'`, default `'idle'` |
| `error_message` | `TEXT` | Nullable |
| `last_synced_at` | `TIMESTAMPTZ` | Nullable |

---

## 3. Locked API Endpoints

All routes are prefixed with `/api`.

| Method | Path | Parameters / Body | Purpose |
|---|---|---|---|
| `GET` | `/api/health` | — | Liveness & dependency readiness check (Postgres, Redis). |
| `GET` | `/api/assets` | — | List all registered software assets. |
| `POST` | `/api/assets` | JSON body: `name`, `cpe_uri`, `vendor`, `product`, `version`, `criticality` | Create a software asset. |
| `DELETE` | `/api/assets/{asset_id}` | Path: `asset_id` (UUID) | Delete a software asset by ID. |
| `POST` | `/api/sync/{source}` | Path: `source` ∈ `nvd \| mitre \| exploitdb \| seed` | Enqueue an async ARQ ingestion/seed job. |
| `GET` | `/api/sync/status` | — | Return current `sync_state` rows for all sources. |
| `GET` | `/api/graph/paths` | Query: `asset_id` (optional UUID), `min_cvss` (optional float), `exploits_only` (optional bool) | Traverse NetworkX graph (`Asset → CVE → CWE → MITRE Technique`) and return attack paths. |
| `GET` | `/api/graph/summary` | — | Return aggregate graph metrics (node/edge counts, critical chains, exploited CVE coverage). |
| `POST` | `/api/search` | JSON body: `{ "query": string, "mode": "hybrid" \| "exact" \| "semantic", "top_k": int }` | Hybrid search over `cves` combining `tsvector` lexical matching (exact/BM25-style) and `pgvector` cosine similarity. |

---

## 4. Environment Variables (`.env.example`)

```env
DATABASE_URL=postgresql+asyncpg://postgres:postgres@localhost:5432/attackpath
REDIS_URL=redis://localhost:6379/0
NVD_API_KEY=
NVD_RATE_LIMIT_NO_KEY=5
NVD_RATE_LIMIT_WITH_KEY=50
NVD_RATE_WINDOW_SECONDS=30
```

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `postgresql+asyncpg://postgres:postgres@localhost:5432/attackpath` | Async SQLAlchemy connection string |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis connection for ARQ queue and sliding-window rate limiter |
| `NVD_API_KEY` | *(empty, optional)* | NVD API 2.0 key; raises throttle ceiling from 5 to 50 req/30s |
| `NVD_RATE_LIMIT_NO_KEY` | `5` | Max NVD requests per window without API key |
| `NVD_RATE_LIMIT_WITH_KEY` | `50` | Max NVD requests per window with API key |
| `NVD_RATE_WINDOW_SECONDS` | `30` | Sliding-window duration in seconds |

---

## 5. Cross-Cutting Invariants

1. **Idempotent Startup:** `init_db()` must be safe to run repeatedly against an existing database (no Alembic migrations).
2. **Strict NVD Throttling:** All outbound NVD API 2.0 requests must pass through a Redis sliding-window rate limiter honoring `NVD_RATE_LIMIT_NO_KEY` / `NVD_RATE_LIMIT_WITH_KEY` and `NVD_RATE_WINDOW_SECONDS`.
3. **Async Sync Boundary:** HTTP requests to `POST /api/sync/{source}` only enqueue work via ARQ and return immediately; ingestion, embedding generation, and cursor updates run exclusively in `/backend/app/workers`.
4. **Canonical Graph Chain:** Attack paths always model the directed lineage `Asset → CVE → CWE → MITRE Technique` with `kill_chain_order` used to order multi-step chains.
5. **Search Mode Fidelity:**
   - `exact`: `tsvector` + ID matching only.
   - `semantic`: `pgvector` cosine similarity on `embedding` (`vector(384)`) only.
   - `hybrid`: fusion of `exact` and `semantic` rankings (e.g., Reciprocal Rank Fusion).
