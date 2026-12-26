# Shared Multi-Tenant SaaS (Railway + Postgres)

One Control Plane deployment can serve many customer organizations. Each organization's
inventory, scans, waivers, vendors, attestations, crypto-agility keyrings, runtime flows,
alerts, webhooks and activity log are isolated: every tenant row carries an `org_id`, every
query filters on it, and a store with no organization refuses tenant reads and writes
outright, so missing scoping fails closed.

Single-tenant deployments (local Docker, BYO-VPC, air-gapped) are unchanged. Everything
lives in the `default` organization, and existing SQLite databases are migrated into it
the first time the new version opens them.

## Deploy on Railway

1. **Create the service.** In Railway, create a project from this repository (`railway.json`
   already sets the Dockerfile build, start command and `/api/v1/health` healthcheck).
2. **Add Postgres.** Click *New → Database → PostgreSQL*, then reference its URL from the service:
   `DATABASE_URL=${{Postgres.DATABASE_URL}}`. The schema is created on first boot. Several
   replicas can boot at once because schema setup takes a Postgres advisory lock.
3. **Set the variables:**

   | Variable | Value |
   |---|---|
   | `PQC_MULTI_TENANT` | `true` |
   | `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` |
   | `PQC_PLATFORM_ADMIN_KEY` | `openssl rand -hex 32`. This is the platform operator key; keep it secret. |
   | `PQC_MASTER_KEY` | `openssl rand -hex 32`. It encrypts crypto-agility keyrings at rest (or use `PQC_KMS_KEY_ID`). |
   | `PQC_SIGNING_KEY` + `PQC_SIGNING_KEY_PASSPHRASE` | A persistent ML-DSA attestation signer on a volume (`/data/prover.key`). |
   | `PQC_ALLOW_SIGNUP` | `true` for open self-service sign-up; `false` for invite-only. |
   | `PQC_ORG_RATE_LIMIT_PER_MIN` | Optional (default `60`). Per-organization cap on mutating operator calls. |
   | `PQC_DRIFT_INTERVAL_SECONDS` | Optional (e.g. `3600`). The drift monitor runs for every active organization. |

   Leave `PQC_WEB_API_KEY`, `PQC_RBAC_KEYS`, `PQC_WEB_SCAN_ROOT` and `PQC_WEB_ALLOW_PRIVATE`
   unset. In multi-tenant mode they are ignored or refused, because they would cross tenants.
4. **Deploy and open the HTTPS URL.** The first customer clicks *Create Account*, enters an
   organization name, and becomes that organization's admin.

## What changes in multi-tenant mode

| Area | Single-tenant (default) | Multi-tenant (`PQC_MULTI_TENANT=true`) |
|---|---|---|
| Sign-up | First user becomes admin of the workspace | Each sign-up creates a **new organization**; invitees join an existing one |
| Open (no-auth) mode | Available until the first user exists | **Disabled.** Every request must authenticate |
| API keys | `PQC_WEB_API_KEY` / `PQC_RBAC_KEYS` env keys, plus org keys | **Org API keys only** (`pqc_…`, hashed at rest, bound to one org) |
| OIDC JWT | Maps a role claim | Must also carry an org claim (`PQC_OIDC_ORG_CLAIM`, default `org`) naming an org slug |
| Private / VPC probing | `PQC_WEB_ALLOW_PRIVATE=true` allowed | **Always refused** (shared egress) |
| Probe allowlist | `PQC_WEB_ALLOWED_HOSTS` | That **plus** a per-org `allowed_hosts` setting |
| Server-side repo scan | `PQC_WEB_SCAN_ROOT` mount | **Disabled.** Upload a CBOM (`POST /api/v1/cbom/analyze?save=true`) or an artifact |
| Trust Center | Public unless `PQC_TRUST_PUBLIC=false` | Private by default; each org opts in, published at `/trust?org=<slug>` |
| GitHub webhook | `PQC_GITHUB_WEBHOOK_SECRET` | `/api/v1/integrations/github/webhook?org=<slug>`, signed with the org's own secret (required) |
| Attestations | Signed with the caller's `org_name` | The signed statement is bound to the tenant's registered name and `org_id` |
| Rate limits | None | Per-org limit on mutating operator calls (`429` + `Retry-After`) |

## Tenant self-service API

All of these act on the caller's own organization.

| Method & path | Role | Purpose |
|---|---|---|
| `GET /api/v1/org` | viewer | Organization name, slug and settings (secrets masked) |
| `PATCH /api/v1/org` | admin | `{"name": …, "settings": {"allowed_hosts": [...], "trust_public": true, "trust_org_name": "…", "github_webhook_secret": "…", "waiver_warn_days": 30}}` |
| `GET/POST /api/v1/org/api-keys`, `DELETE /api/v1/org/api-keys/{id}` | admin | Create (the raw key is returned once), list and revoke org API keys |
| `GET/POST /api/v1/org/invitations`, `DELETE …/{id}` | admin | Invite by email and role. The response's `accept_url` (`/signup?invite=…`) is shown once |
| `POST /api/v1/invitations/accept` | signed-in user | An existing user joins another organization with an invitation token |
| `POST /api/v1/auth/switch-org` | signed-in user | Rebind the browser session to another organization the user belongs to |
| `GET /api/v1/users`, `PATCH /api/v1/users/{id}` | admin | Members of this organization and their per-org roles. The last active admin cannot be demoted |

Roles are **per organization**: the same person can be `admin` in their own organization and
`viewer` in a partner's. Use an org API key exactly like the old env key:

```bash
curl -H "Authorization: Bearer pqc_…" https://<your-app>.up.railway.app/api/v1/compliance
# MCP remote mode: PQC_CONTROL_PLANE_URL=https://<your-app>.up.railway.app PQC_WEB_API_KEY=pqc_…
```

## Platform operator API

`PQC_PLATFORM_ADMIN_KEY` authenticates the operator of the SaaS deployment. It can list,
suspend and delete organizations, and it **cannot read any tenant's data** (tenant endpoints
answer `403`).

| Method & path | Purpose |
|---|---|
| `GET /api/v1/platform/orgs` | Organizations with member counts (metadata only) |
| `PATCH /api/v1/platform/orgs/{org_id}` | `{"status": "suspended"}` or `{"status": "active"}`. Suspension ends that org's sessions and keys immediately |
| `DELETE /api/v1/platform/orgs/{org_id}?confirm=<slug>` | Offboarding: permanently deletes every row the organization owns |

## Security notes and limits

- **Isolation is enforced in the data layer**, not only in the HTTP handlers.
  `tests/test_multi_tenant.py` checks every tenant table and every by-id mutation across two
  organizations, on SQLite and on Postgres (`PQC_TEST_DATABASE_URL=postgresql://…`).
- **The agent fix sandbox** (Surgeon/Oracle) runs customer code. Railway has no Docker socket,
  so it would fall back to process mode. Do not run agentic fixes for untrusted tenants on a
  shared service; use a dedicated runner or per-customer VPC deployment for that workflow.
- **Rate limits are per replica.** If you scale horizontally, divide the budget by the replica
  count or front the service with a shared limiter.
- **One attestation signer** is shared by all tenants. Each signed statement names its tenant
  (`payload.tenant`), so the signature proves which organization it was issued to.
- **Keyrings** for non-default organizations are sealed with an org-bound AAD
  (`<org_id>/<policy>`), so a sealed blob copied into another tenant's row will not open.
