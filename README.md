# Multi-Tenant SaaS API Lab

**Lab project** by **Ayomide Titus Alonge** (Ibadan, Nigeria) — synthetic data only, zero dependencies, Node.js built-ins only. Part of a portfolio where every piece is labelled shipped / in build / **lab** / concept; this one is a lab: it proves tenancy engineering, it is not a client product.

## The problem

Almost every B2B SaaS is multi-tenant, and the failure mode that kills trust is simple: **one customer seeing or touching another customer's data**. Around that core sit the other tenancy mechanics employers probe in interviews — roles, API keys, plan quotas, billing states, invitations and audit trails. This lab implements all of them in one small, readable, fully tested API.

## What it does

- **Organisations & memberships** — creator becomes `owner`; roles `owner > admin > member > viewer` gate every route.
- **Strict tenant isolation** — every tenant route resolves membership *before* touching a resource. Non-members, members of other tenants, and API keys belonging to another tenant all receive **404**, identical to "does not exist", so neither tenant existence nor resource existence leaks. The test suite exercises every cross-tenant path (14 routes for an outsider, plus wrong-org-id and cross-tenant API-key cases).
- **Tenant-scoped resources** — projects CRUD; a project id from tenant A requested under tenant B's URL is 404 even for A's owner.
- **API keys per tenant** — scoped (`read` / `write` / `admin`), secret shown **once**, only its SHA-256 hash stored, prefix kept for identification, `lastUsedAt` tracked, **rotation revokes the old secret immediately**, revocation supported.
- **Plan quotas** — free vs pro limits on projects, active API keys, members and requests/minute per tenant, enforced with `429 quota_exceeded` and `X-Quota-*` headers. One tenant exhausting its quota does not affect another.
- **Billing-state gating** — `past_due` / `cancelled` tenants become **read-only** (`402 billing_past_due` on mutations, reads still work); the owner-only billing endpoint is exempt from the gate so billing can be restored. Billing changes are simulated (as a payment-provider webhook would drive them).
- **Invitation flow** — expiring (7-day), single-use tokens, hashed at rest, bound to the invited email, revocable; member quota enforced at acceptance.
- **Per-tenant audit log** — org/member/invite/key/project/billing events with actor type (user vs API key), admin-only, tenant-scoped.
- **Auth** — scrypt password hashing with per-user salt and timing-safe comparison; opaque session tokens hashed at rest with expiry.
- **Dashboard + OpenAPI** — a small web UI at `/`, machine-readable contract at `/openapi.json` (also `openapi.json` in the repo).

## Tenancy architecture: the tradeoff

This lab uses **shared store + `orgId` on every tenant-owned row** (the "shared database, shared schema" model):

| Model | Pros | Cons |
|---|---|---|
| **Shared schema + tenant_id (used here)** | Cheapest to run, one migration path, easy cross-tenant analytics, scales to many small tenants | Isolation depends on every query filtering by tenant — one missed filter is a breach; noisy neighbours; per-tenant backup/restore is hard |
| Schema-per-tenant | Stronger isolation boundary, per-tenant backup/export easier | Migration fan-out, connection/schema management overhead, awkward at thousands of tenants |
| Database-per-tenant | Strongest isolation, per-tenant placement/compliance | Most expensive, hardest operations, cross-tenant reporting is painful |

The shared-schema risk is mitigated here by construction: there is exactly one tenant gate (`requireTenant`) and routes cannot reach a resource without passing it; resource lookups then re-check `resource.orgId === orgId`. In production I would add database row-level security (e.g. Postgres RLS with a per-request tenant setting) as a second, independent line of defence, so an application bug alone cannot cross tenants.

## Security decisions worth questioning me on

- **404, not 403, for non-members** — 403 confirms the tenant/resource exists; 404 reveals nothing. Role failures *inside* a tenant you belong to are 403, because membership already proves existence.
- **Secrets hashed, shown once** — API keys, invite tokens and session tokens are stored only as SHA-256 hashes. (SHA-256 is right for high-entropy random tokens; passwords use scrypt because they are low-entropy.)
- **Scope-to-role mapping for API keys** — `read→viewer`, `write→member`, `admin→admin`; a key can never act as owner, so it cannot change billing or delete the tenant.
- **Owner protections** — the owner cannot be demoted or removed through member management; ownership transfer is deliberately out of scope rather than half-implemented.
- **Quota before work** — request quota is counted in the tenant gate, so abusive tenants are throttled before handlers run.

## How to run

```bash
npm start          # http://localhost:4182 — dashboard + API, synthetic demo seeded
npm test           # 16 tests: isolation, role matrix, key lifecycle, quotas, billing gate, invites
```

Demo login (synthetic): `owner@demo.example` / `DemoPass123!`

```bash
# Register, log in, create a tenant, add a project, mint a scoped key
curl -X POST localhost:4182/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"you@demo.example","password":"Password123!"}'
TOKEN=$(curl -s -X POST localhost:4182/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"you@demo.example","password":"Password123!"}' | node -pe 'JSON.parse(require("fs").readFileSync(0)).token')
ORG=$(curl -s -X POST localhost:4182/orgs -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"My Workspace","plan":"pro"}' | node -pe 'JSON.parse(require("fs").readFileSync(0)).id')
curl -X POST localhost:4182/orgs/$ORG/projects -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"First project"}'
curl -X POST localhost:4182/orgs/$ORG/api-keys -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"CI key","scopes":["read","write"]}'
```

## Tests — actually run

`npm test` → **16 passed, 0 failed**, covering: auth rejection; outsider 404s on all 14 tenant paths; cross-tenant owner/member/API-key isolation; role matrix (viewer/member/admin/owner protections); API-key hashing, scope enforcement, rotation and revocation; invite mismatch/reuse/revocation/expiry; free-plan project, key, member and request-rate quotas (and that other tenants are unaffected); past-due read-only gate and recovery; audit-log content and scoping; dashboard/health/OpenAPI serving.

## Limitations (stated plainly)

- In-memory store: data resets on restart; no persistence, no multi-instance deployment.
- Billing and plan changes are simulated endpoints, not a payment provider; no webhooks, invoices or proration.
- Fixed-window rate limiting in one process; production needs a shared store (e.g. Redis) and ideally token-bucket smoothing.
- No email delivery (invite tokens are returned in the response for the lab; production emails them), no password reset, MFA or SSO.
- No row-level security yet — isolation is application-enforced (see tradeoff above).

## Production next steps

Postgres with RLS + tenant_id indexes; Redis-backed rate limiting; real billing webhooks (e.g. Stripe) driving `billingState`; email invites; ownership transfer; per-tenant data export/deletion (GDPR); key usage analytics and anomaly alerts; structured audit export.

## Interview talking points

Why 404 beats 403 across tenants; shared-schema vs schema-per-tenant and when each wins; why token hashing differs from password hashing; how quota, billing state and roles compose in one gate; what RLS adds beyond application checks; how you'd migrate a tenant out of a shared schema if a big customer demanded isolation.
