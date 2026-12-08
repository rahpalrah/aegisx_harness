# AegisX production-readiness plan (2026-12-08)

Baseline: commit bf9b413, live at aegisx-prod-api (aegisai-rg, centralindia), OIDC auth,
private PostgreSQL, migration job, metric alerts.

## ADR-001: Tenancy and API onboarding in-app, not Azure API Management
- Context: external customers must integrate over HTTP with their own credentials, isolation,
  rate limits and usage visibility. One FastAPI app + PostgreSQL today.
- Options: (a) APIM in front (subscription keys, policies); (b) tenant + key model in the app.
- Decision: (b). Tenant isolation must be enforced where the data is queried anyway; APIM
  keys alone don't isolate rows. Avoids APIM cost/latency. Revisit when we need a developer
  portal, monetization, or multi-region gateway.
- Consequence: every query filters by tenant_id; cross-tenant access returns 404.

## Phases
1. **Tenancy & keys** — tables `tenants`, `api_keys` (sha256 hashed, prefix shown, role
   operator|reviewer, revocable), `tenant_id` on contracts/workflows (legacy rows backfilled
   into a `default` tenant). Auth modes: tenant API keys (`agx_...`) and OIDC (tenant mapped
   from token `tid`). Admin API `/admin/tenants`, `/admin/tenants/{id}/keys` gated by admin
   key from Key Vault. Per-tenant per-minute rate limit (429 + Retry-After) and monthly usage
   `GET /v2/usage`.
2. **Recovery hardening** — pending proposals expire after a TTL (event recorded, workflow
   returns to active); explicit compensation `POST /v2/workflows/{id}/compensate`
   (reopen incident) only when the intent lists it; never presented as perfect rollback.
3. **Evidence anchoring** — scheduled job computes a digest over all workflow chain heads
   changed since the last anchor, writes it to an immutable (WORM) Blob container, records
   it in `anchors`; `GET /v2/workflows/{id}/anchor` returns the covering anchor proof.
4. **Fault-injection suite** — deterministic harness over the local stack covering the F-classes
   the API can exercise (F02, F05, F06, F07, F09, F10, F11, F12), emitting a JSON report.
   Threshold calibration on EnterpriseOps-Gym needs model API keys and is out of scope here.
5. **CI/CD + infra** — Bicep for anchor storage + anchor job; GitHub Actions deploy workflow
   (OIDC to Azure, ACR build by digest, migrate, deploy, smoke). Releases run via
   `infra/release.ps1`.
