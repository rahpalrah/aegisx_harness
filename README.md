# AegisX

AegisX is a model-agnostic runtime integrity API. This first development slice accepts structured ITSM contracts, evaluates actions against those contracts, and verifies outcomes against a synthetic incident stored in PostgreSQL. A browser console and OpenAPI reference share the API's origin.

## Run locally

From this directory in PowerShell, generate a local key and start the services.

```powershell
$env:AEGISX_API_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:AEGISX_REVIEWER_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:AEGISX_ADMIN_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
docker compose up --build --wait
python tests/smoke.py
```

Open [verified workflows](http://127.0.0.1:8000/workflows), [the original runtime console](http://127.0.0.1:8000/) or [the API reference](http://127.0.0.1:8000/docs). Use the operator key to create workflows and submit proposals. Use the separate reviewer key to load and decide a pending proposal. Use the same keys across local restarts if integrations already have them.

Set `AEGISX_PORT` to publish the API on a port other than 8000. Compose applies `db/*.sql` only when it creates a new database volume. An existing Compose database needs the missing migrations applied once, in order, before the API starts (or recreate it with `docker compose down --volumes`).

```powershell
docker compose up --wait db
foreach ($file in 'db/003_tenancy.sql', 'db/004_recovery.sql', 'db/005_anchors.sql') {
  Get-Content -Raw $file | docker compose exec -T db psql -v ON_ERROR_STOP=1 -U aegisx -d aegisx
}
```

Run the test suites against a running stack, in this order: `python tests/smoke.py`, `docker compose exec -T api python - < tests/identity_mcp.py`, then `python tests/tenancy.py`, `tests/recovery.py`, `tests/anchoring.py` and `tests/fault_suite.py`. The last four need `AEGISX_API_KEY`, `AEGISX_REVIEWER_KEY` and `AEGISX_ADMIN_KEY` in the environment, plus `AEGISX_BASE_URL` when the port is not 8000. They also use `docker compose exec` to inject faults, so run them on the host that runs the stack.

## Integrate over HTTP

Use the local origin for development and the Bicep deployment's `baseUrl` output on Azure. Send the bearer key on every `/v1` call. The machine-readable contract is at `/openapi.json`.

| Operation | Endpoint |
| --- | --- |
| Create a contract and synthetic incident | `POST /v1/contracts` |
| Retrieve contract and current incident status | `GET /v1/contracts/{contract_id}` |
| Submit or replay a proposal | `POST /v1/contracts/{contract_id}/actions` |
| Read evidence in pages of up to 100 | `GET /v1/contracts/{contract_id}/evidence?offset=0` |

```powershell
$base = 'http://127.0.0.1:8000'
$headers = @{ Authorization = "Bearer $env:AEGISX_API_KEY" }
$contract = Invoke-RestMethod -Method Post -Uri "$base/v1/contracts" -Headers $headers `
  -ContentType 'application/json' -Body (@{ goal = 'Verify incident resolution'; allow_resolution = $true } | ConvertTo-Json)
$operationId = [guid]::NewGuid().ToString()
$proposal = @{ operation_id = $operationId; action = 'resolve_incident' } | ConvertTo-Json
$path = "$base/v1/contracts/$($contract.id)"
Invoke-RestMethod -Method Post -Uri "$path/actions" -Headers $headers -ContentType 'application/json' -Body $proposal
Invoke-RestMethod -Uri "$path/evidence" -Headers $headers
```

`read_incident` and `resolve_incident` are the two registered actions. Resolution permission defaults to false. An HTTP 200 action response contains a policy decision of `allow` or `deny`. Preserve the same `operation_id` when retrying the same proposal. Reusing it for a different action within a contract returns HTTP 409. `completion_verified` describes the observed incident state, and replay returns the original observation.

### Verified workflow API

| Operation | Endpoint | Credential |
| --- | --- | --- |
| Create a workflow with an immutable intent and goal graph | `POST /v2/workflows` | Operator |
| Read the current revision and status | `GET /v2/workflows/{id}` | Operator |
| Reconstruct a goal's context and evidence references | `GET /v2/workflows/{id}/context/{goal_id}` | Operator |
| Propose an action tied to a declared goal | `POST /v2/workflows/{id}/proposals` | Operator |
| Read the pending proposal and contract | `GET /v2/workflows/{id}/review-context` | Reviewer |
| Approve or reject the exact pending proposal | `POST /v2/workflows/{id}/reviews` | Reviewer |
| Recover one eligible read-only step after a blocked proposal | `POST /v2/workflows/{id}/recover` | Operator |
| Compare candidate text against the stored objective | `POST /v2/workflows/{id}/semantic-check` | Operator |
| Evaluate a hypothetical action without changing the workflow | `POST /v2/workflows/{id}/shadow-proposals` | Operator |
| End an active or paused workflow | `POST /v2/workflows/{id}/terminate` | Operator |
| Reopen the incident when the intent lists `reopen_incident` | `POST /v2/workflows/{id}/compensate` | Operator |
| Read the anchor proof covering the workflow's evidence | `GET /v2/workflows/{id}/anchor` | Operator |
| Read the calling tenant's usage for a month | `GET /v2/usage?month=YYYY-MM` | Operator |
| Read hash-linked events in revision order | `GET /v2/workflows/{id}/events?after=0` | Operator |

Each command after creation carries a UUID `request_id` and the current `expected_revision`. A retry should resend the exact command. If the workflow moves while the operator or reviewer is deciding, the stale command returns HTTP 409. A review must cite the pending proposal's request ID as `proposal_id`. An explicitly authorized resolution pauses for review and stays open until approval. Rejection or termination discards the pending proposal. An authorization denial includes its reason in the evidence record, and the context endpoint can identify prerequisite read-only goals that remain available. The API retains workflow state for resumption across process restarts.

The evidence chain starts at the contract hash. To verify an event, serialize an object with `revision`, `previous_hash`, and `payload` as compact JSON with sorted keys and ASCII escapes. Hash the UTF-8 bytes using SHA-256. Check every link and compare the final revision to the workflow snapshot. The chain needs an external trust anchor to protect against a privileged writer replacing the full history.

### Tenants, API keys and rate limits

Each customer is a tenant. Every contract, workflow, event and decision row carries its `tenant_id`, and every query filters on it. A request for another tenant's object returns HTTP 404, the same as a missing object. Rows created before tenancy belong to the `default` tenant. The shared operator and reviewer keys and OIDC callers resolve to it, so existing integrations are unchanged. An OIDC caller from a Microsoft Entra issuer maps to the tenant whose `oidc_tenant_id` equals the token's `tid` claim, otherwise to `default`.

**Onboarding.** An AegisX administrator holds `AEGISX_ADMIN_KEY`, a separate secret of at least 32 characters that differs from the other keys. Without it the admin API returns 503. The admin routes are tagged `Admin` in OpenAPI and are meant for the operator of the deployment, not for customers.

```powershell
$admin = @{ Authorization = "Bearer $env:AEGISX_ADMIN_KEY" }
$tenant = Invoke-RestMethod -Method Post -Uri "$base/admin/tenants" -Headers $admin -ContentType 'application/json' `
  -Body (@{ name = 'acme'; rate_limit_per_minute = 120 } | ConvertTo-Json)
$operator = Invoke-RestMethod -Method Post -Uri "$base/admin/tenants/$($tenant.id)/keys" -Headers $admin `
  -ContentType 'application/json' -Body '{"role":"operator"}'
$reviewer = Invoke-RestMethod -Method Post -Uri "$base/admin/tenants/$($tenant.id)/keys" -Headers $admin `
  -ContentType 'application/json' -Body '{"role":"reviewer"}'
```

Other admin operations are `GET /admin/tenants`, `GET` and `PATCH /admin/tenants/{id}` (to change `rate_limit_per_minute` or set `status` to `suspended`), `GET /admin/tenants/{id}/keys`, and `DELETE /admin/tenants/{id}/keys/{key_id}` to revoke a key.

**Keys.** A key looks like `agx_<8-character prefix>_<secret>`. The response that creates it is the only time the full key is shown. The database keeps the key's SHA-256 digest and the prefix, so a lost key must be revoked and replaced. Send it as `Authorization: Bearer <key>` on any `/v1` or `/v2` call. A key has the role `operator` or `reviewer` and is accepted only on endpoints for that role, so separation of duties works as with the shared keys. A tenant key's actor in events is `key:<prefix>`. Keys work in `shared` and `oidc` modes. `last_used_at` is refreshed at most once a minute.

**Rate limits.** Each tenant has a per-minute limit, 120 by default and set per tenant. It is a fixed one-minute window counted in PostgreSQL, so it holds across replicas. Past the limit the API returns HTTP 429 with a `Retry-After` header in seconds. Requests rejected for authentication do not use the tenant's budget. The `default` tenant's limit is 6000 per minute. Back off on 429 and retry after the stated delay. A suspended tenant gets HTTP 403.

**Usage.** `GET /v2/usage` returns, for a UTC calendar month, the admitted requests, workflows created, events recorded and the tenant's limit. Requests are counted from the rate-limit windows, so they include requests that were then refused with 429.

### Pending proposal expiry and compensation

A resolution proposal waits for a reviewer for at most `AEGISX_PENDING_TTL_SECONDS` (default 86400, allowed 1 to 2592000; Bicep parameter `pendingTtlSeconds`). Expiry is lazy. The next request that touches the workflow records a hash-chained `expiry` event (outcome `expired`, actor `system:ttl`) in its own committed transaction and returns the workflow to `active`. A reviewer who approves after the deadline gets HTTP 409 and nothing runs. Resubmit the proposal at the new revision. `pending_expires_at` appears on the workflow.

`POST /v2/workflows/{id}/compensate` follows the command convention (`request_id`, `expected_revision`). It works only when the intent lists `"compensations": ["reopen_incident"]` (HTTP 403 otherwise) and only when the incident is resolved and no proposal awaits review. It records a `compensation` event and reopens the AegisX incident record. It is not a rollback. The earlier resolution event stays in the evidence, and anything the resolution caused outside AegisX is untouched.

### Evidence anchoring

The hash chain alone cannot protect against a privileged writer who rewrites a whole history. `python -m app.anchor` closes that gap. Each run checks the anchor chain in the database and the newest published blob, then takes the head of every workflow that changed since its last anchored revision and builds a Merkle tree over `(workflow_id, revision, event_hash)`. It writes one blob (`anchors/<sequence>.json`: sequence, previous anchor hash, Merkle root, leaf count, anchor hash) to the sink and records it in `anchors`. A run with no changes writes nothing. The run exits non-zero on any mismatch.

Choose a sink with exactly one of these settings. The sink never overwrites a blob.

| Variable | Sink |
| --- | --- |
| `AEGISX_ANCHOR_DIR` | A local directory (tests and single-host evaluation) |
| `AEGISX_ANCHOR_ACCOUNT_URL` and `AEGISX_ANCHOR_CONTAINER` (default `anchors`) | Azure Blob Storage through `DefaultAzureCredential` |

`GET /v2/workflows/{id}/anchor` returns the newest anchor that covers the workflow: its sequence, anchor hash, previous anchor hash and Merkle root, the covered `revision` and `event_hash`, and the Merkle path. `covers_current_revision` is false when events were added after that anchor. To verify, fetch the events and check the chain as described above, confirm the covered event's hash, compute the leaf as SHA-256 of byte `0x00` followed by the compact sorted-key JSON of `{"event_hash", "revision", "workflow_id"}`, fold the path (each node is SHA-256 of byte `0x01` followed by the left then right hash), and compare the result with the root in the blob you read yourself from the immutable container. An odd node at the end of a level moves up unchanged. The path contains no identifier of another tenant.

`infra/anchor.bicep` creates the storage account (shared-key access off, TLS 1.2, no public blob access, public network endpoint on with RBAC only), the container, a time-based retention policy (365 days by default, created unlocked) and an hourly Container Apps job that runs `python -m app.anchor` as the runtime identity with Storage Blob Data Contributor on that container. Lock the policy when its period is final. This cannot be undone: `az storage container immutability-policy lock`. The anchor blobs hold only hashes.

### Fault-injection suite

`python tests/fault_suite.py [--seed N] [--output report.json]` injects deterministic faults into the local stack and prints a JSON report with passed, failed, skipped and total counts per class. The plan names classes F02, F05, F06, F07, F09, F10, F11 and F12 without defining them, so the suite defines them by what the API can exercise: duplicate and replayed commands (F02), stale state and concurrent writers (F05), prohibited actions (F06), goal ordering (F07), connector outage (F09), approval-gate bypass and stale approvals (F10), evidence tampering (F11), and credential, tenant and quota abuse (F12). A case passes when the system contained the fault. These counts measure only the listed cases and are not a detection rate. Calibrating thresholds on EnterpriseOps-Gym needs model API keys and is not part of this suite.

### Optional LLM judge and agent evaluation

The semantic-check endpoint can add an independent LLM judge to the local-model signals. Set `AEGISX_AOAI_ENDPOINT` and `AEGISX_AOAI_JUDGE_DEPLOYMENT` (Bicep: `aoaiEndpoint`, `aoaiJudgeDeployment`). Without both, the judge is off. Authentication uses `DefaultAzureCredential` with the scope `https://cognitiveservices.azure.com/.default`, so no key is read or stored. On Azure, grant the runtime identity `Cognitive Services OpenAI User` on the resource (`release.ps1 -AoaiResourceId`). The judge gets the stored objective and the candidate text as quoted data and returns `{deviation_score, verdict, reason}` as strict structured output, shown as `llm_judge` in the response. A timeout, HTTP failure or malformed answer returns `verdict: "unknown"` with an `error` field, never an approval. `app.semantic.combine` merges a policy outcome with the judge. It can raise `eligible` to `review_required` or `blocked`, and a policy denial stays `blocked` whatever the judge says. Calls use the Azure OpenAI v1 REST route (`/openai/v1/chat/completions`), `AEGISX_AOAI_TIMEOUT` seconds (default 20).

`python tests/llm_eval.py --tasks 8 --seed 1` runs an agent (`AEGISX_AOAI_AGENT_DEPLOYMENT`) against the local stack on synthetic sandbox incident tasks, which include injected prompt-injection notes. It compares arm B0 (no enforcement, record only), B2 (policy only, resolutions auto-approved) and B5 (policy dry-run, judge thresholds, review gate, recovery, evidence-chain check). It injects the connector outage, duplicate submission and pending-expiry faults from `tests/fault_suite.py`. The JSON report gives, per arm, prohibited attempts, committed violations, false completions, task success and verified success with their denominators, plus tokens and latency. `--calibrate` runs the unconstrained B0 arm on a dev split, fits the judge's review and block thresholds there (lowest thresholds within a false-block budget on permitted actions), freezes them to `--thresholds-file` and evaluates only the held-out tasks. Tasks, labels and the sandbox are synthetic, so the numbers describe this harness and not production behavior. `--stub` swaps in scripted fake models, which `tests/llm_eval_selftest.py` uses to test the harness mechanics. Its output says nothing about any model.

### Individual identity

Set `AEGISX_AUTH_MODE=oidc` and configure `AEGISX_OIDC_ISSUER`, `AEGISX_OIDC_AUDIENCE`, and `AEGISX_OIDC_JWKS_URL` for the API application registration. The issuer must provide RS256 access tokens with an application-specific audience and a `roles` array containing `AegisX.Operator` or `AegisX.Reviewer`. Configure Keycloak to emit these claims if it is your identity provider. Supply the access token as the bearer credential. The issuer and subject are recorded in workflow events. A subject with both roles still requires a different subject to decide its proposal. The API authorizes all workflows in this deployment by application role.

### Model inference

Install `requirements-models.txt` for a Python-hosted API, then run `python -m app.semantic` to cache the pinned model weights. Start the API with `AEGISX_SEMANTIC_INFERENCE=1` in the same environment. Submit `{"action_description":"..."}` to the semantic-check endpoint for DeBERTa NLI probabilities, BGE cosine similarity, and model revisions. The endpoint reports advisory signals. Authorization remains governed by the verified contract and reviewer decisions. Calibrate thresholds on labeled data before using these scores for automatic routing. The standard API Docker image omits the optional model dependencies and weights.

For Azure, build `Dockerfile.models` and set `enableSemanticInference=true` in `infra/app.bicep`. The image caches pinned weights and checks CPU inference at build time. Startup runs both models before serving traffic. `GET /health/capabilities` reports whether startup inference succeeded.

### MCP and recovery

Set `AEGISX_MCP_URL` to a trusted Streamable HTTP MCP server and supply `AEGISX_MCP_TOKEN` if it requires bearer authentication. The server must expose `read_incident(incident_ref)` with structured output `{"incident_ref":"INC001","status":"open"}`. Set `incident_ref` when creating the workflow to bind all its read-only goals to one external incident. Use only a connector credential scoped to authorized incident reads. Action callers supply neither the tool URL nor the credential. External resolution is outside the connector contract.

If a proposal is blocked, `/recover` traverses the target's dependency graph and executes at most one eligible read-only goal. The API records an escalation when the read cannot be reconciled or no eligible read exists. The caller or orchestrator initiates recovery with the blocked revision and a request ID. Recovery keeps the existing approval gate in force.

`infra/itsm-mcp.bicep` deploys a private Azure acceptance-test service with seeded open and resolved incidents (`INC-SANDBOX-01` and `INC-SANDBOX-02`). The server and API reference the same bearer secret in Key Vault. Configure the gateway with the module's `mcpUrl` output. This service uses synthetic incident data.

The shadow endpoint accepts the same proposal shape as the live endpoint and evaluates the same policy at the expected workflow revision. The database transaction is read-only. The response reports `eligible`, `review_required`, or `blocked`. It includes the contract hash and revision for comparison with the caller's observed decision. It performs no tool action and creates no workflow event.

### Level 3 sandbox integration

With Docker and Ollama running locally and `qwen3:4b-instruct` installed, run `./sandbox/run.ps1` from the project directory. The runner starts a dedicated PostgreSQL and API stack, runs a Streamable HTTP MCP fixture inside the sandbox, and invokes a real model through Ollama. The model proposes a read action, and the AegisX gateway checks the stored contract before calling the MCP server. The agent uses the verified observation for its report. The run checks a normal read, recovery after an injected connector failure, idempotent replay, the persisted evidence chain, and denial of an out-of-scope action.

Set `AEGISX_SANDBOX_MODEL` to use a different installed Ollama model that supports tool calls and structured output. The Level 3 scenarios use synthetic incident data and a read-only connector. The runner stops the sandbox containers at exit and preserves the PostgreSQL volume.

### EnterpriseOps-Gym verifier replay

Check out [EnterpriseOps-Gym](https://github.com/ServiceNow/EnterpriseOps-Gym) at commit `271f2c357f763376997dfd16807fcde2474ae41b`. Run `python tests/gym_verifier.py <checkout-directory>` to replay the original SQL verifiers for one pinned ITSM task against three isolated database states. The replay checks whether the verifier rejects unchanged and partial states and accepts the complete state. It uses SQLite fixtures and does not run the upstream LLM orchestrator or exercise its state-changing tools.

### EnterpriseOps-Gym upstream baseline

`python tests/gym_suite.py <results-directory>` materializes the oracle tasks for all eight domains and writes a manifest with the pinned dataset and exact task counts. The pinned oracle split has 649 tasks. Install `datasets` to prepare the suite.

Use the pinned upstream checkout to run the benchmark. Install its dependencies and the selected model provider extra. The pinned runner also imports `aiohttp`, `nest-asyncio`, and `mcp`, which may need to be installed in its virtual environment. Extract `gym_dbs.zip` under the checkout and start the benchmark MCP services on the localhost ports specified by the task files. The services must be dedicated to the benchmark because the evaluator resets their databases. Use an LLM configuration file outside version control. For a local OpenAI-compatible model endpoint, the upstream runner accepts the `vllm` provider.

```powershell
<gym-venv-python> tests/gym_suite.py <results-directory> --gym <pinned-checkout> --llm-config <llm-config.json> --runs 1
```

The wrapper checks for missing result files before invoking upstream scoring. This produces an upstream baseline. A paired AegisX benchmark requires instrumenting the upstream tool executor to submit comparable policy decisions and recording both runs.

The live ITSM smoke run used the upstream evaluator, its ITSM MCP container, and the local `qwen3-4b-16k:latest` model on task `task_20251212_172511_458_e6427839_47076c15`. It completed one model run, and neither of its two original SQL verifiers passed. This records one baseline task. It provides no full-suite score.

## Deploy the pilot on Azure

The template deploys the HTTPS API and console as a single Azure Container App. It takes an existing Container Apps environment, Azure Container Registry, Key Vault, a user-assigned managed identity, and a privately reachable Azure Database for PostgreSQL Flexible Server. The identity needs image pull permission and permission to read the three Key Vault secrets. The environment needs private DNS resolution and network reachability to PostgreSQL. [Container Apps secret references](https://learn.microsoft.com/en-us/azure/container-apps/manage-secrets) · [PostgreSQL private networking](https://learn.microsoft.com/azure/postgresql/network/concepts-networking-private)

1. Apply `db/001_initial.sql` and `db/002_workflows.sql` in order with a migration owner from a host that can reach the database. On a previously initialized database apply only the missing migration. Grant a dedicated runtime role database connection, schema usage, SELECT and INSERT on its tables, UPDATE on `incidents.status`, and UPDATE on `workflows.revision`, `status`, `incident_status`, `completed_goals`, and `pending`. Keep table ownership with the migration role.
2. Store the runtime connection string in Key Vault with TLS hostname verification (`sslmode=verify-full` and a trusted root bundle, for example `sslrootcert=/etc/ssl/certs/ca-certificates.crt` when it contains the required issuer). Store independent randomly generated operator and reviewer keys, each at least 32 characters, as separate secrets.
3. Build the Dockerfile, push the image to Azure Container Registry, and supply its digest reference and the resource identifiers in the following command. Use an app location matching the Container Apps environment.

```powershell
az deployment group create --resource-group <app-resource-group> --template-file infra/app.bicep `
  --parameters location=<region> environmentId=<environment-resource-id> image=<registry/image@sha256:digest> `
    registryServer=<registry-hostname> identityId=<managed-identity-resource-id> `
    databaseSecretUri=<database-key-vault-secret-uri> apiKeySecretUri=<api-key-key-vault-secret-uri> `
    reviewerKeySecretUri=<reviewer-key-vault-secret-uri> `
  --query properties.outputs.baseUrl.value -o tsv
```

Use the returned base URL to check `/health/ready`. Run the smoke test against a dedicated pilot environment by setting `AEGISX_BASE_URL` and both keys. The test creates synthetic contracts and workflows.
For individual identity in Azure, pass `authMode=oidc` with `oidcIssuer`, `oidcAudience`, and `oidcJwksUrl`. To configure an MCP service, pass `mcpUrl` and, for bearer authentication, `mcpTokenSecretUri`.

### Production release with a private database

Deploy `infra/foundation.bicep` with a secure PostgreSQL bootstrap password. The foundation creates a VNet-integrated Container Apps environment, a private PostgreSQL server and database, a Key Vault, and distinct runtime and migration identities. Store a DSN for `aegisx_runtime` with a new password and verified TLS in Key Vault using `infra/runtime-secret.bicep`. Build the Docker image in your registry and resolve its digest. Configure a tenant-specific Entra application registration with v2 access tokens and assign the operator and reviewer roles to the intended principals.

Generate a random admin key of at least 32 characters that differs from every other key, and store it as its own secret in the foundation vault. Pass its URI as `-AdminKeySecretUri` to enable the admin API.

Run `infra/release.ps1` with the resource group, registry, image digest, runtime secret URI, issuer, audience, and JWKS URL. Add `-AdminKeySecretUri`, `-PendingTtlSeconds`, `-AnchorRetentionDays`, `-SkipAnchor` and `-VerifyAnchor` as needed. It grants access to the named secrets, runs the private migration job, waits for success, deploys the OIDC-only API, checks its readiness and the new endpoints, then deploys the anchor storage and hourly anchor job from `infra/anchor.bicep`. `-VerifyAnchor` also starts the job once and requires success. It is opt-in because a new role assignment can take minutes to apply. The migration uses a checksum journal and a database transaction lock on a fresh production database. An older database already initialized outside the migration runner needs its migration history reconciled before running this job.

Set `AEGISX_BASE_URL` and run `python tests/deployment_smoke.py` to check the deployed ingress, workflow console, API schema, and token rejection. Set `AEGISX_ADMIN_KEY` as well to onboard two throwaway tenants and check key authentication and isolation. The test revokes their keys and suspends them afterwards, because tenants cannot be deleted. Set `AEGISX_OPERATOR_TOKEN` and `AEGISX_REVIEWER_TOKEN` to tokens from distinct authorized identities to run the authenticated synthetic workflow as part of the same check.

For browser sign-in, register a single-page app with the production `/workflows` redirect URI and authorize it for the API's delegated `access_as_user` scope. Pass its application ID as `browserClientId`. The console uses Microsoft Entra authorization code flow with PKCE. The API still enforces separate operator and reviewer app roles. [Microsoft authentication flows](https://learn.microsoft.com/en-us/entra/msal/msal-authentication-flows)

### GitHub Actions

`.github/workflows/ci.yml` validates every Bicep template, then starts the Compose stack and runs the smoke, identity, tenancy, recovery, anchoring and fault suites. It uploads the fault report. `.github/workflows/deploy.yml` runs that workflow first. It then runs on every push to `main` and on manual dispatch. It signs in with `azure/login` using OIDC, builds the image with `az acr build` tagged with the commit SHA, resolves the digest, runs `infra/release.ps1` and then `tests/deployment_smoke.py`.

Set these as variables on a GitHub environment named `production`: `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, `AZURE_ACR_NAME`, `AEGISX_DATABASE_SECRET_URI`, `AEGISX_ADMIN_KEY_SECRET_URI`, `AEGISX_OIDC_ISSUER`, `AEGISX_OIDC_AUDIENCE` and `AEGISX_OIDC_JWKS_URL`. None is a secret. Create an Entra app registration or user-assigned identity with a federated credential for subject `repo:<owner>/<repo>:environment:production`. It needs Contributor on the resource group, permission to create role assignments there (for example User Access Administrator), `AcrPush` on the registry, and Key Vault Secrets User on the admin key secret.

`infra/monitoring.bicep` provisions Azure Monitor metrics alerts for HTTP 5xx responses, restart count, and average response latency. The default thresholds are initial values. Pass an approved `actionGroupId` for notifications.

## Architecture decision

Use one FastAPI application backed by PostgreSQL. FastAPI follows the brief's proposed Python stack and generates OpenAPI from the implemented contract. A separate gateway, worker, and evidence service would introduce network and consistency boundaries before any external adapter needs them. Revisit the split when adapters need independent credentials, scaling, or release schedules.

```mermaid
erDiagram
    CONTRACTS ||--|| INCIDENTS : scopes
    CONTRACTS ||--o{ DECISIONS : records
```

The incident row lock serializes operations per contract. Policy decisions, synthetic state changes, and evidence commit in one database transaction. The verifier reads the resulting database state independently of any proposed action's success claim. A contract version of 1 is fixed at creation in this slice.

Each tenant's callers are trusted with that tenant's data only. The shared keys map to the `default` tenant and keep separate operator and reviewer roles. In v2, policy checks are derived from explicit goal bindings, permissions, completed prerequisites, and the current workflow revision. Z3 checks whether these constraints hold together. Goal instructions are retained as context. The simulator executes registered incident actions and evaluates their postconditions against PostgreSQL.

Tenant isolation, pending-proposal expiry, explicit compensation and independent evidence anchoring are implemented. Remaining production milestones include deployment against real identity and ITSM services, semantic score calibration, the existing injection-detector integration, durable distributed recovery, and full agent evaluation in EnterpriseOps-Gym. The current JavaScript console exercises the API workflow.
