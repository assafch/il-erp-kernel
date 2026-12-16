# Day-One Operator Runbook (`il-erp-kernel`)

This runbook defines how operators start the runtime processes, issue personal API keys (`C-25(b)`), and run bound manual sessions in PostgreSQL during day-one operations.

---

## 1. Process Launchers

Run every process with an explicit database URL. Never use a default database URL.

### 1.1 REST Gateway (`il_erp_gateway`)

The gateway serves REST API v1 and console routes. It connects as `il_erp_gateway` (`LOGIN NOINHERIT`).

```bash
export DATABASE_URL="postgresql://il_erp_gateway:<password>@<db-host>:5439/<db-name>"
export HOST="127.0.0.1"
export PORT="3000"
export TRUST_PROXY=""                  # Set to reverse-proxy CIDRs if behind TLS proxy
export BUILD_ID="v1.0.0-20270103"
export SECURITY_DRAIN_INTERVAL_MS="5000"

npx tsx src/bin/gateway.ts
```

Verify liveness and readiness:

```bash
curl -fsS http://127.0.0.1:3000/healthz
curl -fsS http://127.0.0.1:3000/readyz
```

Stop cleanly with `SIGTERM` or `SIGINT`. The gateway drains in-flight requests and closes the pool before exit.

### 1.2 MCP Server (`il_erp_gateway` + `AGENT` key)

Each MCP server instance runs over `stdio` for one expiring `AGENT` key (`sk_agent_live_*` or `sk_agent_test_*`). Operational logs write to `stderr` only; `stdout` carries JSON-RPC frames.

```bash
export DATABASE_URL="postgresql://il_erp_gateway:<password>@<db-host>:5439/<db-name>"
export IL_ERP_AGENT_BEARER="sk_agent_live_<6hex>_<48hex>"
export IL_ERP_AGENT_ID="claude-ops-1"
export IL_ERP_AGENT_SESSION_ID="$(uuidgen)"

npx tsx src/bin/mcp.ts
```

Console-only operations (including `/v1/api-keys` and approval token minting) are never exposed as MCP tools.

### 1.3 Background Worker Host (`il_erp_worker`)

The worker host connects as `il_erp_worker` (`LOGIN NOINHERIT`, migration `1003`). It never shares the `il_erp_gateway` login.

```bash
export WORKER_DATABASE_URL="postgresql://il_erp_worker:<password>@<db-host>:5439/<db-name>"
export WORKER_INTERVAL_MS="5000"
export ENABLE_SECURITY_DRAIN="true"
export ENABLE_WEBHOOK_WORKER="true"
export WEBHOOK_KMS_KEY_HEX="<64-hex-char-aes256-key>"   # Optional; omit if no webhooks configured
export BUILD_ID="v1.0.0-20270103"

npx tsx src/bin/worker.ts
```

At startup, the worker verifies its role memberships (`il_erp_security_writer`, `il_erp_webhook_worker`, `il_erp_backup_verifier`, `il_erp_shaam_worker`, `il_erp_treasury_worker`). Stop cleanly with `SIGTERM` or `SIGINT`.

---

## 2. Personal API Keys (`C-25(b)`)

Every statutory write must identify the human operator who performed it (`C-25(b)`, fields `1233` / `1376`). **Never share one API key between two people.**

### 2.1 Issue a Personal Key via Console REST (`POST /v1/api-keys`)

Requires an active human console session cookie (`__Host-il_erp_session`) with `iam.manage` permission and a WebAuthn step-up completed within the last 15 minutes.

```bash
curl -fsS -X POST "https://console.example.il/v1/api-keys" \
  -H "Content-Type: application/json" \
  -H "Cookie: __Host-il_erp_session=<session_token>" \
  -d '{
    "actor_user_id": "<operator_user_uuid>",
    "tier": "TIER3_POST",
    "key_class": "HUMAN_UI",
    "allowed_channels": ["REST"]
  }'
```

- Save the returned `token` immediately. The kernel stores only its SHA-256 hash (`key_hash`) and never shows the plaintext again.
- The kernel appends an `API_KEY_ISSUED` event to `ledger.audit_events` in the same transaction.
- For an AI agent key, set `"key_class": "AGENT"`, `"allowed_channels": ["MCP"]`, and a mandatory future `"expires_at"` ISO-8601 timestamp.

### 2.2 List Active Keys (`GET /v1/api-keys`)

```bash
curl -fsS "https://console.example.il/v1/api-keys?include_revoked=false" \
  -H "Cookie: __Host-il_erp_session=<session_token>"
```

### 2.3 Revoke a Key Immediately (`POST /v1/api-keys/{id}/revoke`)

```bash
curl -fsS -X POST "https://console.example.il/v1/api-keys/<api_key_uuid>/revoke" \
  -H "Content-Type: application/json" \
  -H "Cookie: __Host-il_erp_session=<session_token>" \
  -d '{ "reason": "Operator role changed / key rotated" }'
```

Revocation takes effect immediately and appends `API_KEY_REVOKED` to `ledger.audit_events`.

---

## 3. Day-One Bound Operator SQL Session

Use this procedure only for low-volume day-one operations that do not yet have a UI screen.

### 3.1 Two-Person Review Rule (Mandatory)

Before running any manual write in production:

1. **Preparer** writes the exact SQL block (with parameter values) into the operations ticket.
2. **Reviewer** (a second person) verifies:
   - Target database name (`LIVE` vs `SANDBOX`).
   - Tenant UUID (`app.tenant_id`).
   - Personal API key belongs to the **Preparer** (never a shared owner key).
   - Monetary amounts are integer `BIGINT` agorot (`100` = `1.00 ILS`).
   - Every write runs inside one explicit `BEGIN ... COMMIT` transaction.
3. **Preparer** runs the reviewed block and attaches the transaction output (document ID, journal entry ID, or audit sequence number) to the ticket.

### 3.2 Bound Session Template (`il_erp_gateway` login)

Connect with `psql` using the `il_erp_gateway` login (never `postgres` or `il_erp_owner` for business writes):

```bash
psql "postgresql://il_erp_gateway:<password>@<db-host>:5439/<db-name>"
```

Run the exact session header inside a transaction:

```sql
BEGIN;

-- 1. Switch to the required tier role for this transaction only.
SET LOCAL ROLE il_erp_tier3_post;

-- 2. Set the tenant RLS context for this transaction only.
SELECT set_config('app.tenant_id', '<tenant_uuid>', true);

-- 3. Bind this transaction to YOUR personal API key (verifies active user & tier).
--    Returns your actor_user_id; confirm it matches your user UUID.
SELECT ledger.bind_authenticated_session('<tenant_uuid>'::uuid, '<your_personal_api_key>') AS actor_user_id;

-- 4. Call the guarded ledger function(s) here.
--    Example (read-only verification):
--    SELECT current_user, ledger.current_tenant_id();

-- 5. Verify the returned result before committing.
--    Use ROLLBACK if anything looks unexpected.
COMMIT;
```

### 3.3 Day-One Rules

- **Never** run `DELETE` or `UPDATE` on posted documents, journal entries, or `audit_events`. Post a linked credit note (`330`) or storno entry instead.
- **Never** use `il_erp_owner` or `postgres` to bypass `l6_guard` or `trg_stamp_actor()`.
- **Never** paste plaintext API keys into chat logs or git commits. Rotate any exposed key immediately via `POST /v1/api-keys/{id}/revoke`.
