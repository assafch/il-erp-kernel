// Layer 6 shared test harness (used by all Layer 6 lanes). 100% synthetic data.
//   seedL6Tenants()            a SANDBOX and a LIVE tenant, each with OWNER + a second approver (BOOKKEEPER) + OPERATOR,
//                              and API keys of every class (AGENT / INTEGRATION / HUMAN_UI)
//   consoleSession()           a console session with or without a fresh WebAuthn step-up (bound to an address, default LOOPBACK)
//   consoleCred() / call()     in-process gateway calls; the client address is the session address / call's clientIp
//   registerApprovalAction()   the plain INSERT a lane's migration does (test-only registrations)
//   mintToken() / approveEndToEnd()  preview -> human console mint -> commit through the real gateway
//   installDummyApprovalTarget() / dummyRouteModule()  a test-only registered action (table, resolver, preview, commit)
import { randomUUID } from 'node:crypto';
import type { Client, Pool } from 'pg';
import { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { z } from 'zod';
import { type Channel, type Credential, type ExecResult, executeOperation } from '../../src/layer5/gateway.js';
import { createMcpServer } from '../../src/layer5/mcp.js';
import { type Operation, OPERATIONS } from '../../src/layer5/operations.js';
import { refuseDryRun, type RouteModule, UUID } from '../../src/layer5/route-kit.js';
import { seedSyntheticTenant } from '../ring1/db-harness.js';
import {
  admin, type ConsoleSession, createApiKey, createConsoleSession, createUser, gatewayPool, http, LOOPBACK, sha, UA, workerPool,
} from '../layer5/l5-harness.js';

export { admin, type ConsoleSession, createApiKey, createConsoleSession, createUser, gatewayPool, http, LOOPBACK, sha, UA, workerPool };

export interface L6Key {
  id: string;
  token: string;
}

export interface L6Tenant {
  tenantId: string;
  env: 'LIVE' | 'SANDBOX';
  vatId: string;
  ownerId: string;
  /** second approver: an active BOOKKEEPER (OWNER / BOOKKEEPER are the only roles that may mint) */
  approverId: string;
  operatorId: string;
  keys: {
    /** sk_agent_*: MCP-only, expiring, TIER3_POST, actor = a dedicated BOOKKEEPER user */
    agent: L6Key;
    agentUserId: string;
    /** INTEGRATION, REST + MCP, TIER3_POST, actor = OWNER */
    integration: L6Key;
    /** INTEGRATION, REST only, TIER2_DRAFT, actor = OPERATOR (a requester that is neither owner nor approver) */
    operatorIntegration: L6Key;
    /** HUMAN_UI, REST only, TIER2_DRAFT, actor = OWNER */
    humanUi: L6Key;
  };
}

/** Valid synthetic Israeli VAT ids (check digit OK). Each test file has its own database, so they can be reused. */
export const L6_VAT = { sandbox: '510000037', live: '510000045' } as const;

export async function seedL6Tenant(db: string, env: 'LIVE' | 'SANDBOX', vatId: string, legalName: string): Promise<L6Tenant> {
  const t = await seedSyntheticTenant(db, { environment: env, vatId, legalName });
  const base = { tenantId: t.tenantId, env };
  const approverId = await createUser(db, base, 'BOOKKEEPER', 'apprv');
  const agentUserId = await createUser(db, base, 'BOOKKEEPER', 'agent');
  const agent = await createApiKey(db, base, agentUserId, { keyClass: 'AGENT', tier: 'TIER3_POST' });
  const integration = await createApiKey(db, base, t.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  const operatorIntegration = await createApiKey(db, base, t.operatorId, {
    keyClass: 'INTEGRATION', tier: 'TIER2_DRAFT', channels: ['REST'],
  });
  const humanUi = await createApiKey(db, base, t.ownerId, { keyClass: 'HUMAN_UI', tier: 'TIER2_DRAFT', channels: ['REST'] });
  return {
    tenantId: t.tenantId, env, vatId, ownerId: t.ownerId, approverId, operatorId: t.operatorId,
    keys: { agent, agentUserId, integration, operatorIntegration, humanUi },
  };
}

export async function seedL6Tenants(db: string): Promise<{ sandbox: L6Tenant; live: L6Tenant }> {
  const sandbox = await seedL6Tenant(db, 'SANDBOX', L6_VAT.sandbox, 'חברה סינתטית ארגז חול בע"מ');
  const live = await seedL6Tenant(db, 'LIVE', L6_VAT.live, 'חברה סינתטית חיה בע"מ');
  return { sandbox, live };
}

/**
 * Console session. stepup: true = a WebAuthn step-up verified now (TIER3_POST for OWNER / BOOKKEEPER, solo-owner mint).
 * ip: the address the session is bound to (default LOOPBACK); send requests with consoleCred(s, the same ip).
 */
export function consoleSession(
  db: string,
  t: L6Tenant,
  userId: string,
  o: { stepup?: boolean; mfa?: 'WEBAUTHN' | 'TOTP'; ip?: string } = {},
): Promise<ConsoleSession> {
  return createConsoleSession(db, t, userId, {
    mfa: o.mfa ?? 'WEBAUTHN', stepup: o.stepup ? 'WEBAUTHN' : null, ...(o.ip ? { ip: o.ip } : {}),
  });
}

/** The console credential as the gateway sees it: ip is both the session-binding and the client address. */
export const consoleCred = (s: ConsoleSession, ip: string = LOOPBACK): Credential => ({
  kind: 'CONSOLE_SESSION', sessionToken: s.token, ip, userAgent: UA,
});
export const keyCred = (k: L6Key | string): Credential => ({ kind: 'API_KEY', bearer: typeof k === 'string' ? k : k.token });

/**
 * Runs one operation through the real gateway (auth -> begin_request(client_ip) -> channel rules -> role -> function).
 * clientIp: the edge address (default: the console credential's ip, else the gateway's LOCAL_PEER).
 */
export function call(
  pool: Pool,
  cred: Credential,
  channel: Channel,
  op: Operation,
  input: Record<string, unknown>,
  idemKey: string | null = op.write ? randomUUID() : null,
  clientIp?: string,
): Promise<ExecResult> {
  return executeOperation(pool, cred, channel,
    { agentId: channel === 'MCP' ? 'synthetic-agent' : undefined, ...(clientIp ? { clientIp } : {}) }, op, input,
    op.write ? { key: idemKey ?? undefined, method: channel === 'MCP' ? 'MCP' : 'POST', path: `test:${op.name}` } : null);
}

/** What a lane's migration does to register an action type (test-only rows use migration name 9999_test_only.sql). */
export async function registerApprovalAction(
  db: string,
  o: { actionType: string; resolver: string; consoleOnly?: boolean; allowedApproverRoles?: string[] | null; migration?: string },
): Promise<void> {
  await admin(db, (c) => c.query(
    `INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles, registered_in_migration)
     VALUES ($1, $2, $3, $4, $5)`,
    [o.actionType, o.resolver, o.consoleOnly ?? true, o.allowedApproverRoles ?? null, o.migration ?? '9999_test_only.sql'],
  ));
}

/**
 * TEST DATABASE ONLY: adds test action types to approval_tokens_action_type_check (superset rebuild, as the migrations
 * do). Use names like 'L6T_<X>' so a test never collides with a type a lane registers in a migration.
 */
export async function allowTestActionTypes(db: string, types: string[]): Promise<void> {
  for (const ty of types) if (!/^[A-Z][A-Z0-9_]{2,63}$/.test(ty)) throw new Error(`bad action type ${ty}`);
  const list = `ARRAY[${types.map((ty) => `'${ty}'`).join(',')}]::text[]`;   // validated above: [A-Z0-9_] only
  await admin(db, (c) => c.query(`
    DO $$
    DECLARE v_def text; v_vals text[]; v_new text;
    BEGIN
      SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
       WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check';
      IF v_def ~ '''\\{[A-Z0-9_,]+\\}''' THEN
        v_vals := string_to_array((regexp_match(v_def, '''\\{([A-Z0-9_,]+)\\}'''))[1], ',');
      ELSE
        SELECT array_agg(m[1] ORDER BY ord) INTO v_vals FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
      END IF;
      FOREACH v_new IN ARRAY ${list} LOOP
        IF NOT v_new = ANY (v_vals) THEN v_vals := v_vals || v_new; END IF;
      END LOOP;
      ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
      EXECUTE format('ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type = ANY (%L::text[]))', v_vals);
    END $$;`));
}

/** Human console mint (approval_mint over channel CONSOLE) from `ip`. Returns the approval_token_id. */
export async function mintToken(pool: Pool, approver: ConsoleSession, previewId: string, ttlSeconds?: number,
  ip: string = LOOPBACK): Promise<string> {
  const r = await call(pool, consoleCred(approver, ip), 'CONSOLE', OPERATIONS.approval_mint,
    ttlSeconds === undefined ? { preview_id: previewId } : { preview_id: previewId, ttl_seconds: ttlSeconds });
  return (r.body as { approval_token_id: string }).approval_token_id;
}

export interface Step {
  cred: Credential;
  channel: Channel;
  op: Operation;
  input: Record<string, unknown>;
}

/** preview -> approver mints in the console -> commit (input gets approval_token_id). Returns every intermediate result. */
export async function approveEndToEnd(
  pool: Pool,
  o: { preview: Step; approver: ConsoleSession; approverIp?: string; commit: Step },
): Promise<{ preview: Record<string, unknown>; tokenId: string; commit: ExecResult }> {
  const pv = await call(pool, o.preview.cred, o.preview.channel, o.preview.op, o.preview.input);
  const preview = pv.body as Record<string, unknown>;
  const tokenId = await mintToken(pool, o.approver, preview.preview_id as string, undefined, o.approverIp);
  const commit = await call(pool, o.commit.cred, o.commit.channel, o.commit.op, { ...o.commit.input, approval_token_id: tokenId });
  return { preview, tokenId, commit };
}

/**
 * In-process MCP client for `bearer` with an explicit module list (default server uses ROUTE_MODULES).
 * clientIp: the transport peer the server reports (default: the gateway's LOCAL_PEER, as for a stdio transport).
 */
export async function connectAgentWith(pool: Pool, bearer: string, modules: readonly RouteModule[], clientIp?: string) {
  const server = createMcpServer({
    pool, bearer, agentId: 'synthetic-agent', agentSessionId: randomUUID(), modules, ...(clientIp ? { clientIp } : {}),
  });
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  await server.connect(serverT);
  const client = new McpClient({ name: 'synthetic-agent', version: '0.0.1' });
  await client.connect(clientT);
  const callTool = async (name: string, args: Record<string, unknown>) => {
    const r = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: Array<{ type: string; text: string }> };
    return { ok: !r.isError, body: JSON.parse(r.content[0]!.text) as Record<string, unknown> };
  };
  return { client, call: callTool, close: async () => { await client.close(); await server.close(); } };
}

/**
 * Raw gateway-role transaction with a bound request context (always rolled back). Errors keep their SQLSTATE.
 * Uses the 7-argument begin_request() with LOOPBACK as the client address, like the gateway.
 */
export async function rawInRequest<T>(
  pool: Pool,
  cred: { kind: 'API_KEY'; key: L6Key } | { kind: 'CONSOLE_SESSION'; session: ConsoleSession },
  channel: Channel,
  role: string | null,
  fn: (c: import('pg').PoolClient) => Promise<T>,
): Promise<T> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    let id: string;
    if (cred.kind === 'API_KEY') {
      const prefix = cred.key.token.slice(0, cred.key.token.lastIndexOf('_'));
      id = (await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`,
        [prefix, sha(cred.key.token)])).rows[0]!.api_key_id;
    } else {
      id = (await c.query<{ console_session_id: string }>(
        `SELECT console_session_id FROM ledger.authenticate_console_session($1,$2,$3)`,
        [sha(cred.session.token), sha(LOOPBACK), sha(UA)])).rows[0]!.console_session_id;
    }
    await c.query(`SELECT * FROM ledger.begin_request($1, $2, $3, $4, $5, NULL, $6::inet)`,
      [cred.kind, id, randomUUID(), channel, channel === 'MCP' ? 'synthetic-agent' : null, LOOPBACK]);
    if (role) await c.query(`SET LOCAL ROLE ${role}`);
    return await fn(c);
  } finally {
    await c.query('ROLLBACK').catch(() => undefined);
    c.release();
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Test-only registered action: a tiny target table with a revision, its resolver, a preview and a commit function.
// Installed into the TEST database only; it never ships as a migration.
// ---------------------------------------------------------------------------------------------------------------------
export const DUMMY_SQL = `
CREATE TABLE ledger._l6t_targets (
  id         uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id  uuid NOT NULL REFERENCES ledger.tenants(id),
  body       text NOT NULL,
  revision   bigint NOT NULL DEFAULT 0,
  created_by uuid NOT NULL,
  commits    integer NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id)
);
ALTER TABLE ledger._l6t_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger._l6t_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger._l6t_targets FOR ALL
  USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id());
ALTER TABLE ledger._l6t_targets OWNER TO il_erp_owner;
REVOKE ALL ON ledger._l6t_targets FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger._l6t_targets TO il_erp_guard;

CREATE FUNCTION ledger._l6t_bump() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, ledger AS $$
BEGIN NEW.revision := OLD.revision + 1; RETURN NEW; END $$;
CREATE TRIGGER trg_l6t_bump BEFORE UPDATE ON ledger._l6t_targets FOR EACH ROW EXECUTE FUNCTION ledger._l6t_bump();

CREATE FUNCTION ledger._l6t_resolve(p_tenant_id uuid, p_target_id uuid, OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
BEGIN
  SELECT x.revision, x.created_by INTO target_revision, created_by
    FROM ledger._l6t_targets x WHERE x.tenant_id = p_tenant_id AND x.id = p_target_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: dummy target %', p_target_id USING ERRCODE = 'P0002';
  END IF;
END $$;

CREATE FUNCTION ledger._l6t_payload(p_action_type text, p_target_id uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
  SELECT jsonb_build_object('kind', 'L6_TEST_DUMMY', 'action_type', p_action_type, 'target_id', x.id, 'body', x.body)
    FROM ledger._l6t_targets x WHERE x.id = p_target_id AND x.tenant_id = ledger.current_tenant_id()
$$;

CREATE FUNCTION ledger._l6t_preview(p_action_type text, p_target_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
BEGIN
  RETURN ledger.approval_preview_open(p_action_type, p_target_id,
           COALESCE(ledger._l6t_payload(p_action_type, p_target_id), '{}'::jsonb));
END $$;

CREATE FUNCTION ledger._l6t_commit(p_action_type text, p_target_id uuid, p_approval_token_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
DECLARE
  c ledger.request_context;
  t ledger._l6t_targets;
BEGIN
  c := ledger.l5_ctx();
  SELECT * INTO t FROM ledger._l6t_targets x WHERE x.tenant_id = c.tenant_id AND x.id = p_target_id FOR UPDATE;
  IF t.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: dummy target %', p_target_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.require_human_approval(p_action_type, p_target_id, p_approval_token_id,
                                        ledger.jcs_sha256(ledger._l6t_payload(p_action_type, p_target_id)));
  PERFORM ledger.require_human_approval(p_action_type, p_target_id);   -- the 2-arg gate now sees the consumed token
  UPDATE ledger._l6t_targets x SET commits = x.commits + 1 WHERE x.tenant_id = c.tenant_id AND x.id = t.id;
  RETURN jsonb_build_object('target_id', p_target_id::text, 'committed', true, 'approval_token_id', p_approval_token_id::text);
END $$;

DO $$
DECLARE f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger._l6t_bump()'::regprocedure, 'ledger._l6t_resolve(uuid,uuid)'::regprocedure,
      'ledger._l6t_payload(text,uuid)'::regprocedure, 'ledger._l6t_preview(text,uuid)'::regprocedure,
      'ledger._l6t_commit(text,uuid,uuid)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger._l6t_preview(text,uuid) TO il_erp_preview;
GRANT EXECUTE ON FUNCTION ledger._l6t_commit(text,uuid,uuid) TO il_erp_tier3_post;
`;

export const DUMMY_RESOLVER = 'ledger._l6t_resolve(uuid,uuid)';

export async function installDummyApprovalTarget(db: string): Promise<void> {
  await admin(db, (c) => c.query(DUMMY_SQL));
}

export async function dummyTarget(db: string, t: L6Tenant, createdBy: string, body = 'A'): Promise<string> {
  return admin(db, async (c: Client) => {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger._l6t_targets (tenant_id, body, created_by) VALUES ($1,$2,$3) RETURNING id`, [t.tenantId, body, createdBy],
    )).rows[0]!.id;
    await c.query('COMMIT');
    return id;
  });
}

export async function editDummyTarget(db: string, t: L6Tenant, id: string, body: string): Promise<number> {
  return admin(db, async (c: Client) => {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
    const r = await c.query<{ revision: string }>(`UPDATE ledger._l6t_targets SET body = $2 WHERE id = $1 RETURNING revision`, [id, body]);
    await c.query('COMMIT');
    return Number(r.rows[0]!.revision);
  });
}

const actionType = () => z.string().regex(/^[A-Z][A-Z0-9_]{2,63}$/);

/** Test-only route module over the dummy functions: console-only preview + commit, and an MCP-visible preview. */
export function dummyRouteModule(): RouteModule {
  const l6t_dummy_preview: Operation = {
    name: 'l6t_dummy_preview', description: 'TEST ONLY: preview a dummy registered action (console-only).',
    proc: 'ledger._l6t_preview', argTypes: ['text', 'uuid'], roleKind: 'PREVIEW', write: false, mcp: false, consoleOnly: true,
    input: z.object({ action_type: actionType(), target_id: z.uuid() }).strict(),
    toArgs: (i) => [i.action_type, i.target_id],
  };
  const l6t_dummy_commit: Operation = {
    name: 'l6t_dummy_commit', description: 'TEST ONLY: commit a dummy registered action with a console-minted token.',
    // write: false: console sessions have no Idempotency-Key support; the single-use token is the replay guard
    proc: 'ledger._l6t_commit', argTypes: ['text', 'uuid', 'uuid'], roleKind: 'TIER', write: false, mcp: false, consoleOnly: true,
    input: z.object({ action_type: actionType(), target_id: z.uuid(), approval_token_id: z.uuid() }).strict(),
    toArgs: (i) => [i.action_type, i.target_id, i.approval_token_id],
  };
  const l6t_dummy_agent_preview: Operation = {
    ...l6t_dummy_preview, name: 'l6t_dummy_agent_preview', consoleOnly: false, mcp: true,
    description: 'TEST ONLY: the same preview without the gateway console-only flag (the database still enforces it).',
  };
  return {
    name: 'l6-test-dummy',
    operations: { l6t_dummy_preview, l6t_dummy_commit, l6t_dummy_agent_preview },
    routes: [
      { method: 'POST', pattern: /^\/v1\/previews\/(l6t-dummy)$/, op: l6t_dummy_preview, status: 201,
        input: (_p, q, b) => (refuseDryRun(q, b), b) },
      { method: 'POST', pattern: new RegExp(`^/v1/l6t/targets/(${UUID})/commit$`), op: l6t_dummy_commit,
        input: (p, q, b) => (refuseDryRun(q, b), { ...b, target_id: p[0] }) },
    ],
  };
}

