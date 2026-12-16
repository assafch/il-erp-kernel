// BH-93 class: every column of schema ledger where a client (request) role can write free text or JSON.
// Shared by tests/bughunt/bh-93-94-zero-pan-forms-and-metadata.test.ts and the class report of migration 0811.
//   A column is in the class when its type holds text (text, varchar, bpchar, json, jsonb, text[], varchar[]) and
//   (a) a request role holds INSERT or UPDATE on it, or
//   (b) its table is a write target (INSERT INTO / UPDATE / ON CONFLICT DO UPDATE) of a function that a gateway-reachable
//       SECURITY DEFINER function reaches through any chain of calls (or of that definer itself).
//   Triggers that write other tables count as well: a trigger function on a table of the class that writes another table
//   extends the class (fixed point).
import type { Client } from 'pg';

export const REQUEST_ROLES = ['il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post',
  'il_erp_cpa_auditor', 'il_erp_preview'];
const GATEWAY_REACHABLE = new Set([...REQUEST_ROLES, 'il_erp_gateway', 'PUBLIC']);
export const TEXT_TYPES = ['text', 'character varying', 'character', 'json', 'jsonb', 'text[]', 'character varying[]'];

export interface ClassColumn {
  table: string; column: string; type: string; maxChars: number | null; generated: boolean; via: 'grant' | 'definer';
}

type Fn = { oid: number; name: string; src: string; sd: boolean; trig: boolean; grantees: string[]; textArg: boolean };

/** Tables written by the body of a function (INSERT INTO x / UPDATE x / MERGE INTO x), lower case, schema dropped. */
function writes(src: string): string[] {
  const out = new Set<string>();
  const s = src.replace(/--[^\n]*/g, ' ');
  for (const m of s.matchAll(/\b(?:INSERT\s+INTO|UPDATE|MERGE\s+INTO)\s+(?:ONLY\s+)?(?:ledger\.)?"?([a-z_][a-z0-9_]*)"?/gi)) {
    out.add(m[1]!.toLowerCase());
  }
  return [...out];
}

export async function loadZeroPanClass(c: Client): Promise<ClassColumn[]> {
  const fns = (await c.query<Fn>(`
    SELECT p.oid::int AS oid, p.proname::text AS name, p.prosrc AS src, p.prosecdef AS sd,
           p.prorettype = 'trigger'::regtype AS trig,
           EXISTS (SELECT 1 FROM unnest(p.proargtypes::oid[]) t
                    WHERE format_type(t, NULL) IN ('text','character varying','character','json','jsonb','text[]','character varying[]','jsonb[]')
                       OR (SELECT typrelid FROM pg_type WHERE oid = t) <> 0) AS "textArg",
           ARRAY(SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END
                   FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE a.privilege_type = 'EXECUTE') AS grantees
      FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.prokind IN ('f','p')`)).rows;
  const tables = new Set((await c.query<{ t: string }>(
    `SELECT relname::text t FROM pg_class WHERE relnamespace = 'ledger'::regnamespace AND relkind IN ('r','p')`)).rows.map((r) => r.t));
  const names = new Set(fns.map((f) => f.name));
  const byName = new Map<string, Fn[]>();
  for (const f of fns) byName.set(f.name, [...(byName.get(f.name) ?? []), f]);
  const callees = new Map<number, string[]>();
  for (const f of fns) {
    const s = new Set<string>();
    for (const m of f.src.matchAll(/[A-Za-z_][A-Za-z0-9_]*(?=\s*\()/g)) if (names.has(m[0]) && m[0] !== f.name) s.add(m[0]);
    callees.set(f.oid, [...s]);
  }
  // functions reachable from a gateway-reachable definer
  const reach = new Set<number>();
  // a client passes free text only through a text / JSON (or row-typed) argument of a gateway-reachable definer
  const stack = fns.filter((f) => f.sd && f.textArg && f.grantees.some((g) => GATEWAY_REACHABLE.has(g)));
  while (stack.length) {
    const f = stack.pop()!;
    if (reach.has(f.oid)) continue;
    reach.add(f.oid);
    for (const n of callees.get(f.oid)!) for (const g of byName.get(n) ?? []) if (!reach.has(g.oid)) stack.push(g);
  }
  const definerTables = new Set<string>();
  for (const f of fns) if (reach.has(f.oid)) for (const t of writes(f.src)) if (tables.has(t)) definerTables.add(t);

  const cols = (await c.query<{ t: string; col: string; typ: string; maxc: number | null; gen: boolean; grant: boolean }>(`
    SELECT c.relname::text t, a.attname::text col, format_type(a.atttypid, NULL) typ, a.attgenerated <> '' AS gen,
           CASE WHEN a.atttypid IN ('varchar'::regtype, 'bpchar'::regtype) AND a.atttypmod > 4 THEN a.atttypmod - 4 END AS maxc,
           EXISTS (SELECT 1 FROM unnest($1::text[]) r
                    WHERE has_column_privilege(r, c.oid, a.attname, 'INSERT') OR has_column_privilege(r, c.oid, a.attname, 'UPDATE')) AS grant
      FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
     WHERE c.relnamespace = 'ledger'::regnamespace AND c.relkind IN ('r','p') AND format_type(a.atttypid, NULL) = ANY ($2)
     ORDER BY 1, a.attnum`, [REQUEST_ROLES, TEXT_TYPES])).rows;
  // (c) trigger functions on a class table that write other tables extend the class (fixed point)
  const trigWrites = new Map<string, string[]>();
  for (const r of (await c.query<{ t: string; fn: number }>(`
      SELECT tg.tgrelid::regclass::text t, tg.tgfoid::int fn FROM pg_trigger tg
       WHERE NOT tg.tgisinternal AND tg.tgrelid::regclass::text LIKE 'ledger.%'`)).rows) {
    const f = fns.find((x) => x.oid === r.fn);
    if (!f) continue;
    const t = r.t.replace(/^ledger\./, '');
    trigWrites.set(t, [...(trigWrites.get(t) ?? []), ...writes(f.src).filter((w) => tables.has(w))]);
  }
  const classTables = new Set<string>([...definerTables, ...cols.filter((x) => x.grant).map((x) => x.t)]);
  for (let changed = true; changed;) {
    changed = false;
    for (const t of [...classTables]) for (const w of trigWrites.get(t) ?? []) if (!classTables.has(w)) { classTables.add(w); changed = true; }
  }
  return cols.filter((x) => x.grant || classTables.has(x.t))
    .map((x) => ({ table: x.t, column: x.col, type: x.typ, maxChars: x.maxc, generated: x.gen, via: x.grant ? 'grant' : 'definer' }));
}

/** Columns that ledger.tg_r3_feed_tx_validate scans with contains_card_pan (0750 header; raw_payload as text). */
export const FEED_GUARDED = ['description_raw', 'description_norm', 'counterparty_raw', 'entry_reference', 'bank_op_code', 'raw_payload'];

export type Verdict = 'GUARDED' | 'CANNOT_SHORT' | 'CANNOT_GENERATED' | 'OPEN';

/** GUARDED: a BEFORE INSERT OR UPDATE row trigger runs ledger.tg_zero_pan_guard on the table (it scans every column of the
 *  text types), or the column is one of the feed columns above. CANNOT: the column holds fewer than 13 characters (no
 *  card number fits), or the database computes it. OPEN: none of these. */
export async function classifyZeroPanClass(c: Client): Promise<Array<ClassColumn & { verdict: Verdict }>> {
  const cls = await loadZeroPanClass(c);
  const guarded = new Set((await c.query<{ t: string }>(`
    SELECT DISTINCT tg.tgrelid::regclass::text t FROM pg_trigger tg
     WHERE tg.tgfoid = 'ledger.tg_zero_pan_guard'::regproc AND tg.tgenabled <> 'D'
       AND (tg.tgtype & 1) = 1 AND (tg.tgtype & 2) = 2 AND (tg.tgtype & 4) = 4 AND (tg.tgtype & 16) = 16`)).rows
    .map((r) => r.t.replace(/^ledger\./, '')));
  const feed = (await c.query<{ n: string }>(`
    SELECT count(*) n FROM pg_trigger WHERE tgrelid = 'ledger.bank_feed_transactions'::regclass
       AND tgfoid = 'ledger.tg_r3_feed_tx_validate'::regproc AND tgenabled <> 'D'`)).rows[0]!.n !== '0';
  return cls.map((x) => ({
    ...x,
    verdict: guarded.has(x.table) || (feed && x.table === 'bank_feed_transactions' && FEED_GUARDED.includes(x.column)) ? 'GUARDED'
      : x.maxChars !== null && x.maxChars < 13 ? 'CANNOT_SHORT'
        : x.generated ? 'CANNOT_GENERATED' : 'OPEN',
  }));
}
