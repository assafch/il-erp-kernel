// BH-94 (migration 0810): ledger.contains_card_pan finds a card number grouped with any Unicode space, dash or minus form,
// or the ASCII punctuation * | + ; ( ) [ ] { }, and a card number written in any Unicode decimal digits. The BH-72 UUID
// step, the length rule, the IIN table and the Luhn check are kept; on text without the added characters the answer is the
// 0750 answer.
// BH-93 (migration 0811): PUT /v1/metadata/{type}/{id} stored a raw card number in ledger.resource_metadata.metadata_jsonb.
// The zero-PAN trigger now guards resource_metadata and walks every key and value of the JSON, nested too; the route
// answers 422. A catalog pins every client-writable free-text / JSON column as GUARDED, CANNOT (short or generated) or a
// reviewed OPEN list (tests/bughunt/bh-93-zero-pan-open-columns.json).
// Spec: research/05-schema/02-ring2-documents-shaam-spec.md item 6 (REG-17 / REG-23, zero PAN).
// Synthetic data only: public test card numbers and generated values. No randomness: generated corpora use md5 of the row
// number, so every count is the same on every run.
import { readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { Client, type Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRestServer } from '../../src/layer5/rest.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { doc, newItem } from '../ring4/pack-a-harness.js';
import { admin, createApiKey, gatewayPool, http, type L5Fixture, LOOPBACK, seedL5Tenant } from '../layer5/l5-harness.js';
import { classifyZeroPanClass } from './bh-93-zero-pan-class.js';

const DB = 'il_erp_bh93_94_zero_pan_test';
const VISA16 = '4111111111111111'; // public test number
const AMEX15 = '378282246310005'; // public test number
const MC16 = '5555555555554444'; // public test number
const g4 = (s: string) => s.match(/.{1,4}/g)!;
const cp = (n: number) => String.fromCodePoint(n);
const hex = (n: number) => `U+${n.toString(16).toUpperCase().padStart(4, '0')}`;

/** Separators of pass A (0810): joined as a run, every 13..19 digit window tested. */
const SEP_A: number[] = [
  0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x2d, 0x2e, 0x5f, 0x2c, 0x3a, 0x2f,
  0x85, 0xa0, 0xad, 0x1680, ...Array.from({ length: 14 }, (_, i) => 0x2000 + i), 0x2028, 0x2029, 0x202f, 0x205f, 0x2060, 0x3000, 0xfeff,
  0x058a, 0x05be, 0x1400, 0x1806, 0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2e17, 0x2e1a, 0x2e3a, 0x2e3b, 0x2e40, 0x2e5d,
  0x301c, 0x3030, 0x30a0, 0xfe31, 0xfe32, 0xfe58, 0xfe63, 0xff0d, 0x10d6e, 0x10ead,
  0x2212, 0x207b, 0x208b, 0x2796,
  0xff0c, 0xff0e, 0xff0f, 0xff1a, 0xff3f, 0x3001, 0x3002,
];
/** Separators of pass B (0810): they join digit groups only in a card layout (4-4-4-4[-1..4], 4-6-4, 4-6-5). */
const SEP_B: number[] = [0x2a, 0x7c, 0x2b, 0x3b, 0x28, 0x29, 0x5b, 0x5d, 0x7b, 0x7d,
  0xff08, 0xff09, 0xff0a, 0xff0b, 0xff1b, 0xff3b, 0xff3d, 0xff5b, 0xff5c, 0xff5d];
/** Separators of 0750 (the old alphabet). */
const SEP_OLD = ' \t\n\r-._,:/ ‐‑‒–—―';

/** The zero code point of every block of ten Unicode decimal digits (general category Nd) that this Node knows. */
function ndZeros(): number[] {
  const nd = /\p{Nd}/u;
  const zeros: number[] = [];
  for (let c = 0; c <= 0x10ffff; c++) {
    if (c >= 0xd800 && c <= 0xdfff) continue;
    if (nd.test(cp(c)) && (zeros.length === 0 || c >= zeros[zeros.length - 1]! + 10)) zeros.push(c);
  }
  return zeros;
}
const inDigits = (num: string, zero: number) => [...num].map((d) => cp(zero + Number(d))).join('');

let c: Client;
let A: L5Fixture;
let pool: Pool;
let rest: Server;
let base: string;

async function hits(texts: string[], fn = 'ledger.contains_card_pan'): Promise<boolean[]> {
  const r = await c.query<{ h: boolean }>(`SELECT ${fn}(t) h FROM unnest($1::text[]) WITH ORDINALITY u(t, o) ORDER BY o`, [texts]);
  return r.rows.map((x) => x.h);
}
async function misses(texts: string[]): Promise<string[]> {
  const h = await hits(texts);
  return texts.filter((_, i) => !h[i]).map((t) => JSON.stringify(t));
}
async function flagged(texts: string[]): Promise<string[]> {
  const h = await hits(texts);
  return texts.filter((_, i) => h[i]).map((t) => JSON.stringify(t));
}

describe('BH-93 / BH-94 zero PAN: every written form of a card number, and the metadata JSON', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה א סינתטית בע"מ' });
    c = new Client({ connectionString: adminDbUrl(DB) });
    await c.connect();
    // the 0750 body, as public.ccp_0750: the reference for "same answer as before" (test database only)
    const m0750 = readFileSync(new URL('../../db/migrations/0750_bh72_zero_pan_skips_uuid_tokens.sql', import.meta.url), 'utf8');
    const body = /CREATE OR REPLACE FUNCTION ledger\.contains_card_pan\(p_text text\)[\s\S]*?\$function\$;/.exec(m0750)![0];
    await c.query(body.replace('ledger.contains_card_pan(', 'public.ccp_0750('));
    // deterministic digits: n digits from md5 of the seed
    await c.query(`CREATE FUNCTION public.dd(seed text, n int) RETURNS text LANGUAGE sql IMMUTABLE AS
      $$ SELECT substr(translate(md5(seed) || md5(seed || '#'), 'abcdef', '012345'), 1, n) $$`);
    pool = gatewayPool(DB, 2);
    rest = createRestServer({ pool });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
  }, 300_000);
  afterAll(async () => {
    await new Promise<void>((r) => rest?.close(() => r()));
    await pool?.end();
    await c?.end();
    await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ BH-94 positive
  it('the tester forms: U+2007, U+2009, U+202F, U+2212, *, |, +, ( ) and full-width / Arabic-Indic digits', async () => {
    const forms = [
      `4111${cp(0x2007)}1111${cp(0x2007)}1111${cp(0x2007)}1111`,
      `4111${cp(0x2009)}1111${cp(0x2009)}1111${cp(0x2009)}1111`,
      `4111${cp(0x202f)}1111${cp(0x202f)}1111${cp(0x202f)}1111`,
      `4111${cp(0x2212)}1111${cp(0x2212)}1111${cp(0x2212)}1111`,
      '4111*1111*1111*1111', '4111|1111|1111|1111', '4111+1111+1111+1111', '(4111)(1111)(1111)(1111)', '(4111) 1111 1111 1111',
      inDigits(VISA16, 0xff10), inDigits(VISA16, 0x0660), inDigits(VISA16, 0x06f0),
      `הערה: ${inDigits('4111', 0xff10)} ${inDigits('1111', 0xff10)}-1111-${inDigits('1111', 0x0660)} תודה`,
    ];
    expect(await misses(forms)).toEqual([]);
    // 0750 missed every one of them (the defect)
    expect((await hits(forms, 'public.ccp_0750')).filter(Boolean)).toEqual([]);
  });

  it('every pass A separator, alone and mixed, joins a 4-4-4-4, an Amex 4-6-5 and a split-anywhere number', async () => {
    const forms: string[] = [];
    for (const s of SEP_A.map(cp)) {
      forms.push(g4(VISA16).join(s), `${AMEX15.slice(0, 4)}${s}${AMEX15.slice(4, 10)}${s}${AMEX15.slice(10)}`,
        `${MC16.slice(0, 3)}${s}${s}${MC16.slice(3, 11)}${s}${MC16.slice(11)}`, `x ${g4(VISA16).join(s)} y`);
    }
    for (let i = 0; i < SEP_A.length; i++) forms.push(g4(VISA16).map((g, j) => g + (j < 3 ? cp(SEP_A[(i + j) % SEP_A.length]!) : '')).join(''));
    expect(await misses(forms)).toEqual([]);
  });

  it('every pass B separator joins a card in its written layouts (4-4-4-4, 4-4-4-4-3, 4-6-5, bracketed groups)', async () => {
    const v19 = '4111111111111111110'; // 19 digits, IIN 4, Luhn-valid (checked below)
    expect((await hits([v19]))[0]).toBe(true);
    const forms: string[] = [];
    for (const s of SEP_B.map(cp)) {
      forms.push(g4(VISA16).join(s), `${AMEX15.slice(0, 4)}${s}${AMEX15.slice(4, 10)}${s}${AMEX15.slice(10)}`,
        [...g4(v19.slice(0, 16)), v19.slice(16)].join(s), `${s}${g4(MC16).join(` ${s} `)}${s}`);
    }
    forms.push('[4111][1111][1111][1111]', '{4111}{1111}{1111}{1111}', '4111 ; 1111 ; 1111 ; 1111', `${cp(0xff08)}4111${cp(0xff09)}1111*1111|1111`);
    expect(await misses(forms)).toEqual([]);
  });

  it('a card in every block of Unicode decimal digits is found (and mixed with ASCII digits)', async () => {
    const zeros = ndZeros();
    expect(zeros.length).toBeGreaterThanOrEqual(60);
    const forms = zeros.flatMap((z) => [inDigits(VISA16, z), g4(inDigits(MC16, z)).join(' '), inDigits('4111', z) + '1111' + inDigits('11111111', z)]);
    const miss = await misses(forms);
    expect(miss.map((m) => hex(zeros[Math.floor(forms.indexOf(JSON.parse(m) as string) / 3)]!))).toEqual([]);
  });

  // ------------------------------------------------------------------------------------------------ BH-94 negative
  it('negative corpus: ids, numbers, phones, accounts, amounts, dates and JSON of the kernel are not card numbers', async () => {
    const neg = [
      '0193f2c4-7a1b-7c3d-8e4f-a1b2c3d4e5f6', '{ABCDEF41-1111-1111-1111-11ABCDEFABCD}', 'abcdef41-1111-1111-1111-11abcdefabcd',
      'חשבונית 305 מס׳ 2026000123', 'INV-2026-000123 / SO-2026-004567', 'ע.מ. 514000007, ח.פ. 510000037',
      '+972-52-1234567', '+972 (52) 123-4567 | 03-1234567', '(03) 123-4567 (052) 765-4321', '052-1234567 | 03-7654321',
      'בנק 12 סניף 345 חשבון 678901', '12-345-678901 + 10-800-123456', '1,234,567.89 ₪', '1234.56;7890.12;345.67',
      '12 * 1234.56 = 14814.72', '2026-06-15T10:00:00Z 2026-06-16T10:00:00Z', '15/06/2026 - 31/12/2026',
      '[[123456,12345],[654321,54321]]', '[1234, 5678, 9012, 3456]', '{"a":[1,2,3],"b":{"c":[4,5,6]}}',
      `{"document_id": "0193f2c4-7a1b-7c3d-8e4f-a1b2c3d4e5f6", "net_agorot": 1180000, "vat_agorot": 212400}`,
      '("1234","5678","9012","3456")', `${cp(0x2212)}1234.56 ${cp(0x2212)}789.01`, `${inDigits('052', 0x0660)}-${inDigits('1234567', 0x0660)}`,
    ];
    expect(await flagged(neg)).toEqual([]);
    expect(await flagged(neg.map((t) => JSON.stringify({ note: t, nested: [{ t }] })))).toEqual([]);
  });

  it('200000 gen_uuid_v7() values and their jsonb text give 0 flags (BH-72 step kept)', async () => {
    const r = await c.query<{ n: string; f: string }>(`
      SELECT count(*) n, count(*) FILTER (WHERE ledger.contains_card_pan(u::text)
                                            OR ledger.contains_card_pan(jsonb_build_object('id', u, 'ids', jsonb_build_array(u, u))::text)) f
        FROM (SELECT ledger.gen_uuid_v7() u FROM generate_series(1, 200000)) s`);
    expect(r.rows[0]).toEqual({ n: '200000', f: '0' });
  });

  it('same answer as 0750 on 40000 generated texts over the old alphabet (with UUIDs and embedded cards)', async () => {
    const r = await c.query<{ n: string; diff: string; old_hits: string }>(`
      WITH s AS (
        SELECT g, (SELECT string_agg(substr($1, 1 + (get_byte(decode(md5(g || ':' || k), 'hex'), 0) % length($1)), 1), '' ORDER BY k)
                     FROM generate_series(1, 20 + g % 25) k) AS t
          FROM generate_series(1, 20000) g
        UNION ALL
        SELECT 20000 + g, dd(g::text, 3) || ' ' || CASE g % 4 WHEN 0 THEN '4111-1111-1111-1111' WHEN 1 THEN '4111 1111 1111 1112'
                                       WHEN 2 THEN '3782.822463.10005' ELSE ledger.gen_uuid_v7()::text END || '/' || dd(g::text || 'x', 5 + g % 9)
          FROM generate_series(1, 20000) g)
      SELECT count(*) n, count(*) FILTER (WHERE ledger.contains_card_pan(t) IS DISTINCT FROM public.ccp_0750(t)) diff,
             count(*) FILTER (WHERE public.ccp_0750(t)) old_hits
        FROM s`, [`0123456789012345678901234567890123456789${SEP_OLD}abcXYZאבג`]);
    expect(r.rows[0]!.n).toBe('40000');
    expect(r.rows[0]!.diff).toBe('0');
    expect(Number(r.rows[0]!.old_hits)).toBeGreaterThan(10000);
  }, 120_000);

  it('false-positive shapes: the pass B separators add no flag over 0750 (20000 generated values each)', async () => {
    const r = await c.query<{ shape: string; old: string; new: string }>(`
      WITH s AS (
        SELECT 'two_intl_phones_plus' shape, '+972-5' || dd(g||'a',1) || '-' || dd(g||'b',7) || ' +972-' || dd(g||'c',1) || '-' || dd(g||'d',7) t FROM generate_series(1, 20000) g
        UNION ALL SELECT 'two_paren_phones', '(0' || dd(g||'a',1) || ') ' || dd(g||'b',3) || '-' || dd(g||'c',4) || ' (05' || dd(g||'d',1) || ') ' || dd(g||'e',3) || '-' || dd(g||'f',4) FROM generate_series(1, 20000) g
        UNION ALL SELECT 'phone_pipe_phone', '05' || dd(g||'a',1) || '-' || dd(g||'b',7) || ' | 0' || dd(g||'c',1) || '-' || dd(g||'d',7) FROM generate_series(1, 20000) g
        UNION ALL SELECT 'amounts_semicolon', dd(g||'a',4) || '.' || dd(g||'b',2) || ';' || dd(g||'c',4) || '.' || dd(g||'d',2) || ';' || dd(g||'e',3) || '.' || dd(g||'f',2) FROM generate_series(1, 20000) g
        UNION ALL SELECT 'qty_x_price_star', dd(g||'a',2) || ' * ' || dd(g||'b',4) || '.' || dd(g||'c',2) || ' = ' || dd(g||'d',5) || '.' || dd(g||'e',2) FROM generate_series(1, 20000) g
        UNION ALL SELECT 'vat_id_and_doc_paren', 'ח.פ. ' || dd(g||'a',9) || ' (חשבונית ' || dd(g||'b',8) || ')' FROM generate_series(1, 20000) g
        UNION ALL SELECT 'bank_accounts_plus', dd(g||'a',2) || '-' || dd(g||'b',3) || '-' || dd(g||'c',6) || ' + ' || dd(g||'d',2) || '-' || dd(g||'e',3) || '-' || dd(g||'f',6) FROM generate_series(1, 20000) g
        UNION ALL SELECT 'json_flat_amounts', jsonb_build_array(dd(g||'a',6)::bigint, dd(g||'b',5)::bigint, dd(g||'c',6)::bigint, dd(g||'d',5)::bigint)::text FROM generate_series(1, 20000) g
        UNION ALL SELECT 'json_nested_amounts', jsonb_build_array(jsonb_build_array(dd(g||'a',6)::bigint, dd(g||'b',5)::bigint), jsonb_build_array(dd(g||'c',6)::bigint, dd(g||'d',5)::bigint))::text FROM generate_series(1, 20000) g)
      SELECT shape, count(*) FILTER (WHERE public.ccp_0750(t)) AS old, count(*) FILTER (WHERE ledger.contains_card_pan(t)) AS new
        FROM s GROUP BY shape ORDER BY shape`);
    const got = Object.fromEntries(r.rows.map((x) => [x.shape, [Number(x.old), Number(x.new)]]));
    // equal for every shape but the nested JSON arrays of amounts: there an amount that loses its leading zeros can fall
    // into a card layout of pass B (measured 0 -> 3 of 20000 on random values; header of 0810)
    for (const [shape, [o, n]] of Object.entries(got)) {
      if (shape === 'json_nested_amounts') expect(n! - o!, shape).toBeLessThanOrEqual(10); // at most 0.05 %
      else expect(n, shape).toBe(o);
    }
    expect(Object.keys(got).length).toBe(9);
  }, 300_000);

  // ------------------------------------------------------------------------------------------------ BH-93 route
  it('PUT /v1/metadata/document/{id} with a card number anywhere in the JSON answers 422; the stored row does not change', async () => {
    const item = await newItem(DB, A);
    const fin = await doc(DB, A, { type: '600', date: '2026-06-11', lines: [{ item, qty: 1, price: 1_000, wh: A.pa.wh.main }] });
    const path = `/v1/metadata/document/${fin.docId}`;
    const good = { note: 'הערה סינתטית', ref: 'INV-2026-000123', id: '0193f2c4-7a1b-7c3d-8e4f-a1b2c3d4e5f6', amounts: [[123456, 12345], [654321, 54321]], phone: '+972 (52) 123-4567' };
    const ok = await http(base, 'PUT', path, { bearer: A.ownerIntegrationKey, body: good });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    const stored = () => admin(DB, async (cl) => (await cl.query<{ j: unknown }>(
      `SELECT metadata_jsonb j FROM ledger.resource_metadata WHERE resource_type = 'document' AND resource_id = $1`, [fin.docId])).rows.map((x) => x.j));
    expect(await stored()).toEqual([good]);

    // the tester case (round 5, ADVERSARIAL finding 6): this exact body with a TIER2_DRAFT REST key answered 200
    const draftKey = await createApiKey(DB, { tenantId: A.tenantId, env: 'SANDBOX' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER2_DRAFT' });
    const tester = await http(base, 'PUT', path, { bearer: draftKey.token, body: { memo: 'card 4111 1111 1111 1111 exp 12/29' } });
    expect([tester.status, tester.body.code]).toEqual([422, 'VALIDATION_FAILED']);
    expect(await stored()).toEqual([good]);

    const bodies: unknown[] = [
      { note: VISA16 },
      { note: g4(VISA16).join(' ') },
      { [VISA16]: 'x' },                                                    // a key
      { a: { b: [{ c: `כרטיס ${g4(MC16).join('-')}` }] } },                 // nested in an array
      { list: ['x', 'y', AMEX15] },
      { n: 4111111111111111 },                                              // a JSON number
      { note: g4(VISA16).join('\n') },                                      // control characters (the gateway strips them)
      { note: g4(VISA16).join('\t') },
      { note: g4(VISA16).join(cp(0x2009)) },                                // BH-94 forms through the route
      { note: inDigits(VISA16, 0xff10) },
      { note: g4(VISA16).join('*') },
    ];
    const got: Array<[number, unknown]> = [];
    for (const b of bodies) {
      const r = await http(base, 'PUT', path, { bearer: A.ownerIntegrationKey, body: b });
      got.push([r.status, r.body.code]);
    }
    expect(got).toEqual(bodies.map(() => [422, 'VALIDATION_FAILED']));
    expect(await stored()).toEqual([good]);
    // a plain update still works after the refusals
    const ok2 = await http(base, 'PUT', `/v1/metadata/document/${fin.docId}`, { bearer: A.ownerIntegrationKey, body: { note: 'עדכון' } });
    expect(ok2.status).toBe(200);
    expect(await stored()).toEqual([{ note: 'עדכון' }]);
  });

  it('the trigger guards every write path of resource_metadata (also a direct admin UPDATE): 23514 PCI_ZERO_PAN_VIOLATION', async () => {
    const r = await c.query(`SELECT id FROM ledger.resource_metadata LIMIT 1`);
    expect(r.rowCount).toBe(1);
    for (const j of [{ x: VISA16 }, { [g4(VISA16).join(' ')]: 1 }, { deep: [[[{ v: g4(AMEX15).join('|') }]]] }]) {
      const e = await c.query(`UPDATE ledger.resource_metadata SET metadata_jsonb = $2::jsonb WHERE id = $1`, [r.rows[0].id, JSON.stringify(j)])
        .then(() => null, (x: { code?: string; message?: string }) => [x.code, (x.message ?? '').slice(0, 22)]);
      expect(e, JSON.stringify(j)).toEqual(['23514', 'PCI_ZERO_PAN_VIOLATION']);
    }
    const t = await c.query<{ n: string }>(`
      SELECT count(*) n FROM pg_trigger WHERE tgrelid = 'ledger.resource_metadata'::regclass AND tgname = 'trg_00_resource_metadata_zero_pan'
         AND tgfoid = 'ledger.tg_zero_pan_guard'::regproc AND tgtype = 23 AND tgenabled = 'O'`);
    expect(t.rows[0]!.n).toBe('1');
  });

  it('jsonb_contains_card_pan walks keys and values: a card split by a newline inside one JSON string is found', async () => {
    const j = JSON.stringify({ a: { b: [g4(VISA16).join('\n')] } });
    const r = await c.query<{ walk: boolean; flat: boolean }>(
      `SELECT ledger.jsonb_contains_card_pan($1::jsonb) walk, ledger.contains_card_pan($1::jsonb::text) flat`, [j]);
    // the jsonb text form writes the newline as the two characters \\n, so only the walk sees the digits joined
    expect(r.rows[0]).toEqual({ walk: true, flat: false });
    const neg = await c.query<{ h: boolean }>(`SELECT ledger.jsonb_contains_card_pan($1::jsonb) h`,
      [JSON.stringify({ a: [123456, 12345], b: { c: '0193f2c4-7a1b-7c3d-8e4f-a1b2c3d4e5f6' }, d: null, e: true })]);
    expect(neg.rows[0]!.h).toBe(false);
  });

  // ------------------------------------------------------------------------------------------------ BH-93 catalog
  it('catalog: every client-writable free-text / JSON column is GUARDED, CANNOT hold a card, or on the reviewed OPEN list', async () => {
    const v = await classifyZeroPanClass(c);
    const key = (x: { table: string; column: string }) => `${x.table}.${x.column}`;
    const verdict = new Map(v.map((x) => [key(x), x.verdict]));
    // the tester's column and the BH-93 column are guarded
    expect(verdict.get('documents.notes')).toBe('GUARDED');
    expect(verdict.get('resource_metadata.metadata_jsonb')).toBe('GUARDED');
    expect(verdict.get('resource_metadata.resource_type')).toBe('GUARDED');
    expect(v.length).toBeGreaterThan(900);

    const pinned = (JSON.parse(readFileSync(new URL('./bh-93-zero-pan-open-columns.json', import.meta.url), 'utf8')) as {
      open: Record<string, string[]>;
    }).open;
    const reviewed = new Set(Object.entries(pinned).flatMap(([t, cols]) => cols.map((col) => `${t}.${col}`)));
    const open = new Set(v.filter((x) => x.verdict === 'OPEN').map(key));
    // a new OPEN column must be guarded or reviewed; a reviewed column that is now guarded, short, generated or gone
    // must leave the list
    expect([...open].filter((k) => !reviewed.has(k)).sort(), 'OPEN, not reviewed').toEqual([]);
    expect([...reviewed].filter((k) => !open.has(k)).sort(), 'reviewed, no longer OPEN').toEqual([]);
  }, 120_000);
});
