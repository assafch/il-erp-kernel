// BH-72 (REG-17 / REG-23 zero PAN, spec 02 item 6): ledger.contains_card_pan must not read a UUID as a card number,
// and must still find every card number it found before. A kernel UUIDv7 whose hex groups held enough digits joined into
// a Luhn-valid IIN run, so ap_inbox_invoices.match_result_jsonb (document_id, grn_document_id) failed at random with
// PCI_ZERO_PAN_VIOLATION. Synthetic data only: public test card numbers and generated ids.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase, seedSyntheticTenant, TenantFixture } from '../ring1/db-harness.js';

const TEST_DB = 'bh_fix_2_r4_bh72_zero_pan_uuid';

/** Appends the Luhn check digit to `body`. */
function withLuhn(body: string): string {
  for (let c = 0; c <= 9; c++) {
    const s = body + String(c);
    let sum = 0;
    let dbl = false;
    for (let i = s.length - 1; i >= 0; i--) {
      let d = Number(s[i]);
      if (dbl) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      dbl = !dbl;
    }
    if (sum % 10 === 0) return s;
  }
  throw new Error('unreachable');
}

const VISA16 = '4111111111111111'; // public test number
const AMEX15 = '378282246310005'; // public test number
const VISA19 = withLuhn('411111111111111111'); // 19 digits, IIN 4
const UNIONPAY19 = withLuhn('621111111111111111'); // 19 digits, IIN 62
const UUID_A = '0193f2c4-7a1b-7c3d-8e4f-a1b2c3d4e5f6';
const UUID_B = '01890000-0000-7000-8000-000000000000';

describe('BH-72 zero-PAN check ignores UUID tokens (PG16)', () => {
  let c: Client;
  let t: TenantFixture;

  async function hit(text: string): Promise<boolean> {
    const r = await c.query<{ hit: boolean }>(`SELECT ledger.contains_card_pan($1) AS hit`, [text]);
    return r.rows[0]!.hit;
  }

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedSyntheticTenant(TEST_DB, { environment: 'LIVE', vatId: '510000011', legalName: 'חברה סינתטית לבדיקה בע"מ' });
    c = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await c.connect();
  }, 120_000);
  afterAll(async () => {
    await c?.end();
    await dropTestDatabase(TEST_DB);
  });

  it('the brief repro and a Luhn-valid digit-heavy UUID are not card numbers', async () => {
    expect(await hit('{"document_id": "abcdef41-1111-1111-1111-11abcdefabcd"}')).toBe(false);
    expect(await hit('abcdef41-1111-1111-1111-11abcdefabcd')).toBe(false);
    // upper case and braces are the same token
    expect(await hit('{ABCDEF41-1111-1111-1111-11ABCDEFABCD}')).toBe(false);
    // every UUID version and variant (v1, v4, v7, nil-like)
    expect(await hit(`${UUID_A} ${UUID_B} 41111111-1111-1111-1111-111111111111`)).toBe(false);
  });

  it('200000 gen_uuid_v7() values and 50000 match-result-shaped objects give 0 flags', async () => {
    const ids = await c.query<{ n: string; flagged: string }>(
      `SELECT count(*) AS n, count(*) FILTER (WHERE ledger.contains_card_pan(u::text)) AS flagged
         FROM (SELECT ledger.gen_uuid_v7() AS u FROM generate_series(1, 200000)) s`
    );
    expect(ids.rows[0]).toEqual({ n: '200000', flagged: '0' });

    // the shape ledger.l5_ap_inbox_match writes into ap_inbox_invoices.match_result_jsonb
    const objs = await c.query<{ n: string; flagged: string }>(
      `SELECT count(*) AS n, count(*) FILTER (WHERE ledger.contains_card_pan(j::text)) AS flagged
         FROM (SELECT jsonb_build_object('status', 'READY_TO_BOOK', 'document_id', ledger.gen_uuid_v7()::text,
                                         'grn_document_id', ledger.gen_uuid_v7()::text, 'net_agorot', 10000 + g,
                                         'vat_agorot', 1800, 'total_agorot', 11800 + g, 'line_count', 1 + g % 5,
                                         'mismatches', '[]'::jsonb) AS j
                 FROM generate_series(1, 50000) g) s`
    );
    expect(objs.rows[0]).toEqual({ n: '50000', flagged: '0' });
  }, 600_000);

  it('still finds a card number: plain, spaced, hyphenated, dotted, in JSON, 15 and 19 digits', async () => {
    const g = (s: string, sep: string) => s.match(/.{1,4}/g)!.join(sep);
    for (const text of [
      VISA16,
      g(VISA16, ' '),
      g(VISA16, '-'),
      g(VISA16, '.'),
      `{"note": "${VISA16}"}`,
      `{"note": "${g(VISA16, '-')}"}`,
      AMEX15,
      '3782 822463 10005',
      VISA19,
      UNIONPAY19,
      `card ${UNIONPAY19} end`,
    ]) {
      expect({ text, hit: await hit(text) }).toEqual({ text, hit: true });
    }
  });

  it('still finds a card number next to a UUID (before, after, any separator, same JSON)', async () => {
    for (const text of [
      `${VISA16} ${UUID_A}`,
      `${UUID_A} ${VISA16}`,
      `${UUID_A}-${VISA16}`,
      `${VISA16}-${UUID_A}`,
      `${UUID_A},${VISA16}`,
      `${VISA16},${UUID_A}`,
      `${UUID_A} 4111 1111 1111 1111 ${UUID_B}`,
      `${UUID_A}.${AMEX15}`,
      `{"document_id": "${UUID_A}", "note": "${VISA16}"}`,
      `{"document_id": "${UUID_A}", "grn_document_id": "${UUID_B}", "ref": "4111-1111-1111-1111"}`,
      // a UUID glued to card digits has no word boundary: it is not removed and the run is scanned as before
      `${VISA16}${UUID_A}`,
      `${UUID_A}${VISA16}`,
    ]) {
      expect({ text, hit: await hit(text) }).toEqual({ text, hit: true });
    }
  });

  it('the guard on ap_inbox_invoices accepts UUID ids in match_result_jsonb and still refuses a card number', async () => {
    await c.query('BEGIN');
    try {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      const ok = await c.query<{ id: string }>(
        `INSERT INTO ledger.ap_inbox_invoices (tenant_id, source_channel, match_result_jsonb)
         VALUES ($1, 'EMAIL', $2::jsonb) RETURNING id`,
        [t.tenantId, JSON.stringify({ status: 'READY_TO_BOOK', document_id: 'abcdef41-1111-1111-1111-11abcdefabcd', grn_document_id: UUID_A, mismatches: [] })]
      );
      expect(ok.rows).toHaveLength(1);
      await c.query('SAVEPOINT pan');
      await expect(
        c.query(`UPDATE ledger.ap_inbox_invoices SET match_result_jsonb = $2::jsonb WHERE id = $1`, [
          ok.rows[0]!.id,
          JSON.stringify({ document_id: UUID_A, note: g4(VISA16) }),
        ])
      ).rejects.toThrow(/PCI_ZERO_PAN_VIOLATION: Raw credit card PAN detected in ap_inbox_invoices\.match_result_jsonb/);
      await c.query('ROLLBACK TO SAVEPOINT pan');
    } finally {
      await c.query('ROLLBACK');
    }
  });

  it('keeps the function IMMUTABLE, owner, search_path and grants', async () => {
    const r = await c.query<{ owner: string; vol: string; secdef: boolean; cfg: string[]; public_exec: boolean }>(
      `SELECT pg_get_userbyid(p.proowner) AS owner, p.provolatile AS vol, p.prosecdef AS secdef, p.proconfig AS cfg,
              has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec
         FROM pg_proc p WHERE p.oid = 'ledger.contains_card_pan(text)'::regprocedure`
    );
    expect(r.rows[0]).toEqual({ owner: 'il_erp_owner', vol: 'i', secdef: false, cfg: ['search_path=pg_catalog'], public_exec: false });
  });
});

function g4(s: string): string {
  return s.match(/.{1,4}/g)!.join(' ');
}
