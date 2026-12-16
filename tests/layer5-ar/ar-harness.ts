// Layer 5 AR payment-matching harness: an L5 tenant plus a bank account whose GL is the receipt (400) BANK rule account,
// customers made for the name hints (two with the same name), fee settings, finalized customer invoices and incoming
// bank-feed credits. 100% synthetic data.
import crypto, { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { expect } from 'vitest';
import { withR3 } from '../ring3/db-harness.js';
import { adminTx, doc, q } from '../ring4/pack-a-harness.js';
import { connectAgent, createConsoleSession, http, type L5Fixture, seedL5Tenant } from '../layer5/l5-harness.js';

export interface ArFixture extends L5Fixture {
  ar: {
    bankAccount: string;   // bank_accounts row on the 400 BANK rule account
    bankGl: string;
    otherBankAccount: string;   // a bank account on another GL (BANK_GL_MISMATCH)
    feeGl: string;
    twinA: string;         // two customers with the same legal name
    twinB: string;
    third: string;         // a customer with its own name and AR account
  };
}

export const TWIN_NAME = 'לקוח כפול סינתטי בע"מ';
export const THIRD_NAME = 'לקוח שלישי סינתטי בע"מ';
export const FEE_TOLERANCE = 2_000;   // 20.00 ILS

let seq = 0;

export async function seedArTenant(
  db: string,
  o: { env: 'LIVE' | 'SANDBOX'; vatId: string; deductionsFileNo: string; legalName: string; tolerance?: number; feeAccount?: boolean },
): Promise<ArFixture> {
  const f = await seedL5Tenant(db, o);
  const ar = await adminTx(db, f.tenantId, async (c) => {
    const bankGl = (await c.query<{ a: string }>(
      `SELECT ledger._resolve_gl_rule($1,'400','IL_STANDARD',NULL,'BANK','2026-06-15'::date)::text a`, [f.tenantId])).rows[0]!.a;
    const term = (await c.query<{ id: string }>(`SELECT id FROM ledger.payment_terms WHERE tenant_id=$1 ORDER BY id LIMIT 1`,
      [f.tenantId])).rows[0]!.id;
    const acct = async (no: string, name: string) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, trial_balance_code,
           trial_balance_desc, subledger_kind, form_6111_code)
         VALUES ($1,$2,$3,'ASSET','DEBIT','120','לקוחות','CUSTOMER','7210') RETURNING id`, [f.tenantId, no, name])).rows[0]!.id;
    const glA = await acct('12101', 'לקוח כפול א');
    const glB = await acct('12102', 'לקוח כפול ב');
    const glC = await acct('12103', 'לקוח שלישי');
    await c.query('SET LOCAL ROLE il_erp_guard');
    const ba = async (code: string, gl: string, acc: string) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.bank_accounts (tenant_id, bank_account_code, account_label, institution_kind, bank_code, branch_no,
           account_no_norm, currency_code, gl_account_id)
         VALUES ($1,$2,$3,'ISRAELI_BANK',12,600,$4,'ILS',$5) RETURNING id`, [f.tenantId, code, `חשבון ${code}`, acc, gl])).rows[0]!.id;
    // reuse the tenant's bank account on the receipt rule account if the seed already has one (gl_account_id is unique)
    const existing = (await c.query<{ id: string }>(
      `SELECT id FROM ledger.bank_accounts WHERE tenant_id=$1 AND gl_account_id=$2`, [f.tenantId, bankGl])).rows[0]?.id;
    const bankAccount = existing ?? await ba('BA-AR', bankGl, f.validAccounts12[5]!);
    await c.query('RESET ROLE');
    const otherGl = (await c.query<{ id: string }>(
      `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, trial_balance_code,
         trial_balance_desc, subledger_kind, form_6111_code)
       VALUES ($1,'10299','בנק סינתטי נוסף','ASSET','DEBIT','100','מזומנים','BANK',NULL) RETURNING id`, [f.tenantId])).rows[0]!.id;
    await c.query('SET LOCAL ROLE il_erp_guard');
    const otherBankAccount = await ba('BA-AR2', otherGl, f.validAccounts12[6]!);
    const cust = async (no: string, gl: string, name: string) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.customers (tenant_id, customer_no, gl_account_id, customer_kind, is_walkin_b2c_pool, tax_classification,
           legal_name, payment_term_id, vat_id)
         VALUES ($1,$2,$3,'B2B_DEALER',false,'IL_STANDARD',$4,$5,'510000052') RETURNING id`, [f.tenantId, no, gl, name, term])).rows[0]!.id;
    const twinA = await cust('C-AR1', glA, TWIN_NAME);
    const twinB = await cust('C-AR2', glB, TWIN_NAME);
    const third = await cust('C-AR3', glC, THIRD_NAME);
    await c.query('RESET ROLE');
    if (o.tolerance !== undefined || o.feeAccount !== undefined) {
      await c.query(
        `INSERT INTO ledger.ar_payment_match_settings (tenant_id, fee_tolerance_agorot, fee_gl_account_id, updated_by) VALUES ($1,$2,$3,$4)`,
        [f.tenantId, o.tolerance ?? 0, o.feeAccount === false ? null : f.r3Accounts.bankFee, f.ownerId]);
    }
    return { bankAccount, bankGl, otherBankAccount, feeGl: f.r3Accounts.bankFee, twinA, twinB, third };
  });
  return { ...f, ar };
}

/** A FINALIZED 305 for `customer`: one financial line of `net` agorot + 18% VAT. */
export async function invoice(db: string, f: ArFixture, customer: string, net: number, date = '2026-06-05') {
  const d = await doc(db, f, { type: '305', customer, date, lines: [{ qty: 1, total: net }] });
  expect(d.status).toBe('FINALIZED');
  const [r] = await q<{ doc_no: string; total: string }>(db, f,
    `SELECT doc_no, total_inc_vat_agorot::text total FROM ledger.documents WHERE id=$1`, [d.docId]);
  return { docId: d.docId, docNo: r!.doc_no, total: Number(r!.total) };
}

/** An incoming, booked ILS credit on `bank` (default: the AR bank account). */
export async function bankCredit(
  db: string, f: ArFixture,
  o: { amount: number; date?: string; ref?: string | null; payer?: string | null; desc?: string; customer?: string; bank?: string },
): Promise<string> {
  const n = ++seq;
  const date = o.date ?? '2026-06-20';
  const bank = o.bank ?? f.ar.bankAccount;
  return withR3(db, 'il_erp_treasury_worker', f.tenantId, null, async (c) => {
    const b = (await c.query<{ id: string }>(
      `INSERT INTO ledger.bank_feed_batches (tenant_id, source_kind, bank_account_id, period_from, period_to)
       VALUES ($1,'BANK_CSV',$2,$3::date,$3::date) RETURNING id`, [f.tenantId, bank, date])).rows[0]!.id;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.bank_feed_transactions (tenant_id, feed_scope, bank_account_id, batch_id, dedup_fingerprint, tx_status,
         tx_date, booking_date, value_date, direction, currency_code, amount_minor, base_agorot, entry_reference, counterparty_raw,
         description_raw, description_norm, identified_party_kind, identified_customer_id)
       VALUES ($1,'BANK_CHECKING',$2,$3,$4,'BOOKED',$5,$5,$5,'INFLOW','ILS',$6,$6,$7,$8,$9,$9,$10,$11) RETURNING id`,
      [f.tenantId, bank, b, crypto.createHash('sha256').update(`ar|${n}|${date}|${o.amount}|${randomUUID()}`).digest(), date, o.amount,
       o.ref ?? null, o.payer ?? null, o.desc ?? 'זיכוי העברה סינתטי', o.customer ? 'CUSTOMER' : null, o.customer ?? null])).rows[0]!.id;
  });
}

/** Mint through the REST console route as the owner (WebAuthn session); returns the token id. */
export async function ownerMint(db: string, base: string, f: ArFixture, previewId: string): Promise<string> {
  const s = await createConsoleSession(db, f, f.ownerId);
  const r = await http(base, 'POST', '/v1/approvals/tokens', { cookie: s.cookie, body: { preview_id: previewId } });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.approval_token_id as string;
}

export type Agent = Awaited<ReturnType<typeof connectAgent>>;

export async function withAgent<T>(pool: Pool, f: ArFixture, fn: (a: Agent) => Promise<T>): Promise<T> {
  const a = await connectAgent(pool, f.agentKey);
  try {
    return await fn(a);
  } finally {
    await a.close();
  }
}

/** bank credit -> agent match (must be READY) -> agent preview -> owner mints the ONE MATCH_AR_PAYMENT token (receipt + fee). */
export async function readyAndApproved(
  db: string, base: string, pool: Pool, f: ArFixture, bankTx: string, args: Record<string, unknown> = {},
) {
  return withAgent(pool, f, async (agent) => {
    const m = await agent.call('ar_payment_match', { bank_feed_tx_id: bankTx, idempotency_key: randomUUID(), ...args });
    expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_COMMIT');
    const pv = await agent.call('ar_payment_preview', { match_id: m.body.match_id });
    expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
    expect(pv.body).toMatchObject({ action_type: 'MATCH_AR_PAYMENT', target_id: m.body.match_id, document_id: m.body.document_id });
    const token = await ownerMint(db, base, f, pv.body.preview_id as string);
    return {
      matchId: m.body.match_id as string, receiptId: m.body.document_id as string, match: m.body, preview: pv.body,
      previewId: pv.body.preview_id as string, token,
    };
  });
}

export async function agentCommit(pool: Pool, f: ArFixture, matchId: string, token: string, extra: Record<string, unknown> = {}) {
  return withAgent(pool, f, (a) => a.call('ar_payment_commit', {
    match_id: matchId, approval_token_id: token, idempotency_key: randomUUID(), ...extra,
  }));
}
