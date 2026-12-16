// Helpers for the bughunt fix tests BH-21 / BH-22 / BH-25 / BH-26 (migrations 0610-0613). 100% synthetic data.
//   inRequest()      a gateway-login transaction with a real begin_request() context (API key), then SET LOCAL ROLE
//   noContext()      a gateway-login transaction WITHOUT begin_request(): the injection shape of 0299 rule 4
//   refusal()        the error of a promise that must fail
//   draftDoc()       a DRAFT document (one line, optional payments) as the Ring 1-4 harnesses insert it
import { randomUUID } from 'node:crypto';
import { Client } from 'pg';
import { gatewayDbUrl } from '../ring1/db-harness.js';
import type { Ring2TenantFixture } from '../ring2/db-harness.js';
import { LOOPBACK, sha } from '../layer5/l5-harness.js';

export interface Key { id: string; token: string }

export async function refusal(p: Promise<unknown>): Promise<{ code?: string; message: string }> {
  try {
    await p;
  } catch (e) {
    return e as { code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
}

/** One gateway request: authenticate_api_key -> begin_request -> SET LOCAL ROLE -> fn -> COMMIT (ROLLBACK on error). */
export async function inRequest<T>(db: string, key: Key, role: string, fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: gatewayDbUrl(db) });
  await c.connect();
  try {
    await c.query('BEGIN');
    const prefix = key.token.slice(0, key.token.lastIndexOf('_'));
    const id = (await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`,
      [prefix, sha(key.token)])).rows[0]!.api_key_id;
    await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, $3::inet)`, [id, randomUUID(), LOOPBACK]);
    await c.query(`SET LOCAL ROLE ${role}`);
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    await c.end();
  }
}

/** A gateway-login transaction with no request context: SET LOCAL ROLE + a self-set app.tenant_id (+ optional bind). */
export async function noContext<T>(db: string, role: string, tenantId: string, fn: (c: Client) => Promise<T>,
  bindKey?: Key): Promise<T> {
  const c = new Client({ connectionString: gatewayDbUrl(db) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SET LOCAL ROLE ${role}`);
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    if (bindKey) await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [tenantId, bindKey.token]);
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    await c.end();
  }
}

/** A dedicated worker-login (il_erp_worker, 1003) transaction for worker/security roles. */
export async function noContextWorker<T>(db: string, role: string, tenantId: string, fn: (c: Client) => Promise<T>): Promise<T> {
  const url = gatewayDbUrl(db).replace('il_erp_gateway:il_erp_gateway_dev@', 'il_erp_worker:il_erp_worker_dev@');
  const c = new Client({ connectionString: url });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SET LOCAL ROLE ${role}`);
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    await c.end();
  }
}

/** A DRAFT document of `docType` with one line (none for 400) and optional transfer payments. */
export async function draftDoc(c: Client, t: Ring2TenantFixture, o: {
  docType: string; net: bigint; vat: bigint; payments?: bigint[]; date?: string; lineNo?: number;
  /** an imported (history) document: import_batch_id + source_system 'PRIORITY' + this external_ref */
  imported?: { batchId: string; externalRef: string };
}): Promise<{ docId: string; lineId: string }> {
  const date = o.date ?? '2026-06-15';
  const signer = o.docType === '400' || o.docType === '320' ? 'חותם סינתטי' : null;
  const docId = (await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
       vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
       vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by, recipient_signer_name,
       import_batch_id, source_system, external_ref)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$5,$5,$6,$7,0,0,$7,$8,$9,0,$10,$11,$12,CASE WHEN $12::uuid IS NULL THEN NULL ELSE 'PRIORITY' END,$13)
     RETURNING id`,
    [t.tenantId, o.docType, t.series[o.docType], t.customers.b2b1, date, t.periods2026[6], o.net.toString(), o.vat.toString(),
     (o.net + o.vat).toString(), t.ownerId, signer, o.imported?.batchId ?? null, o.imported?.externalRef ?? null])).rows[0]!.id;
  let lineId = '';
  if (o.docType !== '400') {
    lineId = (await c.query<{ id: string }>(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,$3,'2','פריט סינתטי',10000,$4,0,$5,$6,1800,$7) RETURNING id`,
      [t.tenantId, docId, o.lineNo ?? 1, (o.net * 10000n).toString(), o.net.toString(), t.vatRules.output18, o.vat.toString()])).rows[0]!.id;
  }
  let n = 0;
  for (const amount of o.payments ?? []) {
    await c.query(
      `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
       VALUES ($1,$2,$3,'4',$4)`, [t.tenantId, docId, ++n, amount.toString()]);
  }
  return { docId, lineId };
}
