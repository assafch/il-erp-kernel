import crypto from 'node:crypto';
import type { Client } from 'pg';
import {
  CRLF,
  fmtDate8,
  fmtNum,
  getJerusalemNowParts,
  isValidIlId,
  roundHalfUpDiv,
} from './encoding.js';

// ============================================================================
// PCN874 Generator & Strict SHAAM Validator (02-pcn874-vat-spec.md)
// Byte-Exact Layouts:
//   O Header:  131 bytes + CRLF
//   Detail:     60 bytes + CRLF (S, L, M, Y, I, T, K, R, P, H, C)
//   X Footer:   10 bytes + CRLF
// Rounding rule (ADJ-04): EVERY detail fact is rounded HALF_UP to whole NIS
//   FIRST, and the O header sums the rounded detail values!
// ============================================================================

const SALES_TX_TYPES = new Set(['S', 'L', 'M', 'Y', 'I']);
const INPUT_TX_TYPES = new Set(['T', 'K', 'R', 'P', 'H', 'C']);

/**
 * BH-111 (spec 02 §3.1 field 3, §6.1 errors 111-114, 151, 152): the report period is YYYYMM, not in the future and not
 * more than 8 years back, both against the Israeli current month (Asia/Jerusalem, getJerusalemNowParts).
 * - future: the period is after the current Israeli month (the current month itself is allowed: YYYYMM <= current).
 * - more than 8 years back: more than 96 months before the current Israeli month (with the current month 202612, 201812
 *   passes and 201811 fails).
 */
export const PCN874_MAX_PERIOD_AGE_MONTHS = 96;

export type Pcn874PeriodCheck = 'OK' | 'PERIOD_FORMAT' | 'PERIOD_FUTURE' | 'PERIOD_OLDER_THAN_8_YEARS';

export function checkPcn874ReportPeriod(period: string, now: Date = new Date()): { status: Pcn874PeriodCheck; currentPeriod: string } {
  const cur = getJerusalemNowParts(now).yyyymmdd.slice(0, 6);
  if (!/^[0-9]{4}(0[1-9]|1[0-2])$/.test(period)) return { status: 'PERIOD_FORMAT', currentPeriod: cur };
  const idx = (p: string) => Number(p.slice(0, 4)) * 12 + Number(p.slice(4, 6)) - 1;
  const age = idx(cur) - idx(period);
  if (age < 0) return { status: 'PERIOD_FUTURE', currentPeriod: cur };
  if (age > PCN874_MAX_PERIOD_AGE_MONTHS) return { status: 'PERIOD_OLDER_THAN_8_YEARS', currentPeriod: cur };
  return { status: 'OK', currentPeriod: cur };
}

export interface Pcn874GenerateResult {
  fileBuffer: Buffer;
  sha256: string;
  omittedAllocationRejectedCount: number;
  /** BH-07: the PCN874 <-> GL gate of the period (v_pcn874_workpaper), read before the file was built. */
  glGate: Pcn874GlGateResult;
  /**
   * true when the file must never be transmitted to SHAAM: it was built with allowGlMismatchForViewing for a period that
   * fails the GL gate, or (BH-133) the report period is more than 8 years before the current Israeli month (an archive
   * re-print that SHAAM rejects, spec 02 §6.1 errors 111-114). `notForTransmissionReasons` names each reason.
   */
  notForTransmission: boolean;
  /** BH-133: the reason codes of notForTransmission (empty when the file is for transmission). */
  notForTransmissionReasons: Array<Pcn874GlGateStatus | 'PERIOD_OLDER_THAN_8_YEARS'>;
  header: {
    dealerVatId: string;
    reportPeriod: string;
    reportType: '1' | '6';
    generationDate: string;
    taxableSalesNis: bigint;
    taxableSalesVatNis: bigint;
    exemptZeroSalesNis: bigint;
    salesRecordsCount: number;
    otherInputsVatNis: bigint;
    equipmentInputsVatNis: bigint;
    inputsRecordsCount: number;
    vatNetNis: bigint; // positive = payable, negative = refund
  };
}

export interface Pcn874ValidationReport {
  valid: boolean;
  errors: string[];
  /** One entry per error in `errors` (same order): the SHAAM error code (or a short kernel code) and the 1-based file line. */
  findings: Pcn874ValidationFinding[];
  detailCount: number;
  salesCount: number;
  inputsCount: number;
  vatNetNis: bigint;
}

export interface Pcn874ValidationFinding {
  code: string;
  /** 1-based line in the file (O header = line 1); null for file-level errors. */
  line: number | null;
  message: string;
}

// ----------------------------------------------------------------------------
// BH-08: detail-line rules of spec 02 §6.2 (errors 201, 202, 204, 205, 210, 211, 212, 214) and §4.1/§4.2.
// One rule function serves validatePcn874() (bytes of a file) and runPcn874PreFlight() (the lines the generator would
// write), so the two can never disagree.
// ----------------------------------------------------------------------------

/** Codes whose field 2 is the real VAT id of the counterparty (modulo-10 check; §6.2 "except L, K, Y and declarations"). */
const REAL_ID_TX_TYPES = new Set(['S', 'M', 'I', 'T', 'P', 'H', 'C']);
/** Codes whose field 5 is an invoice number that may not be 0 (error 205). R is always zero; H may be zero (§4.2). */
const NONZERO_REF_TX_TYPES = new Set(['S', 'L', 'M', 'Y', 'I', 'T', 'K', 'P', 'C']);
/** Codes exempt from the duplicate check 214: L and K are consolidations whose field 5 is a count. */
const NO_DUPLICATE_CHECK_TX_TYPES = new Set(['L', 'K']);

// Israeli statutory VAT rate by date (spec 02 §1.2): 17% to 31.12.2024, 18% from 01.01.2025.
// Earlier bands are kept so an old line is checked against the rate of its own time.
const STATUTORY_VAT_RATE_BANDS: Array<{ from: string; bps: bigint }> = [
  { from: '00000000', bps: 1700n },
  { from: '20130602', bps: 1800n },
  { from: '20151001', bps: 1700n },
  { from: '20250101', bps: 1800n },
];

/** Statutory VAT rate (basis points) on a YYYYMMDD date. */
export function statutoryVatRateBpsOn(yyyymmdd: string): bigint {
  let bps = STATUTORY_VAT_RATE_BANDS[0]!.bps;
  for (const band of STATUTORY_VAT_RATE_BANDS) {
    if (yyyymmdd >= band.from) bps = band.bps;
  }
  return bps;
}

/** Highest statutory rate in force on or before a date: the ceiling for a credit line, which keeps its invoice's rate. */
function maxStatutoryVatRateBpsUpTo(yyyymmdd: string): bigint {
  let bps = 0n;
  for (const band of STATUTORY_VAT_RATE_BANDS) {
    if (yyyymmdd >= band.from && band.bps > bps) bps = band.bps;
  }
  return bps;
}

/** Duplicate-check state shared across the detail lines of one file (error 214). */
type Pcn874DuplicateIndex = Map<string, number>;

/**
 * Checks one 60-byte detail line against the §6.2 detail rules that need only the line itself (and, for 214, the lines
 * before it). Every finding is reported; nothing stops at the first error.
 */
function checkPcn874DetailRules(
  d: string,
  lineNo: number,
  dupIndex: Pcn874DuplicateIndex,
  add: (code: string, line: number, message: string) => void
): void {
  const tx = d[0]!;
  const cpVat = d.slice(1, 10);
  const invDate = d.slice(10, 18);
  const refNum = d.slice(22, 31);
  const vatStr = d.slice(31, 40);
  const sign = d[40]!;
  const netStr = d.slice(41, 51);

  // 201 / 202 / 204: counterparty id (§4.1/§4.2: L and K carry zeros, Y an export declaration or 999999999,
  // R the import declaration; every other code carries the counterparty's real VAT id).
  if (!/^[0-9]{9}$/.test(cpVat)) {
    add('201', lineNo, `Error 201: detail line ${lineNo} (${tx}) counterparty VAT id '${cpVat}' is not 9 digits`);
  } else if (REAL_ID_TX_TYPES.has(tx)) {
    if (cpVat === '000000000') {
      add('202', lineNo, `Error 202: detail line ${lineNo} (${tx}) counterparty VAT id is zero`);
    } else if (!isValidIlId(cpVat)) {
      add('204', lineNo, `Error 204: detail line ${lineNo} (${tx}) counterparty VAT id '${cpVat}' fails the check digit`);
    }
  }

  // 205: invoice number not numeric, empty or zero.
  if (!/^[0-9]{9}$/.test(refNum)) {
    add('205', lineNo, `Error 205: detail line ${lineNo} (${tx}) ref_number '${refNum}' is not 9 digits`);
  } else if (NONZERO_REF_TX_TYPES.has(tx) && /^0+$/.test(refNum)) {
    add('205', lineNo, `Error 205: detail line ${lineNo} (${tx}) ref_number is zero`);
  }

  // 210 / 211: amounts must be digits only.
  const vatNumeric = /^[0-9]{9}$/.test(vatStr);
  const netNumeric = /^[0-9]{10}$/.test(netStr);
  if (!vatNumeric) {
    add('210', lineNo, `Error 210: detail line ${lineNo} (${tx}) vat_amount '${vatStr}' is not numeric`);
  }
  if (!netNumeric) {
    add('211', lineNo, `Error 211: detail line ${lineNo} (${tx}) net_amount '${netStr}' is not numeric`);
  }

  // 212: VAT above net x statutory rate of the line's date, plus 1 NIS rounding room (both fields are rounded to the
  // shekel separately). A ceiling only: lower VAT is legal (mixed invoices, Reg 18 partial deduction, 17% credits).
  // A credit line ('-') keeps the rate of its invoice, which precedes it, so its ceiling is the highest rate in force
  // on or before the line date.
  if (vatNumeric && netNumeric && /^[0-9]{8}$/.test(invDate)) {
    const vat = BigInt(vatStr);
    const net = BigInt(netStr);
    const rateBps = sign === '-' ? maxStatutoryVatRateBpsUpTo(invDate) : statutoryVatRateBpsOn(invDate);
    if (vat * 10000n > net * rateBps + 10000n) {
      add(
        '212',
        lineNo,
        `Error 212: detail line ${lineNo} (${tx}) vat_amount ${vat} exceeds net ${net} x ${Number(rateBps) / 100}% (+1 NIS rounding)`
      );
    }
  }

  // 214: the same invoice twice (same code, counterparty, date, ref group, ref number, amounts and sign). The sign is
  // part of the key: a correction repeats the wrong line with '-' (spec 02 §4.3 item 3), which is not a duplicate.
  if (!NO_DUPLICATE_CHECK_TX_TYPES.has(tx)) {
    const key = d.slice(0, 51);
    const first = dupIndex.get(key);
    if (first !== undefined) {
      add('214', lineNo, `Error 214: detail line ${lineNo} (${tx}) duplicates detail line ${first}`);
    } else {
      dupIndex.set(key, lineNo);
    }
  }
}

function digitsRight(val: string | null | undefined, width: number): string {
  const d = (val ?? '').replace(/\D/g, '');
  if (!d) return '0'.repeat(width);
  return d.slice(-width).padStart(width, '0');
}

function normNullableGroupKey(val: string | null | undefined): string {
  return val === null || val === undefined ? '\x01NULL' : `\x02${val}`;
}

function toIsoDateStr(val: Date | string): string {
  // BH-115: node-pg parses a DATE as local midnight, so the date is read from the local parts (toISOString would give
  // the day before east of UTC). The queries cast doc_date to text, so this branch is a guard only.
  if (val instanceof Date) {
    return `${String(val.getFullYear()).padStart(4, '0')}-${String(val.getMonth() + 1).padStart(2, '0')}-${String(val.getDate()).padStart(2, '0')}`;
  }
  return String(val).slice(0, 10);
}

// ----------------------------------------------------------------------------
// BH-132 (spec 02 §3.1 field 3, §6.1 errors 151/152): the report period of a file is a VAT report period of the dealer.
// A bimonthly dealer reports on the even month: its odd month is in the file of the next month, so a file for the odd
// month is a nil file that SHAAM rejects (BH-85: such a file never leaves the generator as a clean file). The same holds
// for a month that no fiscal period of the tenant reports in.
// ----------------------------------------------------------------------------

export interface Pcn874ReportPeriodMembership {
  /** true when at least one fiscal period of the tenant carries this vat_report_period */
  isReportPeriod: boolean;
  /** the vat_report_period of the regular fiscal period that holds the month, when one exists (else null) */
  holdingReportPeriod: string | null;
  /** the refusal text (null when isReportPeriod) */
  message: string | null;
}

export async function checkPcn874ReportPeriodMembership(
  client: Client,
  params: { tenantId: string; vatReportPeriod: string }
): Promise<Pcn874ReportPeriodMembership> {
  const res = await client.query<{ tenant_visible: boolean; is_report_period: boolean; holding: string | null }>(
    `SELECT EXISTS (SELECT 1 FROM ledger.tenants WHERE id = $1) AS tenant_visible,
            EXISTS (SELECT 1 FROM ledger.fiscal_periods WHERE tenant_id = $1 AND vat_report_period = $2) AS is_report_period,
            (SELECT min(fp.vat_report_period::text)
               FROM ledger.fiscal_periods fp
              WHERE fp.tenant_id = $1 AND fp.period_kind = 'REGULAR' AND fp.vat_report_period IS NOT NULL
                AND to_char(fp.start_date, 'YYYYMM') <= $2 AND to_char(fp.end_date, 'YYYYMM') >= $2) AS holding`,
    [params.tenantId, params.vatReportPeriod]
  );
  const row = res.rows[0]!;
  if (!row.tenant_visible) {
    throw new Error(`Tenant ${params.tenantId} not visible in current session`);
  }
  if (row.is_report_period) return { isReportPeriod: true, holdingReportPeriod: row.holding, message: null };
  const where = row.holding
    ? `the month ${params.vatReportPeriod} is reported in the report period ${row.holding}`
    : `no fiscal period of the tenant reports in the month ${params.vatReportPeriod}`;
  return {
    isReportPeriod: false,
    holdingReportPeriod: row.holding,
    message: `${params.vatReportPeriod} is not a VAT report period of the tenant: ${where} (spec 02 §3.1 field 3, §6.1 errors 151-152)`,
  };
}

// ----------------------------------------------------------------------------
// BH-07: PCN874 ↔ GL gate (compliance matrix C-20; blueprint 02 §6 stage 1 item 4).
// The gate is read from ledger.v_pcn874_workpaper itself (0131, opening balances excluded by 0460), so the export and
// the console workpaper can never apply different rules. Any difference (>= 0.01 ILS) in any fiscal period of the
// report period blocks the export.
// ----------------------------------------------------------------------------

export type Pcn874GlGateStatus = 'OK' | 'PCN874_GL_MISMATCH' | 'PCN874_GL_GATE_UNAVAILABLE';

export interface Pcn874GlGatePeriod {
  periodFrom: string;
  periodTo: string;
  factsOutputVatAgorot: bigint;
  glOutputVatAgorot: bigint;
  outputGlDiffAgorot: bigint;
  factsInputDeductibleAgorot: bigint;
  glInputVatAgorot: bigint;
  inputGlDiffAgorot: bigint;
  status: 'OK' | 'PCN874_GL_MISMATCH';
}

export interface Pcn874GlGateResult {
  status: Pcn874GlGateStatus;
  vatReportPeriod: string;
  periods: Pcn874GlGatePeriod[];
  message: string;
}

/** A refusal by the PCN874 generator. `message` starts with `code`. */
export class Pcn874RefusedError extends Error {
  readonly code: string;
  readonly glGate?: Pcn874GlGateResult;
  constructor(code: string, message: string, glGate?: Pcn874GlGateResult) {
    super(`${code}: ${message}`);
    this.name = 'Pcn874RefusedError';
    this.code = code;
    this.glGate = glGate;
  }
}

/**
 * Reads the GL gate of one VAT report period from v_pcn874_workpaper.
 * - OK: every fiscal period of the report period reconciles to the agora (or the period has no VAT activity at all).
 * - PCN874_GL_MISMATCH: at least one fiscal period shows a difference.
 * - PCN874_GL_GATE_UNAVAILABLE: the view returns no row in this session (for example no report access) although the
 *   period has VAT facts or VAT-account movement; the gate cannot be proven, so it fails closed.
 */
export async function checkPcn874GlGate(
  client: Client,
  params: { tenantId: string; vatReportPeriod: string }
): Promise<Pcn874GlGateResult> {
  const res = await client.query<{
    period_from: string;
    period_to: string;
    facts_output_vat_agorot: string;
    gl_output_vat_agorot: string;
    output_gl_diff_agorot: string;
    facts_input_deductible_agorot: string;
    gl_input_vat_agorot: string;
    input_gl_diff_agorot: string;
    gl_gate_status: string;
  }>(
    `SELECT DISTINCT period_from::text AS period_from, period_to::text AS period_to,
            facts_output_vat_agorot::text AS facts_output_vat_agorot, gl_output_vat_agorot::text AS gl_output_vat_agorot,
            output_gl_diff_agorot::text AS output_gl_diff_agorot,
            facts_input_deductible_agorot::text AS facts_input_deductible_agorot,
            gl_input_vat_agorot::text AS gl_input_vat_agorot, input_gl_diff_agorot::text AS input_gl_diff_agorot,
            gl_gate_status
       FROM ledger.v_pcn874_workpaper
      WHERE tenant_id = $1 AND vat_report_period = $2
      ORDER BY period_from`,
    [params.tenantId, params.vatReportPeriod]
  );
  const periods: Pcn874GlGatePeriod[] = res.rows.map((r) => ({
    periodFrom: r.period_from,
    periodTo: r.period_to,
    factsOutputVatAgorot: BigInt(r.facts_output_vat_agorot),
    glOutputVatAgorot: BigInt(r.gl_output_vat_agorot),
    outputGlDiffAgorot: BigInt(r.output_gl_diff_agorot),
    factsInputDeductibleAgorot: BigInt(r.facts_input_deductible_agorot),
    glInputVatAgorot: BigInt(r.gl_input_vat_agorot),
    inputGlDiffAgorot: BigInt(r.input_gl_diff_agorot),
    // the view's verdict, cross-checked against its own differences
    status:
      r.gl_gate_status === 'OK' && BigInt(r.output_gl_diff_agorot) === 0n && BigInt(r.input_gl_diff_agorot) === 0n
        ? 'OK'
        : 'PCN874_GL_MISMATCH',
  }));

  if (periods.length === 0) {
    // No gate row: either the period has no VAT activity, or the view hides it from this session. Fail closed on
    // the second case (same filters as the view: POSTED entries; opening balances are not VAT activity).
    const act = await client.query<{ has_activity: boolean }>(
      `SELECT EXISTS (
                SELECT 1
                  FROM ledger.journal_vat_facts f
                  JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
                  JOIN ledger.fiscal_periods fp ON fp.tenant_id = f.tenant_id AND fp.id = f.vat_period_id
                 WHERE f.tenant_id = $1 AND fp.vat_report_period = $2 AND je.status = 'POSTED')
           OR EXISTS (
                SELECT 1
                  FROM ledger.journal_entries je
                  JOIN ledger.fiscal_periods fp ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
                  JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                  JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
                 WHERE je.tenant_id = $1 AND fp.vat_report_period = $2 AND je.status = 'POSTED'
                   AND je.entry_mode IS DISTINCT FROM 'OPENING_BALANCE'
                   AND (ga.system_role = 'VAT_OUTPUT' OR ga.system_role LIKE 'VAT\\_INPUT\\_%')) AS has_activity`,
      [params.tenantId, params.vatReportPeriod]
    );
    if (act.rows[0]?.has_activity) {
      return {
        status: 'PCN874_GL_GATE_UNAVAILABLE',
        vatReportPeriod: params.vatReportPeriod,
        periods,
        message: `period ${params.vatReportPeriod} has VAT activity but v_pcn874_workpaper returns no gate row in this session; the PCN874 <-> GL cross-check cannot be proven`,
      };
    }
    return {
      status: 'OK',
      vatReportPeriod: params.vatReportPeriod,
      periods,
      message: `period ${params.vatReportPeriod} has no VAT activity`,
    };
  }

  const bad = periods.filter((p) => p.status !== 'OK');
  if (bad.length > 0) {
    const detail = bad
      .map(
        (p) =>
          `${p.periodFrom}..${p.periodTo} output facts-GL=${p.outputGlDiffAgorot} agorot, input facts-GL=${p.inputGlDiffAgorot} agorot`
      )
      .join('; ');
    return {
      status: 'PCN874_GL_MISMATCH',
      vatReportPeriod: params.vatReportPeriod,
      periods,
      message: `VAT facts of period ${params.vatReportPeriod} do not reconcile to the GL VAT accounts (${detail}); export blocked (C-20: gap >= 0.01 ILS)`,
    };
  }
  return {
    status: 'OK',
    vatReportPeriod: params.vatReportPeriod,
    periods,
    message: `period ${params.vatReportPeriod} reconciles to the GL`,
  };
}

// ----------------------------------------------------------------------------
// Detail-line collector shared by generatePcn874() and runPcn874PreFlight(): reads the POSTED facts of the period,
// omits cancelled ALLOCATION_REJECTED pairs, aggregates per invoice (REG-11) and renders each 60-byte detail line.
// ----------------------------------------------------------------------------

// BH-47: the order of the VAT facts, shared by collectPcn874DetailLines() and runPcn874PreFlight(). Data first, the
// fact id (a UUID v7 with random bits) only as the last tie-break, so two loads of the same facts give the same file.
// Text keys use the "C" collation: the order does not depend on the database locale.
const PCN874_FACT_ORDER_BY = `ORDER BY jvf.pcn874_tx_type, jvf.doc_date, jvf.doc_ref COLLATE "C", jvf.counterparty_vat_id,
               jvf.vat_deductible_agorot, jvf.base_agorot, jvf.ref_group, jvf.input_category COLLATE "C",
               jvf.allocation_number COLLATE "C", jvf.customs_declaration_no COLLATE "C", jvf.vat_total_agorot,
               jvf.vat_non_deductible_agorot, jvf.doc_count, jvf.tax_point_date, jvf.id`;

/** Plain byte order of two strings (never the locale). */
function cmpBytes(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * BH-47: the sort key of a rendered 60-byte detail line: type (1), date (11-18), reference (19-31), counterparty
 * (2-10), VAT (32-40), sign (41), net (42-51), allocation (52-60). Lines with the same key are byte-identical.
 */
function pcn874DetailSortKey(buf: Buffer): string {
  const s = buf.toString('ascii');
  return [s.slice(0, 1), s.slice(10, 18), s.slice(18, 31), s.slice(1, 10), s.slice(31, 40), s.slice(40, 41), s.slice(41, 51), s.slice(51, 60)].join('|');
}

interface Pcn874DetailLine {
  buf: Buffer;
  tx: string;
  inputCategory: 'OTHER' | 'EQUIPMENT' | null;
  signedNetNis: bigint;
  signedEffVatNis: bigint;
  /** signed deductible VAT in agorot (before rounding) */
  vatDeductibleAgorot: bigint;
  factIds: string[];
}

interface Pcn874CollectedLines {
  tenant: { environment: string; vat_id: string; pcn874_report_type: '1' | '6' };
  details: Pcn874DetailLine[];
  omittedAllocationRejectedCount: number;
}

async function collectPcn874DetailLines(
  client: Client,
  params: { tenantId: string; vatReportPeriod: string }
): Promise<Pcn874CollectedLines> {
  const tenantRes = await client.query<{
    environment: string;
    vat_id: string;
    pcn874_report_type: '1' | '6';
  }>(`SELECT environment, vat_id, pcn874_report_type FROM ledger.tenants WHERE id = $1`, [params.tenantId]);
  if (tenantRes.rows.length === 0) {
    throw new Error(`Tenant ${params.tenantId} not visible in current session`);
  }
  const tenant = tenantRes.rows[0]!;

  // Fetch all POSTED journal_vat_facts belonging to fiscal_periods for this vat_report_period
  const factsRes = await client.query<{
    id: string;
    journal_entry_id: string;
    pcn874_tx_type: string;
    input_category: 'OTHER' | 'EQUIPMENT' | null;
    counterparty_vat_id: string;
    doc_date: Date | string;
    ref_group: string;
    doc_ref: string;
    doc_count: number;
    base_agorot: string;
    vat_total_agorot: string;
    vat_deductible_agorot: string;
    vat_non_deductible_agorot: string;
    allocation_number: string | null;
    customs_declaration_no: string | null;
    pair_fact_id: string | null;
    storno_reason: string | null;
  }>(
    `SELECT jvf.id, jvf.journal_entry_id, jvf.pcn874_tx_type, jvf.input_category, jvf.counterparty_vat_id,
            jvf.doc_date::text AS doc_date, jvf.ref_group, jvf.doc_ref, jvf.doc_count,
            jvf.base_agorot, jvf.vat_total_agorot, jvf.vat_deductible_agorot, jvf.vat_non_deductible_agorot,
            jvf.allocation_number, jvf.customs_declaration_no,
            jvf.pair_fact_id, jvf.storno_reason
       FROM ledger.journal_vat_facts jvf
       JOIN ledger.journal_entries je
         ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
       JOIN ledger.fiscal_periods fp
         ON fp.tenant_id = jvf.tenant_id AND fp.id = jvf.vat_period_id
      WHERE jvf.tenant_id = $1
        AND fp.vat_report_period = $2
        AND je.status = 'POSTED'
        AND NOT (jvf.pcn874_tx_type IN ('T','K','R','P','H','C') AND jvf.deductible_num_snapshot = 0)
        -- BH-30: a zero-VAT input fact of a live document of an UNREGISTERED supplier (0470: such a supplier never
        -- claims input VAT). 0630 no longer writes it; a fact written before 0630 stays in the ledger and is left out
        -- here. History facts (imported entries and documents) are not touched (OQ-04).
        AND NOT (jvf.pcn874_tx_type IN ('T','K','R','P','H','C')
                 AND jvf.vat_total_agorot = 0 AND jvf.vat_deductible_agorot = 0
                 AND je.import_batch_id IS NULL
                 AND EXISTS (SELECT 1
                               FROM ledger.documents d
                               JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
                              WHERE d.tenant_id = je.tenant_id AND d.id = je.source_doc_id
                                AND d.import_batch_id IS NULL
                                AND s.vat_registration_status = 'UNREGISTERED'))
      ${PCN874_FACT_ORDER_BY}`,
    [params.tenantId, params.vatReportPeriod]
  );

  // Identify ALLOCATION_REJECTED pairs whose combined net & vat sum to 0 and omit BOTH records!
  const factsById = new Map(factsRes.rows.map((r) => [r.id, r]));
  const omittedIds = new Set<string>();
  for (const row of factsRes.rows) {
    if (row.storno_reason === 'ALLOCATION_REJECTED' && row.pair_fact_id) {
      const orig = factsById.get(row.pair_fact_id);
      if (
        orig &&
        BigInt(orig.base_agorot) + BigInt(row.base_agorot) === 0n &&
        BigInt(orig.vat_deductible_agorot) + BigInt(row.vat_deductible_agorot) === 0n
      ) {
        omittedIds.add(row.id);
        omittedIds.add(orig.id);
      }
    }
  }

  // REG-11 Per-Invoice Aggregation:
  // journal_vat_facts stores 1 row per document line; PCN874 requires ONE detail record per invoice
  // (preserving separate OTHER vs EQUIPMENT O-header buckets when a single invoice mixes input categories).
  type GroupedPcnFact = {
    journal_entry_id: string;
    pcn874_tx_type: string;
    input_category: 'OTHER' | 'EQUIPMENT' | null;
    counterparty_vat_id: string;
    doc_date: string;
    ref_group: string;
    doc_ref: string;
    doc_count: number;
    base_agorot: bigint;
    vat_total_agorot: bigint;
    vat_deductible_agorot: bigint;
    vat_non_deductible_agorot: bigint;
    allocation_number: string | null;
    customs_declaration_no: string | null;
    factIds: string[];
  };
  const groupedFacts = new Map<string, GroupedPcnFact>();
  for (const row of factsRes.rows) {
    if (omittedIds.has(row.id)) continue;
    const docDateIso = toIsoDateStr(row.doc_date);
    const groupKey = [
      row.pcn874_tx_type,
      normNullableGroupKey(row.input_category),
      row.counterparty_vat_id,
      row.doc_ref,
      docDateIso,
      normNullableGroupKey(row.allocation_number),
      row.journal_entry_id,
      normNullableGroupKey(row.customs_declaration_no),
    ].join('\x00');

    const existing = groupedFacts.get(groupKey);
    if (existing) {
      existing.base_agorot += BigInt(row.base_agorot);
      existing.vat_total_agorot += BigInt(row.vat_total_agorot);
      existing.vat_deductible_agorot += BigInt(row.vat_deductible_agorot);
      existing.vat_non_deductible_agorot += BigInt(row.vat_non_deductible_agorot);
      existing.doc_count = Math.max(existing.doc_count, Number(row.doc_count));
      existing.factIds.push(row.id);
    } else {
      groupedFacts.set(groupKey, {
        journal_entry_id: row.journal_entry_id,
        pcn874_tx_type: row.pcn874_tx_type,
        input_category: row.input_category,
        counterparty_vat_id: row.counterparty_vat_id,
        doc_date: docDateIso,
        ref_group: row.ref_group,
        doc_ref: row.doc_ref,
        doc_count: Number(row.doc_count),
        base_agorot: BigInt(row.base_agorot),
        vat_total_agorot: BigInt(row.vat_total_agorot),
        vat_deductible_agorot: BigInt(row.vat_deductible_agorot),
        vat_non_deductible_agorot: BigInt(row.vat_non_deductible_agorot),
        allocation_number: row.allocation_number,
        customs_declaration_no: row.customs_declaration_no,
        factIds: [row.id],
      });
    }
  }

  const details: Pcn874DetailLine[] = [];
  for (const row of groupedFacts.values()) {
    const tx = row.pcn874_tx_type;
    // Per-invoice HALF_UP rounding on summed agorot to whole NIS FIRST (ADJ-04)
    const signedNetNis = roundHalfUpDiv(row.base_agorot, 100n);
    const signedVatNis = roundHalfUpDiv(row.vat_deductible_agorot, 100n);

    const isNegative = signedNetNis < 0n || (signedNetNis === 0n && signedVatNis < 0n);
    const signChar = isNegative ? '-' : '+';
    const absNetNis = signedNetNis < 0n ? -signedNetNis : signedNetNis;
    const absVatNis = signedVatNis < 0n ? -signedVatNis : signedVatNis;

    // Field 2: counterparty_vat_id (9 digits)
    let field2: string;
    if (tx === 'L' || tx === 'K') {
      field2 = '000000000';
    } else if (tx === 'R') {
      // Customs import declaration: 14 -> 9 rightmost digits!
      field2 = digitsRight(row.customs_declaration_no, 9);
    } else {
      field2 = digitsRight(row.counterparty_vat_id, 9);
    }

    // Field 4: ref_group (4 ASCII chars)
    const refGroup = (row.ref_group || '0000').toUpperCase().padEnd(4, ' ').slice(0, 4);

    // Field 5: ref_number (9 digits)
    let field5: string;
    if (tx === 'R') {
      field5 = '000000000';
    } else if (tx === 'L' || tx === 'K') {
      field5 = String(row.doc_count).padStart(9, '0');
    } else {
      field5 = digitsRight(row.doc_ref, 9);
    }

    // Field 6: vat_amount (9 digits, unsigned; 0 for Y)
    const effectiveVatNis = tx === 'Y' ? 0n : absVatNis;
    const signedEffVatNis = tx === 'Y' ? 0n : signedVatNis;

    // Field 9: short_allocation_number (9 rightmost digits)
    const field9 =
      tx === 'S' || tx === 'M' || tx === 'T' || tx === 'C'
        ? digitsRight(row.allocation_number, 9)
        : '000000000';

    const detail = Buffer.concat([
      Buffer.from(tx, 'ascii'),            // 1: entry_type (1)
      fmtNum(field2, 9),                   // 2: counterparty_vat_id (9)
      fmtDate8(row.doc_date),              // 3: invoice_date YYYYMMDD (8)
      Buffer.from(refGroup, 'ascii'),      // 4: ref_group (4)
      fmtNum(field5, 9),                   // 5: ref_number (9)
      fmtNum(effectiveVatNis, 9),          // 6: vat_amount whole NIS (9)
      Buffer.from(signChar, 'ascii'),      // 7: sign +/- (1)
      fmtNum(absNetNis, 10),               // 8: net_amount 100% whole NIS (10)
      fmtNum(field9, 9),                   // 9: short_allocation_number (9)
    ]);

    if (detail.length !== 60) {
      throw new Error(`PCN874 detail length mismatch: got ${detail.length}, expected 60`);
    }
    details.push({
      buf: detail,
      tx,
      inputCategory: row.input_category,
      signedNetNis,
      signedEffVatNis,
      vatDeductibleAgorot: row.vat_deductible_agorot,
      factIds: row.factIds,
    });
  }

  // BH-47: the file order follows the data of each line, not the first fact id of its invoice group. Two invoices
  // whose first facts tie on every data key (two journal entries) would otherwise keep the random id order. Ties left
  // after this sort are byte-identical lines; the input category (O header bucket) breaks them only for the totals.
  details.sort(
    (a, b) =>
      cmpBytes(pcn874DetailSortKey(a.buf), pcn874DetailSortKey(b.buf)) ||
      cmpBytes(a.inputCategory ?? '', b.inputCategory ?? '')
  );

  return { tenant, details, omittedAllocationRejectedCount: omittedIds.size };
}

export async function generatePcn874(
  client: Client,
  params: {
    tenantId: string;
    vatReportPeriod: string; // YYYYMM
    now?: Date;
    /**
     * BH-07: by default the generator refuses (PCN874_GL_MISMATCH / PCN874_GL_GATE_UNAVAILABLE) when the period's VAT
     * facts do not reconcile to the GL. Set this to build the file of such a period for viewing only: the result then
     * carries `notForTransmission: true` and the gate details. Never transmit that file.
     */
    allowGlMismatchForViewing?: boolean;
  }
): Promise<Pcn874GenerateResult> {
  if (!/^20[0-9]{2}(0[1-9]|1[0-2])$/.test(params.vatReportPeriod)) {
    throw new Error(`Invalid PCN874 report period: ${params.vatReportPeriod}`);
  }
  // BH-111 (spec 02 §3.1 field 3, errors 111-114): a period after the current Israeli month is refused. A period more
  // than 8 years back is generated (a re-print of an old month for the archive); BH-133: that file is marked
  // notForTransmission (reason PERIOD_OLDER_THAN_8_YEARS), and validatePcn874 flags it.
  const periodCheck = checkPcn874ReportPeriod(params.vatReportPeriod, params.now ?? new Date());
  if (periodCheck.status === 'PERIOD_FUTURE') {
    throw new Error(
      `PCN874_PERIOD_IN_FUTURE: report period ${params.vatReportPeriod} is after the current Israeli month ${periodCheck.currentPeriod} (spec 02 §3.1 field 3, errors 111-114)`
    );
  }

  // BH-132: the period is a VAT report period of the tenant (a bimonthly dealer's odd month is not).
  const membership = await checkPcn874ReportPeriodMembership(client, params);
  if (!membership.isReportPeriod) {
    throw new Pcn874RefusedError('PCN874_NOT_A_REPORT_PERIOD', membership.message!);
  }

  // C-20: cross-check against the ledger BEFORE the export.
  const glGate = await checkPcn874GlGate(client, params);
  if (glGate.status !== 'OK' && params.allowGlMismatchForViewing !== true) {
    throw new Pcn874RefusedError(glGate.status, glGate.message, glGate);
  }
  const notForTransmissionReasons: Pcn874GenerateResult['notForTransmissionReasons'] = [];
  if (glGate.status !== 'OK') notForTransmissionReasons.push(glGate.status);
  if (periodCheck.status === 'PERIOD_OLDER_THAN_8_YEARS') notForTransmissionReasons.push('PERIOD_OLDER_THAN_8_YEARS');

  const collected = await collectPcn874DetailLines(client, params);
  const tenant = collected.tenant;
  const nowParts = getJerusalemNowParts(params.now ?? new Date());

  let taxableSalesNis = 0n;
  let taxableSalesVatNis = 0n;
  let exemptZeroSalesNis = 0n;
  let salesRecordsCount = 0;
  let otherInputsVatNis = 0n;
  let equipmentInputsVatNis = 0n;
  let inputsRecordsCount = 0;

  const detailLines: Buffer[] = [];

  for (const line of collected.details) {
    const tx = line.tx;
    const signedNetNis = line.signedNetNis;
    const signedEffVatNis = line.signedEffVatNis;
    detailLines.push(line.buf);

    // Aggregate rounded line values into O header totals
    if (SALES_TX_TYPES.has(tx)) {
      salesRecordsCount += 1;
      if (signedEffVatNis !== 0n) {
        taxableSalesNis += signedNetNis;
        taxableSalesVatNis += signedEffVatNis;
      } else {
        exemptZeroSalesNis += signedNetNis;
      }
    } else if (INPUT_TX_TYPES.has(tx)) {
      inputsRecordsCount += 1;
      if (line.inputCategory === 'EQUIPMENT') {
        equipmentInputsVatNis += signedEffVatNis;
      } else {
        otherInputsVatNis += signedEffVatNis;
      }
    }
  }

  // Validate non-negative summary buckets required by SHAAM (errors 101-107, 129)
  if (
    taxableSalesNis < 0n ||
    taxableSalesVatNis < 0n ||
    exemptZeroSalesNis < 0n ||
    otherInputsVatNis < 0n ||
    equipmentInputsVatNis < 0n
  ) {
    throw new Error(
      `PCN874_129_NEGATIVE_HEADER_TOTAL: O header totals must be non-negative (sales=${taxableSalesNis}, salesVat=${taxableSalesVatNis}, exempt=${exemptZeroSalesNis}, otherIn=${otherInputsVatNis}, equipIn=${equipmentInputsVatNis})`
    );
  }

  const vatNetNis = taxableSalesVatNis - (otherInputsVatNis + equipmentInputsVatNis);
  const vatNetSign = vatNetNis < 0n ? '-' : '+';
  const vatNetAbs = vatNetNis < 0n ? -vatNetNis : vatNetNis;

  // Build O Header (131 bytes)
  const oHeader = Buffer.concat([
    Buffer.from('O', 'ascii'),                       // 1 (1)
    fmtNum(tenant.vat_id, 9),                        // 2 (2-10)
    fmtNum(params.vatReportPeriod, 6),               // 3 (11-16)
    Buffer.from(tenant.pcn874_report_type, 'ascii'), // 4 (17)
    fmtNum(nowParts.yyyymmdd, 8),                    // 5 (18-25)
    Buffer.from('+', 'ascii'),                       // 6 (26)
    fmtNum(taxableSalesNis, 11),                     // 7 (27-37)
    Buffer.from('+', 'ascii'),                       // 8 (38)
    fmtNum(taxableSalesVatNis, 9),                   // 9 (39-47)
    Buffer.from('+', 'ascii'),                       // 10 (48)
    fmtNum(0, 11),                                   // 11 (49-59)
    Buffer.from('+', 'ascii'),                       // 12 (60)
    fmtNum(0, 9),                                    // 13 (61-69)
    fmtNum(salesRecordsCount, 9),                    // 14 (70-78)
    Buffer.from('+', 'ascii'),                       // 15 (79)
    fmtNum(exemptZeroSalesNis, 11),                  // 16 (80-90)
    Buffer.from('+', 'ascii'),                       // 17 (91)
    fmtNum(otherInputsVatNis, 9),                    // 18 (92-100)
    Buffer.from('+', 'ascii'),                       // 19 (101)
    fmtNum(equipmentInputsVatNis, 9),                // 20 (102-110)
    fmtNum(inputsRecordsCount, 9),                   // 21 (111-119)
    Buffer.from(vatNetSign, 'ascii'),                // 22 (120)
    fmtNum(vatNetAbs, 11),                           // 23 (121-131)
  ]);

  if (oHeader.length !== 131) {
    throw new Error(`PCN874 O header length mismatch: got ${oHeader.length}, expected 131`);
  }

  // Build X Footer (10 bytes)
  const xFooter = Buffer.concat([Buffer.from('X', 'ascii'), fmtNum(tenant.vat_id, 9)]);
  if (xFooter.length !== 10) {
    throw new Error(`PCN874 X footer length mismatch: got ${xFooter.length}, expected 10`);
  }

  const chunks: Buffer[] = [oHeader, CRLF];
  for (const d of detailLines) {
    chunks.push(d, CRLF);
  }
  chunks.push(xFooter, CRLF);

  const fileBuffer = Buffer.concat(chunks);
  const sha256 = crypto.createHash('sha256').update(fileBuffer).digest('hex');

  return {
    fileBuffer,
    sha256,
    omittedAllocationRejectedCount: collected.omittedAllocationRejectedCount,
    glGate,
    notForTransmission: notForTransmissionReasons.length > 0,
    notForTransmissionReasons,
    header: {
      dealerVatId: tenant.vat_id,
      reportPeriod: params.vatReportPeriod,
      reportType: tenant.pcn874_report_type,
      generationDate: nowParts.yyyymmdd,
      taxableSalesNis,
      taxableSalesVatNis,
      exemptZeroSalesNis,
      salesRecordsCount,
      otherInputsVatNis,
      equipmentInputsVatNis,
      inputsRecordsCount,
      vatNetNis,
    },
  };
}

// ============================================================================
// Strict SHAAM PCN874 Byte-Level Validator
// ============================================================================

/**
 * opts.now: the clock of the period check (BH-111; default: now). The period is checked against the Israeli current month.
 */
export function validatePcn874(buf: Buffer, opts?: { now?: Date }): Pcn874ValidationReport {
  const errors: string[] = [];
  const findings: Pcn874ValidationFinding[] = [];
  const add = (code: string, line: number | null, message: string): void => {
    errors.push(message);
    findings.push({ code, line, message });
  };
  const fail = (detailCount: number): Pcn874ValidationReport => ({
    valid: false,
    errors,
    findings,
    detailCount,
    salesCount: 0,
    inputsCount: 0,
    vatNetNis: 0n,
  });

  // Enforce pure 7-bit ASCII
  for (let i = 0; i < buf.length; i++) {
    if (buf[i]! > 0x7f) {
      add('NON_ASCII', null, `Non-ASCII byte 0x${buf[i]!.toString(16)} at offset ${i}`);
      break;
    }
  }

  const text = buf.toString('ascii');
  if (!text.endsWith('\r\n')) {
    add('CRLF', null, 'PCN874 file must end with CRLF');
  }
  const rawLines = text.slice(0, -2).split('\r\n');
  if (rawLines.some((l) => l.includes('\n') || l.includes('\r'))) {
    add('CRLF', null, 'PCN874 contains bare CR or LF line terminator');
  }

  if (rawLines.length < 2) {
    add('802', null, 'PCN874 must have at least O and X lines');
    return fail(0);
  }

  const oLine = rawLines[0]!;
  const xLine = rawLines[rawLines.length - 1]!;
  const xLineNo = rawLines.length;

  if (oLine.length !== 131 || oLine[0] !== 'O') {
    add('803', 1, `Error 803: O header invalid (len=${oLine.length}, starts='${oLine[0]}')`);
  }
  if (xLine.length !== 10 || xLine[0] !== 'X') {
    add('804', xLineNo, `Error 804/126: X footer invalid (len=${xLine.length}, starts='${xLine[0]}')`);
  }

  const dealerVat = oLine.slice(1, 10);
  const xVat = xLine.slice(1, 10);
  if (!isValidIlId(dealerVat)) add('109', 1, `Error 109/110: invalid dealer VAT '${dealerVat}'`);
  if (dealerVat !== xVat) add('127', xLineNo, `Error 127: X VAT '${xVat}' != O VAT '${dealerVat}'`);

  if (oLine.length !== 131 || oLine[0] !== 'O' || xLine.length !== 10 || xLine[0] !== 'X') {
    return fail(Math.max(0, rawLines.length - 2));
  }

  // BH-111 (spec 02 §3.1 field 3, §6.1 errors 111-114, 151, 152): YYYYMM, not in the future, not more than 8 years back
  const reportPeriod = oLine.slice(10, 16);
  const pc = checkPcn874ReportPeriod(reportPeriod, opts?.now ?? new Date());
  if (pc.status === 'PERIOD_FORMAT') {
    add('PERIOD_FORMAT', 1, `Error 111-114: O report period '${reportPeriod}' is not YYYYMM`);
  } else if (pc.status === 'PERIOD_FUTURE') {
    add('PERIOD_FUTURE', 1, `Error 111-114: O report period ${reportPeriod} is in the future (current Israeli month ${pc.currentPeriod})`);
  } else if (pc.status === 'PERIOD_OLDER_THAN_8_YEARS') {
    add('PERIOD_OLDER_THAN_8_YEARS', 1,
      `Error 111-114: O report period ${reportPeriod} is more than 8 years (${PCN874_MAX_PERIOD_AGE_MONTHS} months) before the current Israeli month ${pc.currentPeriod}`);
  }

  const oSigns = [oLine[25], oLine[37], oLine[47], oLine[59], oLine[78], oLine[90], oLine[100]];
  if (oSigns.some((s) => s !== '+')) {
    add('101', 1, `Error 101-107: O header summary signs must all be '+'`);
  }

  const numericSlices: Array<[string, string]> = [
    ['taxableSales', oLine.slice(26, 37)],
    ['taxableSalesVat', oLine.slice(38, 47)],
    ['salesCount', oLine.slice(69, 78)],
    ['exemptSales', oLine.slice(79, 90)],
    ['otherInVat', oLine.slice(91, 100)],
    ['equipInVat', oLine.slice(101, 110)],
    ['inputsCount', oLine.slice(110, 119)],
    ['vatNetAmt', oLine.slice(120, 131)],
  ];
  for (const [label, slice] of numericSlices) {
    if (!/^[0-9]+$/.test(slice)) {
      add('803', 1, `Error 803: O header field '${label}' is non-numeric ('${slice}')`);
    }
  }
  if (errors.length > 0 && numericSlices.some(([, s]) => !/^[0-9]+$/.test(s))) {
    return fail(Math.max(0, rawLines.length - 2));
  }

  const oTaxSales = BigInt(oLine.slice(26, 37));
  const oTaxSalesVat = BigInt(oLine.slice(38, 47));
  const oSalesCnt = Number(oLine.slice(69, 78));
  const oExemptSales = BigInt(oLine.slice(79, 90));
  const oOtherInVat = BigInt(oLine.slice(91, 100));
  const oEquipInVat = BigInt(oLine.slice(101, 110));
  const oInputsCnt = Number(oLine.slice(110, 119));
  const oNetSign = oLine[119];
  const oNetAmt = BigInt(oLine.slice(120, 131));
  const oNetSigned = oNetSign === '-' ? -oNetAmt : oNetAmt;

  if (oNetSigned !== oTaxSalesVat - (oOtherInVat + oEquipInVat)) {
    add('125', 1, `Error 125: O net VAT (${oNetSigned}) != salesVat (${oTaxSalesVat}) - inputsVat (${oOtherInVat + oEquipInVat})`);
  }

  let detSalesCnt = 0;
  let detInputsCnt = 0;
  let sumTaxSales = 0n;
  let sumTaxSalesVat = 0n;
  let sumExemptSales = 0n;
  let sumInputsVat = 0n;
  const mcCheck = new Map<string, { m: bigint; c: bigint }>();
  const dupIndex: Pcn874DuplicateIndex = new Map();

  for (let i = 1; i < rawLines.length - 1; i++) {
    const d = rawLines[i]!;
    const lineNo = i + 1;
    if (d.length !== 60) {
      add('805', lineNo, `Error 805: detail line ${lineNo} length=${d.length}, expected 60`);
      continue;
    }
    const tx = d[0]!;
    const cpVat = d.slice(1, 10);
    const invDate = d.slice(10, 18);
    const refNum = d.slice(22, 31);
    const sign = d[40]!;
    const sgn = sign === '-' ? -1n : 1n;

    if (sign !== '+' && sign !== '-') {
      add('DETAIL_SIGN', lineNo, `Detail line ${lineNo}: invalid sign '${sign}'`);
    }
    if (!/^[0-9]{8}$/.test(invDate)) {
      add('206', lineNo, `Error 206: detail line ${lineNo} invalid date '${invDate}'`);
    }
    if ((tx === 'L' || tx === 'K') && cpVat !== '000000000') {
      add('LK_COUNTERPARTY', lineNo, `Detail line ${lineNo} (${tx}): counterparty VAT must be 000000000`);
    }
    if (tx === 'R' && refNum !== '000000000') {
      add('R_REF_NUMBER', lineNo, `Detail line ${lineNo} (R): ref_number must be 000000000`);
    }

    // §6.2 detail rules (201/202/204/205/210/211/212/214), shared with runPcn874PreFlight().
    checkPcn874DetailRules(d, lineNo, dupIndex, add);

    // Non-numeric amounts are reported above (210/211) and count as 0 in the totals below.
    const vatStr = d.slice(31, 40);
    const netStr = d.slice(41, 51);
    const vatAmt = /^[0-9]{9}$/.test(vatStr) ? BigInt(vatStr) : 0n;
    const netAmt = /^[0-9]{10}$/.test(netStr) ? BigInt(netStr) : 0n;

    if (tx === 'Y' && vatAmt !== 0n) {
      add('Y_VAT', lineNo, `Detail line ${lineNo} (Y): export vat_amount must be 0`);
    }

    if (SALES_TX_TYPES.has(tx)) {
      detSalesCnt += 1;
      if (vatAmt !== 0n) {
        sumTaxSales += sgn * netAmt;
        sumTaxSalesVat += sgn * vatAmt;
      } else {
        sumExemptSales += sgn * netAmt;
      }
      if (tx === 'M') {
        const key = `${cpVat}:${refNum}`;
        const cur = mcCheck.get(key) ?? { m: 0n, c: 0n };
        cur.m += sgn * vatAmt;
        mcCheck.set(key, cur);
      }
    } else if (INPUT_TX_TYPES.has(tx)) {
      detInputsCnt += 1;
      sumInputsVat += sgn * vatAmt;
      if (tx === 'C') {
        const key = `${cpVat}:${refNum}`;
        const cur = mcCheck.get(key) ?? { m: 0n, c: 0n };
        cur.c += sgn * vatAmt;
        mcCheck.set(key, cur);
      }
    } else {
      add('ENTRY_TYPE', lineNo, `Detail line ${lineNo}: unknown entry_type '${tx}'`);
    }
  }

  if (detSalesCnt !== oSalesCnt) add('302', 1, `Error 302: sales count O=${oSalesCnt} != detail=${detSalesCnt}`);
  if (detInputsCnt !== oInputsCnt) add('301', 1, `Error 301: inputs count O=${oInputsCnt} != detail=${detInputsCnt}`);
  if (sumTaxSales !== oTaxSales) add('TAXABLE_SALES_TOTAL', 1, `Taxable sales O=${oTaxSales} != detail=${sumTaxSales}`);
  if (sumTaxSalesVat !== oTaxSalesVat) add('307', 1, `Error 307: sales VAT O=${oTaxSalesVat} != detail=${sumTaxSalesVat}`);
  if (sumExemptSales !== oExemptSales) add('EXEMPT_SALES_TOTAL', 1, `Exempt/zero sales O=${oExemptSales} != detail=${sumExemptSales}`);
  if (sumInputsVat !== oOtherInVat + oEquipInVat) {
    add('306', 1, `Error 306: inputs VAT O=${oOtherInVat + oEquipInVat} != detail=${sumInputsVat}`);
  }

  for (const [k, v] of mcCheck.entries()) {
    if (v.c > v.m) {
      add('215', null, `Error 215: self-invoice C (${v.c}) > M (${v.m}) for ${k}`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    findings,
    detailCount: rawLines.length - 2,
    salesCount: detSalesCnt,
    inputsCount: detInputsCnt,
    vatNetNis: oNetSigned,
  };
}

// ============================================================================
// REG-11 Pre-Flight Validator (98% Validity Rule, Errors 229/218/219/208/215,
// Date-Versioned Statutory Thresholds) & Representative A/Z Envelope!
// ============================================================================

export interface Pcn874PreFlightFinding {
  errorCode:
    | '208'
    | '215'
    | '218'
    | '219'
    | '229'
    | 'R_DECLARATION_OWNERSHIP_UNVERIFIED'
    | 'REFUND_DETAILED_REQUIRED'
    | 'BELOW_98_PCT'
    | 'INTRA_UNION_VIOLATION'
    // BH-08: §6.2 detail-line rules on the lines the generator would write
    | '201'
    | '202'
    | '204'
    | '205'
    | '210'
    | '211'
    | '212'
    | '214'
    // BH-07: the PCN874 <-> GL gate (C-20)
    | 'PCN874_GL_MISMATCH'
    | 'PCN874_GL_GATE_UNAVAILABLE'
    // BH-133: the report period against the current Israeli month (spec 02 §6.1 errors 111-114)
    | 'PERIOD_FORMAT'
    | 'PERIOD_FUTURE'
    | 'PERIOD_OLDER_THAN_8_YEARS'
    // BH-132: the report period is not a VAT report period of the tenant (spec 02 §3.1 field 3, errors 151-152)
    | 'PCN874_NOT_A_REPORT_PERIOD';
  severity: 'ERROR' | 'WARNING';
  factId?: string;
  /** BH-08: 1-based line of the detail record in the file the generator would write (O header = line 1). */
  line?: number;
  vatAgorot: bigint;
  message: string;
}

export interface Pcn874PreFlightReport {
  passed: boolean;
  requiresDetailedRefundReview: boolean;
  validInputCoverageBps: number; // >= 9800 (98.00%) required by ITA!
  totalInputVatAgorot: bigint;
  totalOutputVatAgorot: bigint;
  netVatRefundAgorot: bigint;
  invalidInputVatAgorot: bigint;
  thresholds: {
    exemptDealerCapAgorot: bigint;
    refundDetailedThresholdAgorot: bigint;
    taxInvoiceMandatoryAgorot: bigint;
    vatLawCashCapAgorot: bigint;
    minValidCoverageBps: number;
  };
  findings: Pcn874PreFlightFinding[];
}

export async function runPcn874PreFlight(
  client: Client,
  params: {
    tenantId: string;
    vatReportPeriod: string; // YYYYMM
    validCustomsDeclarations?: Map<string, string>; // declarationNo -> importerVatId
    /** BH-133: the clock of the report period check (default: now), against the Israeli current month. */
    now?: Date;
  }
): Promise<Pcn874PreFlightReport> {
  // BH-133 (spec 02 §6.1 errors 111-114, pre-flight column): the report period is YYYYMM, not after the current Israeli
  // month and at most 8 years back. The same check as generatePcn874() and validatePcn874().
  const periodCheck = checkPcn874ReportPeriod(params.vatReportPeriod, params.now ?? new Date());
  // BH-145 (r8 note): a period that is not YYYYMM (six ASCII digits, month 01-12) gets the PERIOD_FORMAT finding and no
  // date math or query: 'abc' or full-width digits threw a raw RangeError ('Invalid time value'), 999913 reached
  // `$1::date` (raw 22009) and a NUL byte in a query parameter is a raw 22021. No row of the tenant belongs to it.
  if (periodCheck.status === 'PERIOD_FORMAT') {
    return {
      passed: false,
      requiresDetailedRefundReview: false,
      validInputCoverageBps: 10000,
      totalInputVatAgorot: 0n,
      totalOutputVatAgorot: 0n,
      netVatRefundAgorot: 0n,
      invalidInputVatAgorot: 0n,
      thresholds: {
        exemptDealerCapAgorot: 12283300n,
        refundDetailedThresholdAgorot: 2171800n,
        taxInvoiceMandatoryAgorot: 36200n,
        vatLawCashCapAgorot: 2911200n,
        minValidCoverageBps: 9800,
      },
      findings: [{
        errorCode: 'PERIOD_FORMAT',
        severity: 'ERROR',
        vatAgorot: 0n,
        message: `PERIOD_FORMAT: report period '${params.vatReportPeriod}' is not YYYYMM (spec 02 §3.1 field 3, §6.1 errors 111-114)`,
      }],
    };
  }

  const year = Number(params.vatReportPeriod.slice(0, 4));
  const month = Number(params.vatReportPeriod.slice(4, 6));
  const periodEndObj = new Date(Date.UTC(year, month, 0));
  const periodEndDate = periodEndObj.toISOString().slice(0, 10);
  const periodEndDay = periodEndObj.getUTCDate();

  const tenantRes = await client.query<{
    vat_id: string;
    environment: string;
    shaam_union_vat_id: string | null;
  }>(
    `SELECT vat_id, environment, shaam_union_vat_id FROM ledger.tenants WHERE id = $1`,
    [params.tenantId]
  );
  const tenant = tenantRes.rows[0]!;
  const shaamEnv = tenant.environment === 'LIVE' ? 'PRODUCTION' : 'SANDBOX';

  const threshRes = await client.query<{
    exempt_dealer_cap_agorot: string;
    refund_detailed_threshold_agorot: string;
    tax_invoice_mandatory_agorot: string;
    vat_law_cash_cap_agorot: string;
    min_valid_coverage_bps: number;
  }>(
    `SELECT exempt_dealer_cap_agorot, refund_detailed_threshold_agorot,
            tax_invoice_mandatory_agorot, vat_law_cash_cap_agorot, min_valid_coverage_bps
       FROM ledger.vat_statutory_thresholds
      WHERE $1::date >= effective_from AND (effective_to IS NULL OR $1::date <= effective_to)
      LIMIT 1`,
    [periodEndDate]
  );
  const tRow = threshRes.rows[0];
  const thresholds = {
    exemptDealerCapAgorot: BigInt(tRow?.exempt_dealer_cap_agorot ?? '12283300'),
    refundDetailedThresholdAgorot: BigInt(tRow?.refund_detailed_threshold_agorot ?? '2171800'),
    taxInvoiceMandatoryAgorot: BigInt(tRow?.tax_invoice_mandatory_agorot ?? '36200'),
    vatLawCashCapAgorot: BigInt(tRow?.vat_law_cash_cap_agorot ?? '2911200'),
    minValidCoverageBps: tRow?.min_valid_coverage_bps ?? 9800,
  };

  const factsRes = await client.query<{
    id: string;
    journal_entry_id: string;
    pair_fact_id: string | null;
    storno_reason: string | null;
    deductible_num_snapshot: number;
    pcn874_tx_type: string;
    counterparty_vat_id: string;
    doc_date: Date | string;
    doc_ref: string;
    base_agorot: string;
    vat_total_agorot: string;
    vat_deductible_agorot: string;
    vat_non_deductible_agorot: string;
    allocation_number: string | null;
    customs_declaration_no: string | null;
    doc_type_131: string | null;
    counterparty_vat_union_id: string | null;
    min_net_ref: string | null;
  }>(
    `SELECT jvf.id,
            jvf.journal_entry_id,
            jvf.pair_fact_id,
            jvf.storno_reason,
            jvf.deductible_num_snapshot,
            jvf.pcn874_tx_type,
            jvf.counterparty_vat_id,
            jvf.doc_date::text AS doc_date,
            jvf.doc_ref,
            jvf.base_agorot,
            jvf.vat_total_agorot,
            jvf.vat_deductible_agorot,
            jvf.vat_non_deductible_agorot,
            jvf.allocation_number,
            jvf.customs_declaration_no,
            d.doc_type AS doc_type_131,
            COALESCE(cust.vat_union_id, sup.vat_union_id) AS counterparty_vat_union_id,
            (SELECT sma.min_net_reference_agorot
               FROM ledger.shaam_minimum_amounts sma
              WHERE sma.shaam_env = $3
                AND jvf.doc_date >= sma.effective_from
                AND (sma.effective_to IS NULL OR jvf.doc_date <= sma.effective_to)
              LIMIT 1) AS min_net_ref
       FROM ledger.journal_vat_facts jvf
       JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
       JOIN ledger.fiscal_periods fp ON fp.tenant_id = jvf.tenant_id AND fp.id = jvf.vat_period_id
       LEFT JOIN ledger.documents d ON d.tenant_id = jvf.tenant_id AND d.id = je.source_doc_id
       LEFT JOIN ledger.customers cust ON cust.tenant_id = d.tenant_id AND cust.id = d.customer_id
       LEFT JOIN ledger.suppliers sup ON sup.tenant_id = d.tenant_id AND sup.id = d.supplier_id
      WHERE jvf.tenant_id = $1
        AND fp.vat_report_period = $2
        AND je.status = 'POSTED'
      ${PCN874_FACT_ORDER_BY}`,
    [params.tenantId, params.vatReportPeriod, shaamEnv]
  );

  // Mirror generatePcn874()'s EXACT omission logic:
  //   1. Collect all ALLOCATION_REJECTED storno rows AND their paired original pair_fact_id rows
  //   2. Exclude deductible_num_snapshot === 0 input rows
  const omittedIds = new Set<string>();
  for (const row of factsRes.rows) {
    if (row.storno_reason === 'ALLOCATION_REJECTED') {
      omittedIds.add(row.id);
      if (row.pair_fact_id) {
        omittedIds.add(row.pair_fact_id);
      }
    }
    if (INPUT_TX_TYPES.has(row.pcn874_tx_type) && Number(row.deductible_num_snapshot) === 0) {
      omittedIds.add(row.id);
    }
  }

  // REG-11 Per-Invoice Aggregation for Pre-Flight Validation:
  // Sum line-level journal_vat_facts per invoice so Error 229 & intra-union threshold checks
  // evaluate total invoice net (SUM(base_agorot) > min_net_ref) across all lines of the invoice!
  type GroupedPreFlightFact = {
    id: string;
    journal_entry_id: string;
    pcn874_tx_type: string;
    counterparty_vat_id: string;
    doc_date: string;
    doc_ref: string;
    base_agorot: bigint;
    vat_total_agorot: bigint;
    vat_deductible_agorot: bigint;
    vat_non_deductible_agorot: bigint;
    deductible_num_snapshot: number;
    allocation_number: string | null;
    customs_declaration_no: string | null;
    doc_type_131: string | null;
    counterparty_vat_union_id: string | null;
    min_net_ref: string | null;
    factIds: string[];
  };
  const groupedFacts = new Map<string, GroupedPreFlightFact>();
  for (const row of factsRes.rows) {
    if (omittedIds.has(row.id)) continue;
    const docDateIso = toIsoDateStr(row.doc_date);
    const groupKey = [
      row.pcn874_tx_type,
      row.counterparty_vat_id,
      row.doc_ref,
      docDateIso,
      normNullableGroupKey(row.allocation_number),
      row.journal_entry_id,
      normNullableGroupKey(row.customs_declaration_no),
    ].join('\x00');

    const existing = groupedFacts.get(groupKey);
    if (existing) {
      existing.base_agorot += BigInt(row.base_agorot);
      existing.vat_total_agorot += BigInt(row.vat_total_agorot);
      existing.vat_deductible_agorot += BigInt(row.vat_deductible_agorot);
      existing.vat_non_deductible_agorot += BigInt(row.vat_non_deductible_agorot);
      existing.deductible_num_snapshot = Math.max(
        existing.deductible_num_snapshot,
        Number(row.deductible_num_snapshot)
      );
      existing.factIds.push(row.id);
    } else {
      groupedFacts.set(groupKey, {
        id: row.id,
        journal_entry_id: row.journal_entry_id,
        pcn874_tx_type: row.pcn874_tx_type,
        counterparty_vat_id: row.counterparty_vat_id,
        doc_date: docDateIso,
        doc_ref: row.doc_ref,
        base_agorot: BigInt(row.base_agorot),
        vat_total_agorot: BigInt(row.vat_total_agorot),
        vat_deductible_agorot: BigInt(row.vat_deductible_agorot),
        vat_non_deductible_agorot: BigInt(row.vat_non_deductible_agorot),
        deductible_num_snapshot: Number(row.deductible_num_snapshot),
        allocation_number: row.allocation_number,
        customs_declaration_no: row.customs_declaration_no,
        doc_type_131: row.doc_type_131,
        counterparty_vat_union_id: row.counterparty_vat_union_id,
        min_net_ref: row.min_net_ref,
        factIds: [row.id],
      });
    }
  }

  const findings: Pcn874PreFlightFinding[] = [];

  // BH-133: the report period check (periodCheck, above; PERIOD_FORMAT has returned already).
  if (periodCheck.status !== 'OK') {
    const why =
      periodCheck.status === 'PERIOD_FUTURE'
        ? `report period ${params.vatReportPeriod} is after the current Israeli month ${periodCheck.currentPeriod}`
        : `report period ${params.vatReportPeriod} is more than 8 years (${PCN874_MAX_PERIOD_AGE_MONTHS} months) before the current Israeli month ${periodCheck.currentPeriod}; such a file is for the archive, never for transmission`;
    findings.push({
      errorCode: periodCheck.status,
      severity: 'ERROR',
      vatAgorot: 0n,
      message: `${periodCheck.status}: ${why} (spec 02 §3.1 field 3, §6.1 errors 111-114)`,
    });
  }

  // BH-132 (spec 02 §3.1 field 3, errors 151-152): the period is a VAT report period of the tenant.
  const membership = await checkPcn874ReportPeriodMembership(client, params);
  if (!membership.isReportPeriod) {
    findings.push({
      errorCode: 'PCN874_NOT_A_REPORT_PERIOD',
      severity: 'ERROR',
      vatAgorot: 0n,
      message: `PCN874_NOT_A_REPORT_PERIOD: ${membership.message}`,
    });
  }

  // BH-07 (C-20): the PCN874 <-> GL gate of v_pcn874_workpaper. A mismatch blocks the export.
  const glGate = await checkPcn874GlGate(client, params);
  if (glGate.status !== 'OK') {
    const gap = glGate.periods.reduce(
      (acc, p) =>
        acc +
        (p.outputGlDiffAgorot < 0n ? -p.outputGlDiffAgorot : p.outputGlDiffAgorot) +
        (p.inputGlDiffAgorot < 0n ? -p.inputGlDiffAgorot : p.inputGlDiffAgorot),
      0n
    );
    findings.push({
      errorCode: glGate.status,
      severity: 'ERROR',
      vatAgorot: gap,
      message: `${glGate.status}: ${glGate.message}`,
    });
  }

  // BH-08: §6.2 detail-line rules (201/202/204/205/210/211/212/214) on the exact lines the generator would write,
  // through the same rule function as validatePcn874(). An input line with an error is invalid input VAT below.
  const invalidFactIds = new Set<string>();
  {
    const collected = await collectPcn874DetailLines(client, params);
    const dupIndex: Pcn874DuplicateIndex = new Map();
    collected.details.forEach((line, idx) => {
      const lineNo = idx + 2; // the O header is line 1
      const absVatAg = line.vatDeductibleAgorot < 0n ? -line.vatDeductibleAgorot : line.vatDeductibleAgorot;
      checkPcn874DetailRules(line.buf.toString('ascii'), lineNo, dupIndex, (code, ln, message) => {
        findings.push({
          errorCode: code as Pcn874PreFlightFinding['errorCode'],
          severity: 'ERROR',
          factId: line.factIds[0],
          line: ln,
          vatAgorot: absVatAg,
          message,
        });
        if (INPUT_TX_TYPES.has(line.tx)) {
          for (const id of line.factIds) invalidFactIds.add(id);
        }
      });
    });
  }

  let totalInputVat = 0n;
  let totalSignedInputVat = 0n;
  let totalOutputVat = 0n;
  let invalidInputVat = 0n;
  const mcByKey = new Map<string, { m: bigint; c: bigint; invalidC: bigint }>();
  // Match PostgreSQL `(period_end - INTERVAL '6 months')::date` exact calendar subtraction
  // (e.g., 2026-06-30 -> 2025-12-30; clamps day to target month's last day like PG INTERVAL).
  let cutoffYear = year;
  let cutoffMonth = month - 6;
  if (cutoffMonth <= 0) {
    cutoffYear -= 1;
    cutoffMonth += 12;
  }
  const cutoffMonthLastDay = new Date(Date.UTC(cutoffYear, cutoffMonth, 0)).getUTCDate();
  const sixMonthsCutoff = new Date(
    Date.UTC(cutoffYear, cutoffMonth - 1, Math.min(periodEndDay, cutoffMonthLastDay))
  )
    .toISOString()
    .slice(0, 10);

  for (const r of groupedFacts.values()) {
    const tx = r.pcn874_tx_type;
    const base = r.base_agorot;
    const vat = r.vat_deductible_agorot;
    const absBase = base < 0n ? -base : base;
    const absVat = vat < 0n ? -vat : vat;
    const deductibleNum = r.deductible_num_snapshot;
    const docDateIso = r.doc_date;

    const isInput = INPUT_TX_TYPES.has(tx);
    const isSales = SALES_TX_TYPES.has(tx);
    if (isInput) {
      if (absVat > 0n) totalInputVat += absVat;
      totalSignedInputVat += vat;
    } else if (isSales && tx !== 'Y') {
      totalOutputVat += vat;
    }

    if (tx === 'C') {
      const key = `${r.counterparty_vat_id}:${digitsRight(r.doc_ref, 9)}`;
      const cur = mcByKey.get(key) ?? { m: 0n, c: 0n, invalidC: 0n };
      cur.c += vat;
      mcByKey.set(key, cur);
    } else if (tx === 'M') {
      const key = `${r.counterparty_vat_id}:${digitsRight(r.doc_ref, 9)}`;
      const cur = mcByKey.get(key) ?? { m: 0n, c: 0n, invalidC: 0n };
      cur.m += vat;
      mcByKey.set(key, cur);
    }

    // BH-08: an input invoice whose detail line breaks a §6.2 rule is not valid input VAT.
    let rowInvalid = r.factIds.some((id) => invalidFactIds.has(id));

    // Error 229: Missing/invalid 9-digit allocation_number on T input strictly > date threshold with VAT > 0
    if (tx === 'T' && absVat > 0n && r.min_net_ref && absBase > BigInt(r.min_net_ref)) {
      const digits = (r.allocation_number ?? '').replace(/\D/g, '');
      if (digits.length < 9 || /^0+$/.test(digits)) {
        findings.push({
          errorCode: '229',
          severity: 'ERROR',
          factId: r.id,
          vatAgorot: absVat,
          message: `Error 229: Input fact ${r.doc_ref} (base=${absBase}) exceeds threshold ${r.min_net_ref} without valid 9-digit allocation number`,
        });
        rowInvalid = true;
      }
    }

    // Error 218 (missing/non-existent customs declaration), Error 219 (importer VAT mismatch),
    // & REG-15 fail-closed R_DECLARATION_OWNERSHIP_UNVERIFIED when Global Gate registry map is omitted
    if (tx === 'R') {
      const decl = (r.customs_declaration_no ?? '').replace(/\D/g, '');
      const decl9 = digitsRight(decl, 9);
      if (decl.length < 9 || decl.length > 14 || /^0+$/.test(decl) || /^0+$/.test(decl9)) {
        findings.push({
          errorCode: '218',
          severity: 'ERROR',
          factId: r.id,
          vatAgorot: absVat,
          message: `Error 218: Import fact ${r.id} has invalid customs_declaration_no '${r.customs_declaration_no ?? ''}' (must be 9-14 digits with non-zero trailing 9 digits)`,
        });
        rowInvalid = true;
      } else if (params.validCustomsDeclarations === undefined) {
        findings.push({
          errorCode: 'R_DECLARATION_OWNERSHIP_UNVERIFIED',
          severity: 'ERROR',
          factId: r.id,
          vatAgorot: absVat,
          message: `R_DECLARATION_OWNERSHIP_UNVERIFIED: Import fact ${r.id} (customs_declaration_no=${decl}) cannot be verified against Global Gate importer ownership because validCustomsDeclarations was not supplied`,
        });
        rowInvalid = true;
      } else {
        const ownerVat =
          params.validCustomsDeclarations.get(decl) ??
          params.validCustomsDeclarations.get(digitsRight(decl, 9));
        if (!ownerVat) {
          findings.push({
            errorCode: '218',
            severity: 'ERROR',
            factId: r.id,
            vatAgorot: absVat,
            message: `Error 218: Customs declaration ${decl} not found in Global Gate registry`,
          });
          rowInvalid = true;
        } else if (ownerVat !== tenant.vat_id) {
          findings.push({
            errorCode: '219',
            severity: 'ERROR',
            factId: r.id,
            vatAgorot: absVat,
            message: `Error 219: Customs declaration ${decl} belongs to importer ${ownerVat}, not tenant ${tenant.vat_id}`,
          });
          rowInvalid = true;
        }
      }
    }

    // Error 208: Input VAT older than 6 months (strictly guarded by absVat > 0n && deductibleNum > 0)
    if (isInput && absVat > 0n && deductibleNum > 0 && docDateIso < sixMonthsCutoff) {
      findings.push({
        errorCode: '208',
        severity: 'ERROR',
        factId: r.id,
        vatAgorot: absVat,
        message: `Error 208: Input VAT fact ${r.doc_ref} (${docDateIso}) is older than 6 months before ${periodEndDate}`,
      });
      rowInvalid = true;
    }

    // Intra-VAT-Union compliance check (ITA 2026-07-01 mandatory allocation & 2027-07-01 end of 310 consolidated)
    const isIntraUnionMember = Boolean(
      tenant.shaam_union_vat_id &&
        (r.counterparty_vat_union_id === tenant.shaam_union_vat_id ||
          r.counterparty_vat_id === tenant.shaam_union_vat_id)
    );
    if (r.doc_type_131 === '310' && docDateIso >= '2027-07-01' && isIntraUnionMember) {
      findings.push({
        errorCode: 'INTRA_UNION_VIOLATION',
        severity: 'ERROR',
        factId: r.id,
        vatAgorot: absVat,
        message: `VAT_UNION_CONSOLIDATED_ENDED_2027: Consolidated 310 invoice ${r.doc_ref} (${docDateIso}) for intra-VAT-union is forbidden on/after 2027-07-01`,
      });
      rowInvalid = true;
    } else if (
      isIntraUnionMember &&
      docDateIso >= '2026-07-01' &&
      absVat > 0n &&
      r.min_net_ref &&
      absBase > BigInt(r.min_net_ref) &&
      (tx === 'S' || tx === 'T')
    ) {
      const digits = (r.allocation_number ?? '').replace(/\D/g, '');
      if (digits.length < 9 || /^0+$/.test(digits)) {
        findings.push({
          errorCode: 'INTRA_UNION_VIOLATION',
          severity: 'ERROR',
          factId: r.id,
          vatAgorot: absVat,
          message: `INTRA_UNION_ALLOCATION_REQUIRED: Intra-VAT-union fact ${r.doc_ref} (${tx}, ${docDateIso}) exceeds threshold ${r.min_net_ref} without valid 9-digit allocation number`,
        });
        rowInvalid = true;
      }
    }

    if (isInput && rowInvalid) {
      invalidInputVat += absVat;
      if (tx === 'C') {
        const key = `${r.counterparty_vat_id}:${digitsRight(r.doc_ref, 9)}`;
        const cur = mcByKey.get(key);
        if (cur) cur.invalidC += absVat;
      }
    }
  }

  // Error 215: Unpaired self-invoice C vs M — ALWAYS check per (counterparty_vat_id, doc_ref_9) key!
  // Legal Reg 18 partial deduction (C < M) passes cleanly; illegal unpaired C on Supplier B is never masked by Supplier A.
  for (const [k, v] of mcByKey.entries()) {
    if (v.c > v.m) {
      const excess = v.c - v.m;
      findings.push({
        errorCode: '215',
        severity: 'ERROR',
        vatAgorot: excess,
        message: `Error 215: Unpaired self-invoice C VAT (${v.c} agorot) exceeds M VAT (${v.m} agorot) for ${k}`,
      });
      const addInvalid = excess > v.invalidC ? excess - v.invalidC : 0n;
      invalidInputVat += addInvalid;
      if (invalidInputVat > totalInputVat) invalidInputVat = totalInputVat;
    }
  }

  // Reg 23(c) Detailed Refund Review Threshold (21,718 ILS in 2026)
  const netVatRefund = totalSignedInputVat - totalOutputVat;
  const requiresDetailedRefundReview = netVatRefund > thresholds.refundDetailedThresholdAgorot;
  if (requiresDetailedRefundReview) {
    findings.push({
      errorCode: 'REFUND_DETAILED_REQUIRED',
      severity: 'WARNING',
      vatAgorot: netVatRefund,
      message: `REFUND_DETAILED_REQUIRED: Net VAT refund (${netVatRefund} agorot) exceeds statutory detailed-filing threshold (${thresholds.refundDetailedThresholdAgorot} agorot)`,
    });
  }

  const validCoverageBps =
    totalInputVat === 0n
      ? 10000
      : Number(((totalInputVat - invalidInputVat) * 10000n) / totalInputVat);

  if (validCoverageBps < thresholds.minValidCoverageBps) {
    findings.push({
      errorCode: 'BELOW_98_PCT',
      severity: 'ERROR',
      vatAgorot: invalidInputVat,
      message: `PCN874_BELOW_98_PCT_THRESHOLD: Valid input VAT coverage ${(validCoverageBps / 100).toFixed(2)}% < required ${(thresholds.minValidCoverageBps / 100).toFixed(2)}% (file will be rejected in full by ITA!)`,
    });
  }

  return {
    passed: findings.filter((f) => f.severity === 'ERROR').length === 0,
    requiresDetailedRefundReview,
    validInputCoverageBps: validCoverageBps,
    totalInputVatAgorot: totalInputVat,
    totalOutputVatAgorot: totalOutputVat,
    netVatRefundAgorot: netVatRefund,
    invalidInputVatAgorot: invalidInputVat,
    thresholds,
    findings,
  };
}

/**
 * REG-11 Multi-Client Representative Transmission Envelope (ITA Appendix B exact byte lengths):
 *   - Record A: 'A' + 9-digit RepVAT + 6-digit YYYYMM + CRLF (16B + CRLF)
 *   - Embedded client O..X payloads
 *   - Record Z: 'Z' + 9-digit NumDealers + 9-digit TotalDetailEntries + CRLF (19B + CRLF)
 */
export function buildPcn874RepresentativeEnvelope(params: {
  representativeVatId: string;
  reportPeriod: string; // YYYYMM
  clientFiles: Buffer[];
}): { fileName: string; envelopeBuffer: Buffer; sha256: string } {
  if (!isValidIlId(params.representativeVatId)) {
    throw new Error(`Invalid representative VAT ID: ${params.representativeVatId}`);
  }
  if (!/^20[0-9]{2}(0[1-9]|1[0-2])$/.test(params.reportPeriod)) {
    throw new Error(`Invalid PCN874 report period: ${params.reportPeriod}`);
  }
  if (params.clientFiles.length === 0) {
    throw new Error('PCN874_ENVELOPE_EMPTY');
  }

  let totalDetailEntries = 0;
  for (const cf of params.clientFiles) {
    const text = cf.toString('ascii');
    const lines = text.slice(0, text.endsWith('\r\n') ? -2 : undefined).split('\r\n');
    for (const line of lines) {
      if (line.length > 0 && line[0] !== 'O' && line[0] !== 'X') {
        totalDetailEntries += 1;
      }
    }
  }

  const aHeader = Buffer.concat([
    Buffer.from('A', 'ascii'),
    fmtNum(params.representativeVatId, 9),
    fmtNum(params.reportPeriod, 6),
    CRLF,
  ]);
  const zFooter = Buffer.concat([
    Buffer.from('Z', 'ascii'),
    fmtNum(params.clientFiles.length, 9),
    fmtNum(totalDetailEntries, 9),
    CRLF,
  ]);
  const envelopeBuffer = Buffer.concat([aHeader, ...params.clientFiles, zFooter]);
  return {
    fileName: `PCN874_${params.representativeVatId}_${params.reportPeriod}.TXT`,
    envelopeBuffer,
    sha256: crypto.createHash('sha256').update(envelopeBuffer).digest('hex'),
  };
}

export function validatePcn874RepresentativeEnvelope(buf: Buffer): {
  valid: boolean;
  errors: string[];
  clientCount: number;
  totalDetailEntries: number;
  clientReports: Pcn874ValidationReport[];
} {
  const errors: string[] = [];
  for (let i = 0; i < buf.length; i++) {
    if (buf[i]! > 0x7f) {
      errors.push(`Non-ASCII byte 0x${buf[i]!.toString(16)} at offset ${i}`);
      break;
    }
  }
  const text = buf.toString('ascii');
  if (!text.endsWith('\r\n')) errors.push('Envelope must terminate with CRLF');
  const lines = text.slice(0, text.endsWith('\r\n') ? -2 : undefined).split('\r\n');
  if (lines.some((l) => l.includes('\n') || l.includes('\r'))) {
    errors.push('Envelope contains bare CR or LF line terminator');
  }
  if (lines.length < 4) {
    return {
      valid: false,
      errors: [...errors, 'Envelope too short'],
      clientCount: 0,
      totalDetailEntries: 0,
      clientReports: [],
    };
  }
  const aLine = lines[0]!;
  const zLine = lines[lines.length - 1]!;
  if (aLine.length !== 16 || aLine[0] !== 'A') {
    errors.push(`Invalid A header (len=${aLine.length}, expected 16)`);
  }
  if (zLine.length !== 19 || zLine[0] !== 'Z') {
    errors.push(`Invalid Z footer (len=${zLine.length}, expected 19)`);
  }
  const aRep = aLine.slice(1, 10);
  const aPeriod = aLine.slice(10, 16);
  if (!isValidIlId(aRep)) errors.push(`Invalid representative VAT ID in A header: '${aRep}'`);
  if (!/^20[0-9]{2}(0[1-9]|1[0-2])$/.test(aPeriod)) {
    errors.push(`Invalid reporting period in A header: '${aPeriod}'`);
  }
  const zDealersStr = zLine.slice(1, 10);
  const zDetailsStr = zLine.slice(10, 19);
  if (!/^[0-9]{9}$/.test(zDealersStr)) {
    errors.push(`Invalid dealer count in Z footer: '${zDealersStr}'`);
  }
  if (!/^[0-9]{9}$/.test(zDetailsStr)) {
    errors.push(`Invalid total detail entries in Z footer: '${zDetailsStr}'`);
  }
  const expectedClients = /^[0-9]{9}$/.test(zDealersStr) ? Number(zDealersStr) : -1;
  const expectedTotalDetails = /^[0-9]{9}$/.test(zDetailsStr) ? Number(zDetailsStr) : -1;

  // Split embedded O..X client payload sections and run full validatePcn874() on EACH client block!
  const innerLines = lines.slice(1, -1);
  const clientBlocks: string[][] = [];
  let currentBlock: string[] | null = null;
  for (let i = 0; i < innerLines.length; i++) {
    const line = innerLines[i]!;
    if (line[0] === 'O') {
      if (currentBlock !== null) {
        errors.push(`Embedded payload error at line ${i + 2}: encountered new O header before closing X footer`);
        clientBlocks.push(currentBlock);
      }
      currentBlock = [line];
    } else if (line[0] === 'X') {
      if (currentBlock === null) {
        errors.push(`Embedded payload error at line ${i + 2}: orphan X footer without preceding O header`);
      } else {
        currentBlock.push(line);
        clientBlocks.push(currentBlock);
        currentBlock = null;
      }
    } else {
      if (currentBlock === null) {
        errors.push(`Embedded payload error at line ${i + 2}: detail line outside O..X client block`);
      } else {
        currentBlock.push(line);
      }
    }
  }
  if (currentBlock !== null) {
    errors.push('Embedded payload error: trailing O client block missing closing X footer');
    clientBlocks.push(currentBlock);
  }

  if (expectedClients >= 0 && clientBlocks.length !== expectedClients) {
    errors.push(`Embedded client count mismatch: expected=${expectedClients}, actualBlocks=${clientBlocks.length}`);
  }

  const clientReports: Pcn874ValidationReport[] = [];
  let actualTotalDetails = 0;
  for (let idx = 0; idx < clientBlocks.length; idx++) {
    const block = clientBlocks[idx]!;
    const clientBuf = Buffer.from(block.join('\r\n') + '\r\n', 'ascii');
    const report = validatePcn874(clientBuf);
    clientReports.push(report);
    actualTotalDetails += report.detailCount;

    for (const err of report.errors) {
      errors.push(`Client #${idx + 1}: ${err}`);
    }

    const clientOLine = block[0]!;
    const clientPeriod = clientOLine.slice(10, 16);
    if (clientPeriod !== aPeriod) {
      errors.push(`Client #${idx + 1}: O header period '${clientPeriod}' != envelope A period '${aPeriod}'`);
    }
  }

  if (expectedTotalDetails >= 0 && actualTotalDetails !== expectedTotalDetails) {
    errors.push(
      `Total detail entries mismatch: Z(${expectedTotalDetails}) != actual(${actualTotalDetails})`
    );
  }

  return {
    valid: errors.length === 0,
    errors,
    clientCount: clientBlocks.length,
    totalDetailEntries: actualTotalDetails,
    clientReports,
  };
}
