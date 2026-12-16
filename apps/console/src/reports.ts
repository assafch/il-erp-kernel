// CPA report screens (spec 05 §6): the 6 Annex E(a) fields on top, rows paged by the view's page_no, and the
// end-of-output marker after the last row of the last page only.
import { STATUTORY_REPORT_END_MARKER } from '../../../src/compliance/statutory-report-renderer.js';
import { esc, formatByKey } from './format.js';

export interface ReportDef {
  reportNo: number;
  code: string;
  view: string;
  titleHe: string;
  periodCut: 'FISCAL_PERIOD' | 'FISCAL_YEAR' | 'VAT_PERIOD' | 'TAX_YEAR' | 'AS_OF_TODAY' | 'CALENDAR_MONTH';
}

/** Must equal ledger.cpa_report_catalog (a test compares them). Identifiers in SQL come only from this list. */
export const REPORTS: readonly ReportDef[] = Object.freeze([
  { reportNo: 1, code: 'TB', view: 'v_trial_balance', titleHe: 'מאזן בוחן', periodCut: 'FISCAL_PERIOD' },
  { reportNo: 1, code: 'DOCSUM', view: 'v_open_format_doc_summary', titleHe: 'ריכוז מסמכים לפי נספח 1 (סעיף 2.6 ב\')', periodCut: 'FISCAL_YEAR' },
  { reportNo: 2, code: 'GL', view: 'v_account_ledger_report', titleHe: 'כרטסת הנהלת חשבונות', periodCut: 'FISCAL_PERIOD' },
  { reportNo: 3, code: '6111', view: 'v_form_6111_report', titleHe: 'דוח התאמה למס במבנה טופס 6111', periodCut: 'FISCAL_YEAR' },
  { reportNo: 4, code: 'PCN874', view: 'v_pcn874_workpaper', titleHe: 'גיליון עבודה מע"מ מפורט (PCN874)', periodCut: 'VAT_PERIOD' },
  { reportNo: 5, code: 'WHT856', view: 'v_wht_856_summary', titleHe: 'ריכוז ניכוי במקור לספקים (856)', periodCut: 'TAX_YEAR' },
  { reportNo: 6, code: 'AGING', view: 'v_ar_ap_aging', titleHe: 'גיול חובות לקוחות וספקים', periodCut: 'AS_OF_TODAY' },
  { reportNo: 6, code: 'BANKREC', view: 'v_bank_unreconciled_gl_lines', titleHe: 'תנועות בנק בספרים שלא הותאמו לדף הבנק', periodCut: 'AS_OF_TODAY' },
  { reportNo: 6, code: 'OBLIGO', view: 'v_cpa_customer_obligo', titleHe: 'אובליגו לקוחות', periodCut: 'AS_OF_TODAY' },
  { reportNo: 7, code: 'PREPAY', view: 'v_prepaybook_advances', titleHe: 'פנקס מקדמות מס הכנסה', periodCut: 'FISCAL_YEAR' },
  { reportNo: 7, code: 'UNBILLED', view: 'v_cpa_unbilled_deliveries', titleHe: 'תעודות משלוח שטרם חויבו (חיתוך סוף שנה)', periodCut: 'AS_OF_TODAY' },
  { reportNo: 7, code: 'GRNI', view: 'v_cpa_grni_unbilled_receipts', titleHe: 'קבלות טובין שטרם התקבלה עליהן חשבונית (חיתוך סוף שנה)', periodCut: 'AS_OF_TODAY' },
  { reportNo: 8, code: 'M100', view: 'v_open_format_m100', titleHe: 'ספר מלאי — ריכוז תנועות פריט (M100)', periodCut: 'FISCAL_PERIOD' },
  { reportNo: 9, code: '1342', view: 'v_form_1342_fixed_assets', titleHe: 'טופס י"א — רכוש קבוע ופחת (1342)', periodCut: 'FISCAL_YEAR' },
  { reportNo: 9, code: 'CASHFLOW', view: 'v_cpa_cashflow_actuals', titleHe: 'תזרים מזומנים בפועל', periodCut: 'CALENDAR_MONTH' },
]);

export const REPORT_BY_VIEW: ReadonlyMap<string, ReportDef> = new Map(REPORTS.map((r) => [r.view, r]));

/**
 * BH-43 (migration 0670): one output holds one fiscal period. Fiscal period 13 (ADJUSTMENT) and period 14 (CLOSING) have
 * the same dates, so the views built per fiscal period number their rows, pages and end marker per period_code too, and
 * a reader must select by (period_from, period_to, period_code). The other views keep (period_from, period_to).
 */
export function outputByPeriodCode(def: ReportDef): boolean {
  return def.periodCut === 'FISCAL_PERIOD' || def.periodCut === 'VAT_PERIOD';
}

/** One output of a report view. pc is the fiscal period code for the per-period views, else null. */
export interface OutputKey { pf: string; pt: string; pc: string | null }

/** The format of ledger.fiscal_periods.period_code (YYYY-NN). */
export const PERIOD_CODE_RE = /^\d{4}-\d{2}$/;

/**
 * The outputs of a view, latest first, with their row counts: rows of { pf, pt, pc, n }. `def` comes from REPORTS only.
 * With no `limit` every output is listed (BH-60: a report run that must be complete, e.g. the cut-over rehearsal); a
 * `limit` keeps the newest outputs only (the console screen's period list).
 */
export function outputKeysSql(def: ReportDef, limit?: number): string {
  if (!REPORT_BY_VIEW.has(def.view) || (limit !== undefined && (!Number.isInteger(limit) || limit < 1))) {
    throw new Error('outputKeysSql: unknown view or bad limit');
  }
  const pc = outputByPeriodCode(def) ? 'period_code::text' : 'NULL::text';
  return `SELECT period_from::text AS pf, period_to::text AS pt, ${pc} AS pc, count(*)::text AS n FROM ledger.${def.view}
           GROUP BY 1, 2, 3 ORDER BY 1 DESC, 2 DESC, 3 DESC${limit !== undefined ? ` LIMIT ${limit}` : ''}`;
}

/**
 * BH-60: keep at most `max` outputs (newest first, as outputKeysSql lists them) and say how many were left out.
 * `max` null = no cap. A caller that cuts must tell the reader (the number left out), never cut in silence.
 */
export function limitOutputs<T>(keys: readonly T[], max: number | null): { kept: T[]; omitted: number } {
  if (max !== null && (!Number.isInteger(max) || max < 1)) throw new Error('limitOutputs: max must be a positive integer or null');
  const kept = max === null ? [...keys] : keys.slice(0, max);
  return { kept, omitted: keys.length - kept.length };
}

/** The rows of one output in row_no order. A per-period view needs pc: without it two fiscal periods would merge. */
export function outputRowsQuery(def: ReportDef, k: OutputKey): { text: string; values: string[] } {
  if (!REPORT_BY_VIEW.has(def.view)) throw new Error('outputRowsQuery: unknown view');
  if (outputByPeriodCode(def)) {
    if (k.pc === null || !PERIOD_CODE_RE.test(k.pc)) throw new Error('outputRowsQuery: a per-period report needs its period code');
    return {
      text: `SELECT * FROM ledger.${def.view} WHERE period_from = $1::date AND period_to = $2::date AND period_code = $3::text ORDER BY row_no`,
      values: [k.pf, k.pt, k.pc],
    };
  }
  return { text: `SELECT * FROM ledger.${def.view} WHERE period_from = $1::date AND period_to = $2::date ORDER BY row_no`, values: [k.pf, k.pt] };
}

/** The file name of one output: the period code tells period 13 from period 14 of the same dates. */
export function outputFileName(def: ReportDef, k: OutputKey): string {
  return `${def.code}-${k.pf}_${k.pt}${k.pc !== null ? `-p${k.pc}` : ''}.html`;
}

/** The short label of one output (period links). */
export function outputLabel(k: OutputKey): string {
  return `${k.pf === k.pt ? k.pt : `${k.pf}–${k.pt}`}${k.pc !== null ? ` (${k.pc})` : ''}`;
}

/** Columns every report view starts with (spec 05 §6 header + paging). Not repeated in the table body. */
export const HEADER_COLUMNS = [
  'tenant_id', 'report_code', 'report_title_he', 'taxpayer_name', 'taxpayer_vat_id', 'period_from', 'period_to',
  'generated_at', 'generated_at_il', 'page_no', 'pages_total', 'row_no', 'rows_total', 'end_of_output_marker',
] as const;

const COLUMN_HE: Record<string, string> = {
  period_code: 'תקופה', period_kind: 'סוג תקופה', period_seq: 'מס׳ תקופה', tax_year: 'שנת מס', account_id: 'מזהה חשבון',
  account_no: 'מס׳ חשבון', account_name: 'שם חשבון', account_class: 'סיווג', trial_balance_code: 'קוד מאזן בוחן',
  trial_balance_desc: 'תיאור קוד מאזן', opening_signed_agorot: 'יתרת פתיחה', period_debit_agorot: 'חובה בתקופה',
  period_credit_agorot: 'זכות בתקופה', closing_signed_agorot: 'יתרת סגירה', entry_no: 'מס׳ פקודה', line_no: 'שורה',
  batch_no: 'מנה', entry_mode: 'סוג תנועה', posting_date: 'תאריך רישום', doc_date: 'תאריך מסמך',
  entry_value_date: 'תאריך ערך', line_value_date: 'תאריך ערך שורה', system_created_at: 'נוצר במערכת', ref_1: 'אסמכתא 1',
  ref_2: 'אסמכתא 2', details: 'פרטים', counter_account_no: 'חשבון נגדי', recon_internal_1371: 'התאמה פנימית (1371)',
  recon_external_1372: 'התאמה חיצונית (1372)', dimensions_text: 'ממדים', side: 'צד', debit_agorot: 'חובה',
  credit_agorot: 'זכות', fx_currency_code: 'מט"ח', fx_amount_minor: 'סכום מט"ח', fx_rate_micros: 'שער',
  account_opening_signed_agorot: 'פתיחת חשבון', running_balance_agorot: 'יתרה מצטברת', statement_section: 'פרק',
  form_6111_code: 'קוד 6111', description_he: 'תיאור', mapping_status: 'מיפוי', amount_signed_agorot: 'סכום',
  accounts_count: 'מס׳ חשבונות', account_nos: 'חשבונות', assets_total_agorot: 'סה"כ נכסים',
  liab_equity_total_agorot: 'סה"כ התחייבויות והון', pnl_profit_agorot: 'רווח (הפסד)', unmapped_rows: 'שורות לא ממופות',
  balance_diff_agorot: 'הפרש איזון', is_balanced: 'מאוזן', vat_report_period: 'תקופת דיווח', pcn874_tx_type: 'קוד תנועה',
  input_category: 'סוג תשומה', direction: 'כיוון', doc_count: 'מס׳ מסמכים', base_agorot: 'בסיס', vat_total_agorot: 'מע"מ',
  vat_deductible_agorot: 'מע"מ מותר בניכוי', vat_non_deductible_agorot: 'מע"מ לא מותר',
  facts_output_vat_agorot: 'מע"מ עסקאות לפי מסמכים', gl_output_vat_agorot: 'מע"מ עסקאות בספרים',
  output_gl_diff_agorot: 'הפרש עסקאות', facts_input_deductible_agorot: 'מע"מ תשומות לפי מסמכים',
  gl_input_vat_agorot: 'מע"מ תשומות בספרים', input_gl_diff_agorot: 'הפרש תשומות', gl_gate_status: 'בקרת 0.00 ₪',
  supplier_vat_id: 'מספר עוסק ספק', supplier_name: 'שם ספק', deduction_type_code: 'סוג ניכוי',
  system1000_section_no: 'סעיף', payments_count: 'מס׳ תשלומים', months_with_payments: 'חודשים',
  gross_payment_agorot: 'תשלום ברוטו', net_payment_ex_vat_agorot: 'תשלום לפני מע"מ', tax_withheld_agorot: 'מס שנוכה',
  surtax_agorot: 'מס יסף', ledger_side: 'לקוחות/ספקים', open_items: 'פריטים פתוחים', age_0_30_agorot: '0–30 יום',
  age_31_60_agorot: '31–60 יום', age_61_90_agorot: '61–90 יום', age_91_120_agorot: '91–120 יום',
  age_over_120_agorot: 'מעל 120 יום', open_total_agorot: 'סה"כ פתוח', value_date: 'תאריך ערך',
  signed_agorot: 'סכום', customer_no: 'מס׳ לקוח', customer_name: 'שם לקוח', credit_limit_agorot: 'מסגרת אשראי',
  credit_hold: 'עיכוב אשראי', gl_ar_agorot: 'יתרה בספרים', open_checks_agorot: 'שיקים פתוחים',
  open_orders_agorot: 'הזמנות פתוחות', open_delivery_notes_agorot: 'תעודות משלוח פתוחות',
  pending_shaam_agorot: 'ממתין לשע"מ', total_obligo_agorot: 'סה"כ אובליגו', month_from: 'מתאריך', month_to: 'עד תאריך',
  advance_mode: 'שיטת מקדמה', rate_bps: 'שיעור', turnover_net_agorot: '(1) מחזור נטו',
  gross_advance_agorot: '(2) מקדמה ברוטו', customer_wht_offset_agorot: '(3) קיזוז ניכוי במקור לקוחות',
  advance_payable_agorot: '(4) לתשלום', doc_no: 'מס׳ מסמך', doc_type: 'סוג מסמך',
  delivered_qty_scaled4: 'כמות שסופקה', billed_qty_scaled4: 'כמות שחויבה', unbilled_qty_scaled4: 'כמות לא מחויבת',
  unbilled_amount_agorot: 'סכום לא מחויב', qty_scaled4: 'כמות', invoiced_qty_scaled4: 'כמות שחויבה',
  unbilled_value_agorot: 'שווי לא מחויב', item_sku: 'מק"ט', item_name: 'שם פריט', warehouse_code: 'מחסן',
  opening_qty_scaled4: 'כמות פתיחה', in_qty_scaled4: 'כניסות', out_qty_scaled4: 'יציאות', closing_qty_scaled4: 'כמות סגירה',
  in_cost_agorot: 'עלות כניסות', out_cost_agorot: 'עלות יציאות', movements_in_period: 'תנועות', asset_no: 'מס׳ נכס',
  asset_name: 'שם נכס', category_code: 'קטגוריה', statutory_rate_code: 'קוד שיעור', acquisition_date: 'תאריך רכישה',
  in_service_date: 'תחילת שימוש', cost_agorot: 'עלות', annual_rate_bps: 'שיעור פחת', accum_opening_agorot: 'פחת נצבר לתחילת שנה',
  depreciation_year_agorot: 'פחת השנה', accum_closing_agorot: 'פחת נצבר לסוף שנה', disposal_date: 'תאריך מימוש',
  disposal_proceeds_agorot: 'תמורת מימוש', nbv_closing_agorot: 'עלות מופחתת', cash_date: 'תאריך', currency_code: 'מטבע',
  cashflow_category_id: 'קטגוריית תזרים', tx_count: 'מס׳ תנועות', net_minor: 'נטו (מטבע)', net_base_agorot: 'נטו ₪',
  doc_type_131: 'קוד מסמך', doc_type_name_he: 'סוג מסמך', total_inc_vat_agorot: 'סה"כ כולל מע"מ',
  active_count: 'פעילים', active_amount_after_discount_agorot: 'פעילים לפני מע"מ', active_vat_agorot: 'מע"מ פעילים',
  active_total_inc_vat_agorot: 'סה"כ פעילים', cancelled_count: 'מבוטלים (1228)', cancelled_total_inc_vat_agorot: 'סה"כ מבוטלים',
  first_doc_no: 'מספר ראשון', last_doc_no: 'מספר אחרון', treatment_note_he: 'אופן הספירה',
};

/** Columns not shown (internal ids) — everything else from the view is printed. */
const HIDDEN = new Set(['account_id', 'cashflow_category_id']);

export type ReportRow = Record<string, string | null>;

function cell(key: string, v: string | null): string {
  if (v === null) return '';
  if (v === 'true' || v === 'false') return v === 'true' ? 'כן' : 'לא';
  const html = formatByKey(key, v);
  return /_agorot$|_micros$|_scaled4$|_bps$|_minor$|_count$|^entry_no$|^line_no$/.test(key) ? `<span dir="ltr">${html}</span>` : html;
}

export interface ReportHeader {
  taxpayerName: string;
  taxpayerVatId: string;
  periodFrom: string;
  periodTo: string;
  generatedAtIl: string;
  /** the fiscal period of a per-period report (BH-43: periods 13 and 14 share their dates) */
  periodCode?: string | null;
}

/** The 6 mandatory Annex E(a) items, printed above the rows of every page. */
export function headerBlock(def: ReportDef, h: ReportHeader, pageNo: number, pagesTotal: number): string {
  const period = (h.periodFrom === h.periodTo ? `ליום ${h.periodTo}` : `${h.periodFrom} עד ${h.periodTo}`)
    + (h.periodCode ? ` (תקופה ${h.periodCode})` : '');
  return `<dl class="report-header" aria-label="פרטי חובה של הפלט">
<dt>שם הנישום</dt><dd data-field="taxpayer">${esc(h.taxpayerName)} (ע.מ./ח.פ. <span dir="ltr">${esc(h.taxpayerVatId)}</span>)</dd>
<dt>התקופה</dt><dd data-field="period"><span dir="ltr">${esc(period)}</span></dd>
<dt>מהות הפלט</dt><dd data-field="title">${esc(def.titleHe)}</dd>
<dt>תאריך הפקה</dt><dd data-field="generated"><span dir="ltr">${esc(h.generatedAtIl)}</span></dd>
<dt>עמוד</dt><dd data-field="page">עמוד ${pageNo} מתוך ${pagesTotal}</dd>
</dl>`;
}

/**
 * Renders the whole output (all pages). `rows` are one output (OutputKey) ordered by row_no.
 * The end-of-output marker comes from the view's last row (asserted equal to STATUTORY_REPORT_END_MARKER); an empty
 * output still prints the header and the marker.
 */
export function renderReport(def: ReportDef, rows: ReportRow[], emptyHeader: ReportHeader): string {
  const first = rows[0];
  const h: ReportHeader = first
    ? {
        taxpayerName: first.taxpayer_name ?? '', taxpayerVatId: first.taxpayer_vat_id ?? '', periodFrom: first.period_from ?? '',
        periodTo: first.period_to ?? '', generatedAtIl: first.generated_at_il ?? '',
        periodCode: outputByPeriodCode(def) ? first.period_code ?? null : null,
      }
    : emptyHeader;
  const keys = first ? Object.keys(first).filter((k) => !(HEADER_COLUMNS as readonly string[]).includes(k) && !HIDDEN.has(k)) : [];
  const pagesTotal = first ? Number(first.pages_total) : 1;
  const pages: string[] = [];
  for (let p = 1; p <= pagesTotal; p++) {
    const pageRows = rows.filter((r) => Number(r.page_no) === p);
    const table = first
      ? `<table><thead><tr><th scope="col">#</th>${keys.map((k) => `<th scope="col">${esc(COLUMN_HE[k] ?? k)}</th>`).join('')}</tr></thead>
<tbody>${pageRows.map((r) => `<tr><td>${esc(r.row_no)}</td>${keys.map((k) => `<td>${cell(k, r[k] ?? null)}</td>`).join('')}</tr>`).join('\n')}</tbody></table>`
      : '<p>אין נתונים לתקופה זו.</p>';
    const last = p === pagesTotal;
    const markerFromDb = rows[rows.length - 1]?.end_of_output_marker ?? null;
    const marker = last ? (markerFromDb ?? STATUTORY_REPORT_END_MARKER) : null;
    pages.push(`<section class="report-page" aria-label="עמוד ${p} מתוך ${pagesTotal}">
${headerBlock(def, h, p, pagesTotal)}
${table}
${marker ? `<p class="end-marker" data-end-of-output="1">${esc(marker)}</p>` : ''}
</section>`);
  }
  return pages.join('\n');
}
