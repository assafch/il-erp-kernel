// BH-19: the two printable outputs that go with every Open Format 1.31 export (spec 1.31 section 6,
// research/03-gov-specs/01-open-format-1.31-spec.md):
//   item 1 (Appendix 4)  the completion report: business id and name, the fixed success text, the full save path, the
//                        date range, the record count per record code (A100 and Z900 included), software name,
//                        registration number, edition, date and time of the export.
//   item 3 (2.6 b)       the documents summary: every Appendix 1 type 100..910 with its count and money total, 0 for a
//                        type with no documents.
// Both carry the 6 Annex E(a) items (taxpayer, period, nature, produced at, page x of y, end marker).
// Pure builders: no database access. The SQL twin of the documents summary is ledger.of131_doc_summary (0601).
import { STATUTORY_REPORT_END_MARKER } from '../compliance/statutory-report-renderer.js';

/** Appendix 1 of the 1.31 directive: the 27 document types, in order (same list as ledger.of131_appendix1_doc_types). */
export const OPEN_FORMAT_APPENDIX1_DOC_TYPES: ReadonlyArray<{ code: string; nameHe: string }> = Object.freeze([
  { code: '100', nameHe: 'הזמנה' },
  { code: '200', nameHe: 'תעודת משלוח' },
  { code: '205', nameHe: 'תעודת משלוח סוכן' },
  { code: '210', nameHe: 'תעודת החזרה' },
  { code: '300', nameHe: 'חשבונית / חשבונית עסקה' },
  { code: '305', nameHe: 'חשבונית מס' },
  { code: '310', nameHe: 'חשבונית ריכוז' },
  { code: '320', nameHe: 'חשבונית מס / קבלה' },
  { code: '330', nameHe: 'חשבונית מס זיכוי' },
  { code: '340', nameHe: 'חשבונית שריון' },
  { code: '345', nameHe: 'חשבונית סוכן' },
  { code: '400', nameHe: 'קבלה' },
  { code: '405', nameHe: 'קבלה על תרומות' },
  { code: '410', nameHe: 'יציאה מקופה' },
  { code: '420', nameHe: 'הפקדת בנק' },
  { code: '500', nameHe: 'הזמנת רכש' },
  { code: '600', nameHe: 'תעודת משלוח רכש' },
  { code: '610', nameHe: 'החזרת רכש' },
  { code: '700', nameHe: 'חשבונית מס רכש' },
  { code: '710', nameHe: 'זיכוי רכש' },
  { code: '800', nameHe: 'יתרת פתיחה' },
  { code: '810', nameHe: 'כניסה כללית למלאי' },
  { code: '820', nameHe: 'יציאה כללית מהמלאי' },
  { code: '830', nameHe: 'העברה בין מחסנים' },
  { code: '840', nameHe: 'עדכון בעקבות ספירה' },
  { code: '900', nameHe: 'דוח ייצור - כניסה' },
  { code: '910', nameHe: 'דוח ייצור - יציאה' },
]);

/** Appendix 4: the fixed text of a successful run. */
export const OPEN_FORMAT_SUCCESS_TEXT = 'ביצוע ממשק פתוח הסתיים בהצלחה.';

/** How the documents summary treats cancelled and credit documents (printed on the report). */
export const OPEN_FORMAT_DOC_SUMMARY_TREATMENT_HE =
  'כמות וסכום: כל רשומות C100 מהסוג, כולל מבוטלים (1228=1), סכום שדה 1223 כפי שנכתב בקובץ (סימן הזיכוי כפי שנשמר במסמך); ' +
  'פעילים ומבוטלים מוצגים בנפרד וללא חפיפה; 0 לסוג ללא מסמכים';

/** The per-type row of the summary (same shape as DocSummaryRow of open-format-131.ts). */
export interface DocSummaryCounts {
  count: number;
  activeCount: number;
  cancelledCount: number;
  totalBeforeVatAgorot: bigint;
  totalVatAgorot: bigint;
  totalIncVatAgorot: bigint;
}

export interface PrintedReport {
  titleHe: string;
  taxpayerName: string;
  taxpayerVatId: string;
  periodFrom: string;
  periodTo: string;
  generatedAtIl: string;
  pageNo: number;
  pagesTotal: number;
  endMarker: string;
  /** printable text, one line per element, the end marker on the last line */
  lines: string[];
  text: string;
}

export interface OpenFormatCompletionReport extends PrintedReport {
  successText: string;
  exportPath: string;
  iniPath: string;
  zipPath: string;
  recordCounts: Array<{ code: string; count: number }>;
  totalRecords: number;
  softwareName: string;
  registrationNo: string;
  registeredEdition: string;
}

export interface OpenFormatDocSummaryLine {
  docType: string;
  nameHe: string;
  inAppendix1: boolean;
  count: number;
  totalIncVatAgorot: bigint;
  activeCount: number;
  activeTotalIncVatAgorot: bigint;
  cancelledCount: number;
  cancelledTotalIncVatAgorot: bigint;
}

export interface OpenFormatDocSummaryReport extends PrintedReport {
  treatmentNoteHe: string;
  rows: OpenFormatDocSummaryLine[];
}

interface ReportHeaderInput {
  taxpayerName: string;
  taxpayerVatId: string;
  /** YYYY-MM-DD */
  dateFrom: string;
  /** YYYY-MM-DD */
  dateTo: string;
  /** Asia/Jerusalem export date YYYYMMDD and time hhmm (A000[1026] / [1027]) */
  exportDate8: string;
  exportTime4: string;
}

const isoToIl = (iso: string): string => `${iso.slice(8, 10)}/${iso.slice(5, 7)}/${iso.slice(0, 4)}`;

function generatedAtIl(h: ReportHeaderInput): string {
  const d = h.exportDate8;
  return `${d.slice(6, 8)}/${d.slice(4, 6)}/${d.slice(0, 4)} ${h.exportTime4.slice(0, 2)}:${h.exportTime4.slice(2, 4)} (Asia/Jerusalem)`;
}

/** agorot -> "-1,234.50" (integer math only) */
export function agorotText(v: bigint): string {
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = (abs / 100n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}${whole}.${(abs % 100n).toString().padStart(2, '0')}`;
}

function headerLines(titleHe: string, h: ReportHeaderInput): string[] {
  return [
    `שם הנישום: ${h.taxpayerName} (ע.מ./ח.פ. ${h.taxpayerVatId})`,
    `התקופה: ${isoToIl(h.dateFrom)} עד ${isoToIl(h.dateTo)}`,
    `מהות הפלט: ${titleHe}`,
    `תאריך הפקה: ${generatedAtIl(h)}`,
    'עמוד 1 מתוך 1',
  ];
}

function printed(titleHe: string, h: ReportHeaderInput, body: string[]): PrintedReport {
  const lines = [...headerLines(titleHe, h), ...body, STATUTORY_REPORT_END_MARKER];
  return {
    titleHe,
    taxpayerName: h.taxpayerName,
    taxpayerVatId: h.taxpayerVatId,
    periodFrom: h.dateFrom,
    periodTo: h.dateTo,
    generatedAtIl: generatedAtIl(h),
    pageNo: 1,
    pagesTotal: 1,
    endMarker: STATUTORY_REPORT_END_MARKER,
    lines,
    text: lines.join('\n') + '\n',
  };
}

/** Appendix 4 completion report. `recordCounts` must hold every BKMVDATA record code written (A100 and Z900 too). */
export function buildOpenFormatCompletionReport(input: ReportHeaderInput & {
  exportPath: string;
  recordCounts: Record<'A100' | 'B100' | 'B110' | 'C100' | 'D110' | 'D120' | 'M100' | 'Z900', number>;
  totalRecords: number;
  softwareName: string;
  registrationNo: string;
  registeredEdition: string;
  /** BH-32: notes on what the export left out on purpose (export warnings), printed after the details */
  notes?: string[];
}): OpenFormatCompletionReport {
  const order = ['A100', 'B110', 'B100', 'C100', 'D110', 'D120', 'M100', 'Z900'] as const;
  const counts = order.map((code) => ({ code, count: input.recordCounts[code] }));
  const sum = counts.reduce((a, c) => a + c.count, 0);
  if (sum !== input.totalRecords) {
    throw new Error(`OF131_COMPLETION_REPORT_COUNT_MISMATCH: per-code sum ${sum} <> total ${input.totalRecords}`);
  }
  const iniPath = `${input.exportPath}\\INI.TXT`;
  const zipPath = `${input.exportPath}\\BKMVDATA.ZIP`;
  const titleHe = 'דוח סיום הפקת קבצים במבנה אחיד (נספח 4)';
  const body = [
    `מספר עוסק מורשה: ${input.taxpayerVatId}`,
    `שם העסק: ${input.taxpayerName}`,
    OPEN_FORMAT_SUCCESS_TEXT,
    `הנתונים נשמרו בנתיב: ${input.exportPath}`,
    `קובץ INI: ${iniPath}`,
    `קובץ נתונים: ${zipPath} (מכיל BKMVDATA.TXT)`,
    `טווח תאריכים: ${isoToIl(input.dateFrom)} עד ${isoToIl(input.dateTo)}`,
    'פירוט סך הרשומות לפי קוד רשומה:',
    ...counts.map((c) => `  ${c.code}: ${c.count}`),
    `  סה"כ רשומות (A000[1002] = Z900[1155]): ${input.totalRecords}`,
    `שם התוכנה: ${input.softwareName}`,
    `מספר תעודת רישום (1006): ${input.registrationNo}`,
    `מהדורה (1008): ${input.registeredEdition}`,
    `תאריך ושעת הפקה: ${generatedAtIl(input)}`,
    ...(input.notes ?? []),
  ];
  return {
    ...printed(titleHe, input, body),
    successText: OPEN_FORMAT_SUCCESS_TEXT,
    exportPath: input.exportPath,
    iniPath,
    zipPath,
    recordCounts: counts,
    totalRecords: input.totalRecords,
    softwareName: input.softwareName,
    registrationNo: input.registrationNo,
    registeredEdition: input.registeredEdition,
  };
}

/** A zero row for every Appendix 1 type, in Appendix 1 order (the export fills it from its C100 records). */
export function emptyAppendix1DocSummary(): Record<string, DocSummaryCounts> {
  const out: Record<string, DocSummaryCounts> = {};
  for (const t of OPEN_FORMAT_APPENDIX1_DOC_TYPES) {
    out[t.code] = { count: 0, activeCount: 0, cancelledCount: 0, totalBeforeVatAgorot: 0n, totalVatAgorot: 0n, totalIncVatAgorot: 0n };
  }
  return out;
}

/**
 * 2.6 b documents summary from the export's own per-type totals (summaryTotals.docSummaryByType), so it has exactly the
 * export's date cut and C100 records. `cancelledTotalsIncVat` holds the C100[1223] sum of the cancelled records per type.
 */
export function buildOpenFormatDocSummaryReport(input: ReportHeaderInput & {
  docSummaryByType: Record<string, DocSummaryCounts>;
  cancelledTotalsIncVat: Record<string, bigint>;
}): OpenFormatDocSummaryReport {
  const app1 = new Set(OPEN_FORMAT_APPENDIX1_DOC_TYPES.map((t) => t.code));
  const codes = [
    ...OPEN_FORMAT_APPENDIX1_DOC_TYPES.map((t) => t.code),
    ...Object.keys(input.docSummaryByType).filter((c) => !app1.has(c)).sort(),
  ];
  const nameOf = new Map(OPEN_FORMAT_APPENDIX1_DOC_TYPES.map((t) => [t.code, t.nameHe]));
  const rows: OpenFormatDocSummaryLine[] = codes.map((code) => {
    const s = input.docSummaryByType[code];
    const cancelledTotal = input.cancelledTotalsIncVat[code] ?? 0n;
    const total = s?.totalIncVatAgorot ?? 0n;
    return {
      docType: code,
      nameHe: nameOf.get(code) ?? 'סוג מסמך מחוץ לנספח 1',
      inAppendix1: app1.has(code),
      count: s?.count ?? 0,
      totalIncVatAgorot: total,
      activeCount: s?.activeCount ?? 0,
      activeTotalIncVatAgorot: total - cancelledTotal,
      cancelledCount: s?.cancelledCount ?? 0,
      cancelledTotalIncVatAgorot: cancelledTotal,
    };
  });
  const titleHe = 'ריכוז מסמכים לפי נספח 1 (סעיף 2.6 ב\')';
  const body = [
    OPEN_FORMAT_DOC_SUMMARY_TREATMENT_HE,
    'קוד | סוג מסמך | כמות | סה"כ כולל מע"מ (₪) | פעילים | סה"כ פעילים | מבוטלים | סה"כ מבוטלים',
    ...rows.map((r) => [r.docType, r.nameHe, r.count, agorotText(r.totalIncVatAgorot), r.activeCount,
      agorotText(r.activeTotalIncVatAgorot), r.cancelledCount, agorotText(r.cancelledTotalIncVatAgorot)].join(' | ')),
  ];
  return { ...printed(titleHe, input, body), treatmentNoteHe: OPEN_FORMAT_DOC_SUMMARY_TREATMENT_HE, rows };
}
