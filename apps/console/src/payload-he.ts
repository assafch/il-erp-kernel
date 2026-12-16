// Renders a server-stored approval_previews.payload_canonical as readable Hebrew HTML (screen 9c).
// Only the stored payload is ever rendered: the review URL carries the preview id and nothing else.
// Every value is HTML-escaped (descriptions come from agents and suppliers).
import { esc, formatByKey } from './format.js';

export const LABELS_HE: Readonly<Record<string, string>> = Object.freeze({
  kind: 'סוג הפעולה',
  action_type: 'פעולה לאישור',
  inbox: 'נתונים שחולצו מחשבונית הספק',
  document: 'המסמך שיירשם',
  lines: 'שורות',
  links: 'קישור לקבלת הטובין',
  mismatches: 'אי-התאמות',
  id: 'מזהה',
  supplier_vat_id: 'מספר עוסק / ח.פ. של הספק',
  recipient_vat_id: 'מספר עוסק של הנמען',
  supplier_doc_no: 'מספר חשבונית הספק',
  supplier_id: 'מזהה ספק',
  doc_date: 'תאריך המסמך',
  doc_type: 'סוג מסמך',
  vat_period_id: 'תקופת מע"מ',
  currency_code: 'מטבע',
  net_agorot: 'סכום לפני מע"מ',
  vat_agorot: 'מע"מ',
  total_agorot: 'סה"כ כולל מע"מ',
  line_no: 'מס׳ שורה',
  item_id: 'מזהה פריט',
  description: 'תיאור',
  quantity_scaled4: 'כמות',
  unit_price_ex_vat_micros: 'מחיר ליחידה לפני מע"מ',
  line_total_ex_vat_agorot: 'סה"כ שורה לפני מע"מ',
  vat_rate_bps: 'שיעור מע"מ',
  line_vat_agorot: 'מע"מ שורה',
  warehouse_id: 'מחסן',
  source_doc_id: 'מסמך מקור',
  source_line_id: 'שורת מקור',
  target_line_no: 'שורה במסמך',
  link_kind: 'סוג קישור',
  linked_qty_scaled4: 'כמות מקושרת',
  code: 'קוד',
  grn_line_no: 'שורה בקבלת הטובין',
  expected: 'צפוי',
  actual: 'בפועל',
  receipt: 'הקבלה שתופק',
  customer: 'לקוח',
  bank_line: 'תנועת הבנק',
  allocations: 'הקצאה לחשבוניות',
  fee: 'עמלת בנק (פקודת יומן)',
  loan: 'כרטיס ההלוואה',
  drawdown: 'משיכת ההלוואה',
  schedule: 'לוח הסילוקין',
  pack_code: 'חבילה',
  settings: 'הגדרות החבילה',
  inventory_costing_method: 'שיטת תמחיר מלאי',
  inventory_gl_mode: 'רישום המלאי בספרים',
  allow_negative_stock: 'מלאי שלילי מותר',
});

export const VALUES_HE: Readonly<Record<string, string>> = Object.freeze({
  AP_INBOX_BOOKING: 'רישום חשבונית ספק מתיבת החשבוניות',
  FINALIZE_DOCUMENT: 'הפקה סופית של המסמך (רישום בספרים)',
  POST_ENTRY: 'רישום פקודת יומן',
  MATCH_AR_PAYMENT: 'התאמת תקבול לקוח: הפקת הקבלה ורישום עמלת הבנק (אישור אחד)',
  AR_PAYMENT_MATCH: 'התאמת תקבול לקוח',
  POST_LOAN_DRAWDOWN: 'רישום משיכת הלוואה',
  LOAN_DRAWDOWN: 'משיכת הלוואה',
  FULFILLMENT: 'מימוש (חשבונית מול קבלת טובין)',
  ENABLE_PACK: 'הפעלת חבילה (בלתי הפיך)',
  UPDATE_PACK_SETTINGS: 'שינוי הגדרות חבילה',
  DISABLE_PACK: 'כיבוי חבילה',
  PACK_INVENTORY_COMMERCE: 'מלאי ומסחר',
  PACK_IMPORT_LANDED_COST: 'יבוא ועלות נחיתה',
  PACK_FIXED_ASSETS: 'רכוש קבוע',
  PACK_FINANCE_OPS: 'תפעול פיננסי',
  MOVING_AVERAGE: 'ממוצע נע',
  PERPETUAL: 'רציף (תמידי)',
  PERIODIC: 'תקופתי',
  ILS: 'ש"ח',
});

export const DOC_TYPE_HE: Readonly<Record<string, string>> = Object.freeze({
  '700': '700 — חשבונית ספק (רכש)',
  '600': '600 — תעודת קבלת טובין',
  '500': '500 — הזמנת רכש',
});

const label = (k: string) => LABELS_HE[k] ?? k;

function scalar(key: string, v: unknown): string {
  if (v === null || v === undefined || v === '') return '<span class="muted">—</span>';
  if (key === 'doc_type' && typeof v === 'string' && DOC_TYPE_HE[v]) return esc(DOC_TYPE_HE[v]);
  if (typeof v === 'string' && VALUES_HE[v]) return `${esc(VALUES_HE[v])} <span class="muted">(${esc(v)})</span>`;
  if (/_agorot$|_micros$|_scaled4$|_bps$/.test(key)) return `<span class="num" dir="ltr">${formatByKey(key, v)}</span>`;
  if (/_id$|^id$/.test(key)) return `<code dir="ltr">${esc(v)}</code>`;
  if (/(^|_)date$/.test(key)) return `<span dir="ltr">${esc(v)}</span>`;
  return esc(v);
}

function table(rows: Array<Record<string, unknown>>, caption: string): string {
  if (rows.length === 0) return `<p class="muted">${esc(caption)}: אין</p>`;
  const keys = [...new Set(rows.flatMap((r) => Object.keys(r)))];
  const head = keys.map((k) => `<th scope="col">${esc(label(k))}</th>`).join('');
  const body = rows
    .map((r) => `<tr>${keys.map((k) => `<td>${scalar(k, r[k])}</td>`).join('')}</tr>`)
    .join('');
  return `<table><caption>${esc(caption)}</caption><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function dl(obj: Record<string, unknown>): string {
  return `<dl class="kv">${Object.entries(obj)
    .map(([k, v]) => `<dt>${esc(label(k))}</dt><dd>${scalar(k, v)}</dd>`)
    .join('')}</dl>`;
}

/** Hebrew HTML for a stored canonical payload. Objects become definition lists, arrays of objects become tables. */
export function renderPayloadHe(payload: unknown): string {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return `<pre dir="ltr">${esc(JSON.stringify(payload, null, 2))}</pre>`;
  }
  const p = payload as Record<string, unknown>;
  const top: Record<string, unknown> = {};
  const parts: string[] = [];
  for (const [k, v] of Object.entries(p)) {
    if (Array.isArray(v)) {
      const objs = v.filter((x): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x));
      parts.push(`<section><h3>${esc(label(k))}</h3>${table(objs, label(k))}</section>`);
    } else if (v && typeof v === 'object') {
      parts.push(`<section><h3>${esc(label(k))}</h3>${dl(v as Record<string, unknown>)}</section>`);
    } else {
      top[k] = v;
    }
  }
  return `${dl(top)}${parts.join('')}`;
}
