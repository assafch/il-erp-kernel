// BH-65: renderStatutoryReport threw INTERNAL_PDF_MISSING_OBJ_<n> when the report had zero rows. The PDF builder allocated
// the table body (TBody) object id on every table, but wrote the object only when the table had a row, so the PDF had a
// hole in its object list. exportSequenceIntegrityReport, src/ring2/form-857.ts and the quarterly backup verifier pass
// their rows straight in, so an empty result made them throw.
// Rule: compliance matrix C-05 (Annex E (a)(3)): every output carries the header items, page numbering and the end
// marker "*** סוף הפלט ***". An empty report is still an output: one page, page 1 of 1, the end marker on that page.
// Kept: the output for 1 or more rows (the PDF bytes for a fixed time stamp do not change), the end marker text and the
// marker on the last page only.
// Synthetic data only: a made-up taxpayer name and VAT id.
import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildTaggedPdfUaBinary, exportSequenceIntegrityReport, renderStatutoryReport, STATUTORY_REPORT_END_MARKER, validateWcagPalette,
  verifyPdfUaStructure, type PdfPageBlock,
} from '../../src/compliance/statutory-report-renderer.js';

const META = {
  taxpayerName: 'חברה סינתטית לבדיקה', taxpayerVatId: '510000052', periodLabel: '01/01/2025 - 31/12/2025',
  outputNature: 'דוח בדיקה ריק', generatedAtIso: '2026-01-01T00:00:00Z', logoAltTextHe: 'סמל סינתטי',
};
const COLS = ['מספר', 'תיאור', 'סכום'];
const rowsOf = (n: number) => Array.from({ length: n }, (_, i) => [String(i + 1), `שורה סינתטית ${i + 1}`, String((i + 1) * 100)]);

/** the text of each PDF page, read back from the PDF bytes (live text + /ActualText), not from the renderer's own strings */
function pdfPages(pdf: Buffer): string[] {
  const v = verifyPdfUaStructure(pdf);
  expect(v.errors).toEqual([]);
  expect(v.valid).toBe(true);
  return v.extractedPageTexts;
}

describe('BH-65: a statutory report with zero rows is one page with the header, page 1 of 1 and the end marker', () => {
  it('renderStatutoryReport with 0 rows: one page; the PDF text holds the header items, "עמוד 1 מתוך 1" and the marker', () => {
    const r = renderStatutoryReport(META, COLS, []);
    expect(r.pages).toHaveLength(1);
    expect(r.pages[0]!.footerText).toBe(`עמוד 1 מתוך 1 | ${STATUTORY_REPORT_END_MARKER}`);
    const texts = pdfPages(r.pdfBytes);
    expect(texts).toHaveLength(1);
    const t = texts[0]!;
    for (const s of [META.taxpayerName, META.taxpayerVatId, META.periodLabel, META.outputNature, 'תאריך הפקה:', 'עמוד 1 מתוך 1',
      STATUTORY_REPORT_END_MARKER, ...COLS]) {
      expect(t, s).toContain(s);
    }
    expect(t.split(STATUTORY_REPORT_END_MARKER)).toHaveLength(2);   // once
    expect(t.trimEnd().endsWith(STATUTORY_REPORT_END_MARKER)).toBe(true);
    // the PDF holds one page object and every object it numbers
    const latin = r.pdfBytes.toString('latin1');
    expect(/\/Type \/Pages \/Count 1 /.test(latin)).toBe(true);
    // the HTML and plain-text forms of the same output
    expect(r.plainText).toContain(STATUTORY_REPORT_END_MARKER);
    expect(r.fullHtml).toContain(STATUTORY_REPORT_END_MARKER);
  });

  it('the callers that pass their rows straight in answer for an empty result (sequence integrity report)', () => {
    const { csv, report, hasAnomalies } = exportSequenceIntegrityReport(
      { taxpayerName: META.taxpayerName, taxpayerVatId: META.taxpayerVatId, periodLabel: META.periodLabel, generatedAtIso: META.generatedAtIso },
      []);
    expect(hasAnomalies).toBe(false);
    expect(csv.endsWith(STATUTORY_REPORT_END_MARKER)).toBe(true);
    const texts = pdfPages(report.pdfBytes);
    expect(texts).toHaveLength(1);
    expect(texts[0]).toContain('עמוד 1 מתוך 1');
    expect(texts[0]).toContain(STATUTORY_REPORT_END_MARKER);
  });

  it('1 and 61 rows: unchanged paging; the marker is on the last page only', () => {
    for (const [n, per, pages] of [[1, 30, 1], [61, 30, 3], [40, 40, 1], [41, 40, 2]] as const) {
      const r = renderStatutoryReport(META, COLS, rowsOf(n), per);
      expect(r.pages.map((p) => p.footerText.includes(STATUTORY_REPORT_END_MARKER)), `${n}`)
        .toEqual(Array.from({ length: pages }, (_, i) => i === pages - 1));
      const texts = pdfPages(r.pdfBytes);
      expect(texts.length, `${n}`).toBeGreaterThanOrEqual(pages);
      expect(texts.filter((t) => t.includes(STATUTORY_REPORT_END_MARKER)), `${n}`).toHaveLength(1);
      expect(texts.at(-1)).toContain(STATUTORY_REPORT_END_MARKER);
      expect(texts.at(-1)).toContain(`עמוד ${pages} מתוך ${pages}`);
      expect(texts.join('\n')).toContain(`שורה סינתטית ${n}`);
    }
  });

  it('the PDF builder: the bytes for tables with rows are the ones before the fix (fixed time stamp)', () => {
    // sha256 of buildTaggedPdfUaBinary for 1..200 rows (40 rows a page), taken on bughunt/2026-12-12 at fc265ca.
    // The PDF embeds the font as zlib.deflateSync(level 9) output of the running Node: if a Node / zlib upgrade changes
    // those bytes, take the hashes again from fc265ca's builder on that Node (never from the changed builder).
    const before: Record<number, string> = {
      1: 'c959c19240f325653772d9f1530da8389071eb98bdac57eb27f4b518d80c4c53',
      2: 'e93b5f42415c6b682acc8173d636b4642032d5cefa9622b54ed34ff5f1cceca6',
      39: 'f9f386061e703025d029f02eb3795fcf3902dbb8751d0839e3c44b36005fa4b3',
      40: '0eaf599637f0f16b760d352270097a7d035cdce1935c288c59816f7c30c81a69',
      41: 'fffbfa885d2f719627f023adaf406cb852c6877c07c895436d1ce710f245bbe5',
      61: 'c7404d9220147695795a2d7836c9be181594485bb288a6c060ad84510cebfcad',
      200: 'fc70041d4b54a34ff13e939f3d0159285cf953231c73d1f27431b9787e72562d',
    };
    const pal = validateWcagPalette({}).palette;
    for (const [nStr, sha] of Object.entries(before)) {
      const n = Number(nStr);
      const rows = Array.from({ length: n }, (_, i) => [String(i + 1), `שורה ${i}`, 'x'.repeat(i % 50)]);
      const pages: PdfPageBlock[][] = [];
      for (let p = 0; p * 40 < n; p++) {
        const blocks: PdfPageBlock[] = [];
        if (p === 0) blocks.push({ tag: 'Figure', altText: 'לוגו', text: 'לוגו' }, { tag: 'H1', text: 'כותרת', fontSize: 14 });
        blocks.push({ tag: 'P', text: 'כותרת עמוד', fontSize: 10 }, { tag: 'Table', columns: ['א', 'ב', 'ג'], rows: rows.slice(p * 40, p * 40 + 40) },
          { tag: 'P', text: 'סוף', fontSize: 10 });
        pages.push(blocks);
      }
      const b = buildTaggedPdfUaBinary({ title: 't', lang: 'he-IL', createdIso: '2026-01-01T00:00:00Z', palette: pal, pages });
      expect(crypto.createHash('sha256').update(b).digest('hex'), `${n} rows`).toBe(sha);
    }
  });
});
