import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import type { ClientBase } from 'pg';

// ============================================================================
// Shared Statutory Hebrew RTL & Real Tagged PDF/UA-1 Report / Document Renderer
// Covers:
//   - REG-01 (Annex E(a)(1)-(5)): 6 mandatory output fields + '*** סוף הפלט ***'
//     + DRAFT watermark + server-issued PG claimProof binding single 'מקור' vs 'העתק'
//     consistently across UI / PDF / API
//   - REG-03 (Sec 18b): 'מסמך ממוחשב' & copy badge embedded inside PDF content stream
//   - REG-05 (Instruction 21(b)): Hebrew-first RTL (or Arabic) output
//   - REG-09 (HO"B 01/2025): Exact mandatory print legends (PROFORMA_332,
//     REVERSE_CHARGE, CONTINUE_NO_INPUT_VAT, OUTAGE_40B) inside PDF content stream
//   - REG-22 (SI 5568 Part 2 / ISO 14289-1): Real %PDF-1.7 tagged PDF/UA-1 binary
//     generator + structural binary verifier + full 7-role WCAG 2.1 AA palette validator
// ============================================================================

export type PrintLegendCode =
  | 'PROFORMA_332'
  | 'REVERSE_CHARGE'
  | 'CONTINUE_NO_INPUT_VAT'
  | 'OUTAGE_40B'
  | null;

export const MANDATORY_PRINT_LEGENDS_HE: Record<Exclude<PrintLegendCode, null>, string> = {
  PROFORMA_332: 'אישור זה אינו מהווה מספר הקצאה ולא ניתן לקזז באמצעותו את מס התשומות',
  REVERSE_CHARGE: 'עסקת היפוך חיוב — חובת תשלום המע"מ חלה על הקונה בהתאם לסעיף 47(א2) לחוק מע"מ',
  CONTINUE_NO_INPUT_VAT: 'חשבונית זו הופקה ללא מספר הקצאה — לא ניתן לנכות באמצעותה מס תשומות',
  OUTAGE_40B: 'הופק בזמן תקלה טכנולוגית במערכת רשות המסים בהתאם לסעיף 40ב לחוק מע"מ',
};

export const STATUTORY_REPORT_END_MARKER = '*** סוף הפלט ***';

// ----------------------------------------------------------------------------
// WCAG 2.1 AA Full Palette Contrast Validator (REG-22 P1)
// ----------------------------------------------------------------------------

export interface WcagColorPalette {
  background: string;
  primaryText: string;
  secondaryText: string;
  linkText: string;
  tableHeaderBg: string;
  tableHeaderText: string;
  largeHeadingText: string;
  focusIndicator: string;
  graphicalBorder: string;
}

export const DEFAULT_WCAG_AA_PALETTE: Readonly<WcagColorPalette> = Object.freeze({
  background: '#FFFFFF',
  primaryText: '#111827',      // >= 4.5:1 vs background (~17.74:1)
  secondaryText: '#374151',    // >= 4.5:1 vs background (~10.31:1)
  linkText: '#1D4ED8',         // >= 4.5:1 vs background (~6.70:1)
  tableHeaderBg: '#1E3A5F',
  tableHeaderText: '#FFFFFF',  // >= 4.5:1 vs tableHeaderBg (~11.45:1)
  largeHeadingText: '#111827', // >= 3.0:1 vs background (~17.74:1)
  focusIndicator: '#1D4ED8',   // >= 3.0:1 vs background (~6.70:1)
  graphicalBorder: '#6B7280',  // >= 3.0:1 vs background (~4.83:1)
});

export type WcagPaletteRole =
  | 'primaryText'
  | 'secondaryText'
  | 'linkText'
  | 'tableHeaderText'
  | 'largeHeadingText'
  | 'focusIndicator'
  | 'graphicalBorder';

export interface WcagPairCheckResult {
  role: WcagPaletteRole;
  foreground: string;
  background: string;
  /** Exact unrounded WCAG 2.1 contrast ratio used for strict threshold comparison. */
  ratio: number;
  /** Exact unrounded WCAG 2.1 contrast ratio (alias of `ratio`). */
  rawRatio: number;
  /** 2-decimal rounded display value (NEVER used for pass/fail threshold checks). */
  displayRatio: number;
  minRequired: number;
  passed: boolean;
}

export interface WcagPaletteValidationResult {
  valid: boolean;
  palette: WcagColorPalette;
  checks: WcagPairCheckResult[];
  failures: WcagPairCheckResult[];
}

function hexToRelativeLuminance(hex: string): number {
  const clean = hex.replace(/^#/, '');
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) {
    throw new Error(`Invalid 6-digit hex color: ${hex}`);
  }
  const rgb = [0, 2, 4].map((i) => {
    const v = parseInt(clean.slice(i, i + 2), 16) / 255;
    return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * rgb[0]! + 0.7152 * rgb[1]! + 0.0722 * rgb[2]!;
}

/**
 * Exact unrounded WCAG 2.1 AA contrast ratio calculator (REG-22 SI 5568-2 criteria 1.4.3 & 1.4.11).
 * Returns exact IEEE-754 floating-point `(L1 + 0.05) / (L2 + 0.05)` without rounding so sub-threshold
 * colors (e.g., #0078D7 = 4.4989:1, #007BC8 = 4.4995:1, #008769 = 4.4972:1 on #FFFFFF) NEVER
 * round up to pass 4.5:1.
 */
export function computeContrastRatio(fgHex: string, bgHex: string): number {
  const l1 = hexToRelativeLuminance(fgHex);
  const l2 = hexToRelativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

/**
 * Validates EVERY rendered color pair in a statutory document against WCAG 2.1 AA:
 *   - primaryText vs background        >= 4.5:1
 *   - secondaryText vs background      >= 4.5:1
 *   - linkText vs background           >= 4.5:1
 *   - tableHeaderText vs tableHeaderBg >= 4.5:1
 *   - largeHeadingText vs background   >= 3.0:1
 *   - focusIndicator vs background     >= 3.0:1
 *   - graphicalBorder vs background    >= 3.0:1
 *
 * Compares the exact unrounded `rawRatio >= minRequired` BEFORE rounding `displayRatio` to 2 decimals.
 */
export function validateWcagPalette(
  input?: Partial<WcagColorPalette>
): WcagPaletteValidationResult {
  const palette: WcagColorPalette = {
    background: input?.background ?? DEFAULT_WCAG_AA_PALETTE.background,
    primaryText: input?.primaryText ?? DEFAULT_WCAG_AA_PALETTE.primaryText,
    secondaryText: input?.secondaryText ?? DEFAULT_WCAG_AA_PALETTE.secondaryText,
    linkText: input?.linkText ?? DEFAULT_WCAG_AA_PALETTE.linkText,
    tableHeaderBg: input?.tableHeaderBg ?? DEFAULT_WCAG_AA_PALETTE.tableHeaderBg,
    tableHeaderText: input?.tableHeaderText ?? DEFAULT_WCAG_AA_PALETTE.tableHeaderText,
    largeHeadingText: input?.largeHeadingText ?? DEFAULT_WCAG_AA_PALETTE.largeHeadingText,
    focusIndicator: input?.focusIndicator ?? DEFAULT_WCAG_AA_PALETTE.focusIndicator,
    graphicalBorder: input?.graphicalBorder ?? DEFAULT_WCAG_AA_PALETTE.graphicalBorder,
  };

  const specs: Array<{ role: WcagPaletteRole; fg: string; bg: string; min: number }> = [
    { role: 'primaryText', fg: palette.primaryText, bg: palette.background, min: 4.5 },
    { role: 'secondaryText', fg: palette.secondaryText, bg: palette.background, min: 4.5 },
    { role: 'linkText', fg: palette.linkText, bg: palette.background, min: 4.5 },
    { role: 'tableHeaderText', fg: palette.tableHeaderText, bg: palette.tableHeaderBg, min: 4.5 },
    { role: 'largeHeadingText', fg: palette.largeHeadingText, bg: palette.background, min: 3.0 },
    { role: 'focusIndicator', fg: palette.focusIndicator, bg: palette.background, min: 3.0 },
    { role: 'graphicalBorder', fg: palette.graphicalBorder, bg: palette.background, min: 3.0 },
  ];

  const checks: WcagPairCheckResult[] = specs.map((s) => {
    const rawRatio = computeContrastRatio(s.fg, s.bg);
    const passed = rawRatio >= s.min;
    const displayRatio = Number(rawRatio.toFixed(2));
    return {
      role: s.role,
      foreground: s.fg,
      background: s.bg,
      ratio: rawRatio,
      rawRatio,
      displayRatio,
      minRequired: s.min,
      passed,
    };
  });

  const failures = checks.filter((c) => !c.passed);
  return {
    valid: failures.length === 0,
    palette,
    checks,
    failures,
  };
}

// ----------------------------------------------------------------------------
// Real Pure-TS Tagged %PDF-1.7 (PDF/UA-1, ISO 14289-1) Binary Engine & Verifier
// ----------------------------------------------------------------------------

export interface PdfUaVerificationChecks {
  pdfHeader: boolean;
  markedTrue: boolean;
  structTreeRoot: boolean;
  langHeIl: boolean;
  displayDocTitle: boolean;
  xmpPdfUaId: boolean;
  altTextPresent: boolean;
  liveTextPresent: boolean;
  logicalReadingOrder: boolean;
  hasXrefAndEof: boolean;
  embeddedFontFile2: boolean;
}

export interface PdfUaVerificationResult {
  valid: boolean;
  errors: string[];
  checks: PdfUaVerificationChecks;
  extractedPageTexts: string[];
  uniqueGlyphOutlines: number;
  directionR2L: boolean;
}

export interface PdfPageBlock {
  tag: 'H1' | 'P' | 'Figure' | 'Table';
  text?: string;
  altText?: string;
  fontSize?: number;
  columns?: string[];
  rows?: string[][];
}

export interface TaggedPdfBuildInput {
  title: string;
  lang: 'he-IL' | 'ar-IL';
  createdIso: string;
  palette: WcagColorPalette;
  pages: PdfPageBlock[][];
}

function escapeXml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** Encodes a Unicode string as PDF UTF-16BE hex string with BOM: <FEFF...> */
function encodePdfUtf16BeHex(text: string): string {
  const out: string[] = ['FEFF'];
  for (let i = 0; i < text.length; i++) {
    out.push(text.charCodeAt(i).toString(16).toUpperCase().padStart(4, '0'));
  }
  return `<${out.join('')}>`;
}

function hexColorToPdfRgb(hex: string): string {
  const clean = hex.replace(/^#/, '');
  const r = (parseInt(clean.slice(0, 2), 16) / 255).toFixed(3);
  const g = (parseInt(clean.slice(2, 4), 16) / 255).toFixed(3);
  const b = (parseInt(clean.slice(4, 6), 16) / 255).toFixed(3);
  return `${r} ${g} ${b}`;
}

function formatPdfDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return 'D:20260101000000Z';
  }
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `D:${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
  );
}

function formatXmpDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return '2026-01-01T00:00:00Z';
  }
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

// ----------------------------------------------------------------------------
// Genuine Embedded TrueType Font Loader & BiDi RTL Engine (PDF/UA-1 7.21)
// Embeds the vendored OFL-1.1 DavidLibre-Regular.ttf (851 real glyphs, 837
// unique outlines, full Hebrew U+0590..U+05FF, ASCII, digits, ₪, punctuation),
// parsed directly from its real sfnt tables (head, hhea, maxp, OS/2, cmap,
// hmtx, loca, glyf) — ZERO synthetic single-rectangle tofu glyphs!
// ----------------------------------------------------------------------------

const EMBEDDED_PDF_FONT_NAME = 'ILKERP+DavidLibre-Regular';
const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const DAVID_LIBRE_FONT_CANDIDATE_PATHS = [
  path.resolve(MODULE_DIR, '../../assets/fonts/DavidLibre-Regular.ttf'),
  path.resolve(MODULE_DIR, '../../../assets/fonts/DavidLibre-Regular.ttf'),
];

/** Statutory stamp & baseline characters pre-seeded in /W & /ToUnicode so downstream PAdES stamping using /F1 works seamlessly. */
const STATUTORY_STAMP_SEED_CHARS =
  'מסמך סרוק ממוחשב מקור העתק טיוטה -|:/()0123456789₪.? ';

export interface LoadedDavidLibreFont {
  rawBytes: Buffer;
  compressedBytes: Buffer;
  unitsPerEm: number;
  indexToLocFormat: number;
  numGlyphs: number;
  numberOfHMetrics: number;
  uniqueGlyphOutlines: number;
  fontBBox1000: [number, number, number, number];
  ascent1000: number;
  descent1000: number;
  capHeight1000: number;
  defaultWidth1000: number;
  advanceWidths1000: number[];
  unicodeToGid: Map<number, number>;
  gidToUnicode: Map<number, number>;
  spaceGid: number;
  questionGid: number;
}

interface SfntTableSlice {
  tag: string;
  offset: number;
  length: number;
}

let cachedDavidLibreFont: LoadedDavidLibreFont | null = null;

function parseSfntTables(ttfBytes: Buffer): Map<string, SfntTableSlice> | null {
  if (ttfBytes.length < 12) return null;
  const sfntVersion = ttfBytes.readUInt32BE(0);
  if (sfntVersion !== 0x00010000 && sfntVersion !== 0x74727565) return null;
  const numTables = ttfBytes.readUInt16BE(4);
  if (numTables < 7 || 12 + numTables * 16 > ttfBytes.length) return null;
  const tables = new Map<string, SfntTableSlice>();
  for (let i = 0; i < numTables; i++) {
    const recOff = 12 + i * 16;
    const tag = ttfBytes.subarray(recOff, recOff + 4).toString('ascii');
    const offset = ttfBytes.readUInt32BE(recOff + 8);
    const length = ttfBytes.readUInt32BE(recOff + 12);
    if (offset + length > ttfBytes.length) return null;
    tables.set(tag, { tag, offset, length });
  }
  return tables;
}

/**
 * Inspects TrueType head/maxp/loca/glyf tables and counts unique non-empty glyph outline hashes.
 * Rejects synthetic single-rectangle tofu fonts where all characters share 1 identical contour.
 */
function countUniqueTrueTypeGlyphOutlines(
  ttfBytes: Buffer,
  tables: Map<string, SfntTableSlice>
): { valid: boolean; numGlyphs: number; nonEmptyGlyphs: number; uniqueGlyphOutlines: number } {
  const head = tables.get('head');
  const maxp = tables.get('maxp');
  const loca = tables.get('loca');
  const glyf = tables.get('glyf');
  if (!head || !maxp || !loca || !glyf || head.length < 54 || maxp.length < 6) {
    return { valid: false, numGlyphs: 0, nonEmptyGlyphs: 0, uniqueGlyphOutlines: 0 };
  }

  const indexToLocFormat = ttfBytes.readInt16BE(head.offset + 50);
  if (indexToLocFormat !== 0 && indexToLocFormat !== 1) {
    return { valid: false, numGlyphs: 0, nonEmptyGlyphs: 0, uniqueGlyphOutlines: 0 };
  }
  const numGlyphs = ttfBytes.readUInt16BE(maxp.offset + 4);
  if (numGlyphs === 0) {
    return { valid: false, numGlyphs: 0, nonEmptyGlyphs: 0, uniqueGlyphOutlines: 0 };
  }

  const entrySize = indexToLocFormat === 0 ? 2 : 4;
  if (loca.length < (numGlyphs + 1) * entrySize) {
    return { valid: false, numGlyphs, nonEmptyGlyphs: 0, uniqueGlyphOutlines: 0 };
  }

  const readLocaOffset = (idx: number): number =>
    indexToLocFormat === 0
      ? ttfBytes.readUInt16BE(loca.offset + idx * 2) * 2
      : ttfBytes.readUInt32BE(loca.offset + idx * 4);

  const outlineHashes = new Set<string>();
  let nonEmptyGlyphs = 0;
  for (let gid = 0; gid < numGlyphs; gid++) {
    const start = readLocaOffset(gid);
    const end = readLocaOffset(gid + 1);
    if (end < start || end > glyf.length) {
      return { valid: false, numGlyphs, nonEmptyGlyphs, uniqueGlyphOutlines: outlineHashes.size };
    }
    if (end > start) {
      nonEmptyGlyphs += 1;
      const outlineSlice = ttfBytes.subarray(glyf.offset + start, glyf.offset + end);
      outlineHashes.add(crypto.createHash('sha256').update(outlineSlice).digest('hex'));
    }
  }

  return {
    valid: true,
    numGlyphs,
    nonEmptyGlyphs,
    uniqueGlyphOutlines: outlineHashes.size,
  };
}

function parseTrueTypeCmapFormat4(
  ttfBytes: Buffer,
  cmapTable: SfntTableSlice,
  numGlyphs: number
): { unicodeToGid: Map<number, number>; gidToUnicode: Map<number, number> } {
  const base = cmapTable.offset;
  if (cmapTable.length < 4) {
    throw new Error('REG22_TTF_INVALID_CMAP: cmap table too short');
  }
  const numSubtables = ttfBytes.readUInt16BE(base + 2);
  let chosenSubOffset = -1;
  for (let i = 0; i < numSubtables; i++) {
    const rec = base + 4 + i * 8;
    if (rec + 8 > base + cmapTable.length) break;
    const platformId = ttfBytes.readUInt16BE(rec);
    const encodingId = ttfBytes.readUInt16BE(rec + 2);
    const relOff = ttfBytes.readUInt32BE(rec + 4);
    if (relOff + 14 > cmapTable.length) continue;
    const fmt = ttfBytes.readUInt16BE(base + relOff);
    if (fmt === 4 && ((platformId === 3 && encodingId === 1) || (platformId === 0 && encodingId === 3))) {
      chosenSubOffset = base + relOff;
      if (platformId === 3 && encodingId === 1) break;
    }
  }
  if (chosenSubOffset < 0) {
    throw new Error('REG22_TTF_MISSING_CMAP_FORMAT4: No Unicode BMP Format 4 subtable found');
  }

  const segCountX2 = ttfBytes.readUInt16BE(chosenSubOffset + 6);
  const segCount = segCountX2 / 2;
  const endCodesOff = chosenSubOffset + 14;
  const startCodesOff = endCodesOff + segCount * 2 + 2; // +2 reservedPad
  const idDeltasOff = startCodesOff + segCount * 2;
  const idRangeOffsetsOff = idDeltasOff + segCount * 2;

  const unicodeToGid = new Map<number, number>();
  const gidToUnicode = new Map<number, number>();

  for (let s = 0; s < segCount; s++) {
    const endCode = ttfBytes.readUInt16BE(endCodesOff + s * 2);
    const startCode = ttfBytes.readUInt16BE(startCodesOff + s * 2);
    const idDelta = ttfBytes.readInt16BE(idDeltasOff + s * 2);
    const idRangeOffset = ttfBytes.readUInt16BE(idRangeOffsetsOff + s * 2);
    if (startCode === 0xffff && endCode === 0xffff) continue;

    for (let cp = startCode; cp <= endCode; cp++) {
      let gid = 0;
      if (idRangeOffset === 0) {
        gid = (cp + idDelta) & 0xffff;
      } else {
        const roWordAddr = idRangeOffsetsOff + s * 2 + idRangeOffset + (cp - startCode) * 2;
        if (roWordAddr + 2 <= ttfBytes.length) {
          const rawGid = ttfBytes.readUInt16BE(roWordAddr);
          gid = rawGid === 0 ? 0 : (rawGid + idDelta) & 0xffff;
        }
      }
      if (gid > 0 && gid < numGlyphs) {
        unicodeToGid.set(cp, gid);
        if (!gidToUnicode.has(gid)) {
          gidToUnicode.set(gid, cp);
        }
      }
    }
  }

  return { unicodeToGid, gidToUnicode };
}

/** Loads, parses, validates, and caches the vendored OFL-1.1 DavidLibre-Regular.ttf TrueType font. */
export function loadEmbeddedDavidLibreFont(): LoadedDavidLibreFont {
  if (cachedDavidLibreFont) return cachedDavidLibreFont;

  const resolvedPath = DAVID_LIBRE_FONT_CANDIDATE_PATHS.find((p) => fs.existsSync(p));
  if (!resolvedPath) {
    throw new Error(
      `REG22_FONT_ASSET_MISSING: DavidLibre-Regular.ttf not found at ${DAVID_LIBRE_FONT_CANDIDATE_PATHS.join(' or ')}`
    );
  }
  const rawBytes = fs.readFileSync(resolvedPath);
  const tables = parseSfntTables(rawBytes);
  if (!tables) {
    throw new Error('REG22_FONT_ASSET_CORRUPT: Invalid TrueType sfnt header in DavidLibre-Regular.ttf');
  }

  const head = tables.get('head');
  const hhea = tables.get('hhea');
  const maxp = tables.get('maxp');
  const hmtx = tables.get('hmtx');
  const cmap = tables.get('cmap');
  const os2 = tables.get('OS/2');
  if (!head || !hhea || !maxp || !hmtx || !cmap) {
    throw new Error('REG22_FONT_ASSET_CORRUPT: Missing required TrueType tables in DavidLibre-Regular.ttf');
  }

  const outlineAudit = countUniqueTrueTypeGlyphOutlines(rawBytes, tables);
  if (!outlineAudit.valid || outlineAudit.uniqueGlyphOutlines < 10) {
    throw new Error(
      `REG22_FONT_ASSET_INVALID_OUTLINES: uniqueGlyphOutlines=${outlineAudit.uniqueGlyphOutlines}`
    );
  }

  const unitsPerEm = rawBytes.readUInt16BE(head.offset + 18);
  const xMin = rawBytes.readInt16BE(head.offset + 36);
  const yMin = rawBytes.readInt16BE(head.offset + 38);
  const xMax = rawBytes.readInt16BE(head.offset + 40);
  const yMax = rawBytes.readInt16BE(head.offset + 42);
  const indexToLocFormat = rawBytes.readInt16BE(head.offset + 50);

  const ascender = rawBytes.readInt16BE(hhea.offset + 4);
  const descender = rawBytes.readInt16BE(hhea.offset + 6);
  const numberOfHMetrics = rawBytes.readUInt16BE(hhea.offset + 34);
  const numGlyphs = rawBytes.readUInt16BE(maxp.offset + 4);
  const capHeightDesign =
    os2 && os2.length >= 90 ? rawBytes.readInt16BE(os2.offset + 88) : Math.round(ascender * 0.85);

  const scale1000 = (val: number) => Math.round((val * 1000) / unitsPerEm);

  const advanceWidths1000 = new Array<number>(numGlyphs);
  const lastMetricAdv =
    numberOfHMetrics > 0 ? rawBytes.readUInt16BE(hmtx.offset + (numberOfHMetrics - 1) * 4) : 0;
  for (let gid = 0; gid < numGlyphs; gid++) {
    const advDesign =
      gid < numberOfHMetrics ? rawBytes.readUInt16BE(hmtx.offset + gid * 4) : lastMetricAdv;
    advanceWidths1000[gid] = scale1000(advDesign);
  }

  const { unicodeToGid, gidToUnicode } = parseTrueTypeCmapFormat4(rawBytes, cmap, numGlyphs);
  const spaceGid = unicodeToGid.get(0x0020);
  const questionGid = unicodeToGid.get(0x003f);
  if (!spaceGid || !questionGid) {
    throw new Error('REG22_FONT_ASSET_MISSING_ASCII_SPACE_OR_QUESTION');
  }

  const compressedBytes = zlib.deflateSync(rawBytes, { level: 9 });
  cachedDavidLibreFont = {
    rawBytes,
    compressedBytes,
    unitsPerEm,
    indexToLocFormat,
    numGlyphs,
    numberOfHMetrics,
    uniqueGlyphOutlines: outlineAudit.uniqueGlyphOutlines,
    fontBBox1000: [scale1000(xMin), scale1000(yMin), scale1000(xMax), scale1000(yMax)],
    ascent1000: scale1000(ascender),
    descent1000: scale1000(descender),
    capHeight1000: scale1000(capHeightDesign),
    defaultWidth1000: advanceWidths1000[spaceGid] ?? 500,
    advanceWidths1000,
    unicodeToGid,
    gidToUnicode,
    spaceGid,
    questionGid,
  };
  return cachedDavidLibreFont;
}

/** Resolves any BMP codepoint to a genuine non-zero TrueType GID (NEVER GID 0 .notdef!). */
export function resolveDavidLibreGid(font: LoadedDavidLibreFont, cp: number): number {
  const direct = font.unicodeToGid.get(cp);
  if (direct && direct > 0) return direct;
  if (
    cp === 0x0020 ||
    cp === 0x00a0 ||
    cp === 0x0009 ||
    cp === 0x000a ||
    cp === 0x000d ||
    cp === 0x200e ||
    cp === 0x200f ||
    cp === 0xfeff
  ) {
    return font.spaceGid;
  }
  if (cp === 0x2013 || cp === 0x2014) {
    return font.unicodeToGid.get(0x002d) ?? font.questionGid;
  }
  if (cp === 0x05f3 || cp === 0x2018 || cp === 0x2019) {
    return font.unicodeToGid.get(0x0027) ?? font.questionGid;
  }
  if (cp === 0x05f4 || cp === 0x201c || cp === 0x201d) {
    return font.unicodeToGid.get(0x0022) ?? font.questionGid;
  }
  return font.questionGid;
}

function mirrorRtlBracket(ch: string): string {
  switch (ch) {
    case '(':
      return ')';
    case ')':
      return '(';
    case '[':
      return ']';
    case ']':
      return '[';
    case '{':
      return '}';
    case '}':
      return '{';
    case '<':
      return '>';
    case '>':
      return '<';
    case '«':
      return '»';
    case '»':
      return '«';
    default:
      return ch;
  }
}

/**
 * Unicode BiDi visual reordering helper for PDF Tj drawing in RTL documents:
 *   - Pure LTR strings (no Hebrew/Arabic characters) remain in forward LTR reading order.
 *   - Strings containing RTL Hebrew/Arabic characters reverse overall RTL flow, mirror paired
 *     brackets () / [] / {} / <>, and keep embedded LTR runs (numbers, ISO dates, amounts,
 *     Latin words, signed numbers, percentages) in forward LTR reading order.
 */
export function reorderRtlVisual(text: string): string {
  if (!text) return '';
  if (!/[\u0590-\u05FF\u0600-\u06FF]/.test(text)) {
    return text;
  }
  const reversed = Array.from(text).reverse().map(mirrorRtlBracket).join('');
  // Re-reverse contiguous LTR runs (alphanumerics, dates, decimals, ISO timestamps, signed numbers, %)
  return reversed.replace(
    /(?:(?<=^|[\s(\[{|])%)?[A-Za-z0-9]+(?:[.,/:_\-+@%#]*[A-Za-z0-9]+)*(?:[-+](?=$|[\s)\]}|]))?(?:\s+[A-Za-z0-9]+(?:[.,/:_\-+@%#]*[A-Za-z0-9]+)*)*/g,
    (match) => Array.from(match).reverse().join('')
  );
}

/** Encodes a visually-ordered Unicode string into 2-byte big-endian DavidLibre TrueType GIDs (<HHHH...>). */
export function encodeDavidLibreVisualGidsHex(
  visualText: string,
  usedGids?: Set<number>
): string {
  const font = loadEmbeddedDavidLibreFont();
  const out: string[] = [];
  for (let i = 0; i < visualText.length; i++) {
    const gid = resolveDavidLibreGid(font, visualText.charCodeAt(i));
    if (usedGids) usedGids.add(gid);
    out.push(gid.toString(16).toUpperCase().padStart(4, '0'));
  }
  return `<${out.join('')}>`;
}

/** Measures rendered text width in PDF points using ACTUAL scaled hmtx advance widths from DavidLibre-Regular.ttf. */
export function measureTextWidthPt(text: string, fontSizePt: number): number {
  const font = loadEmbeddedDavidLibreFont();
  let sum1000 = 0;
  for (let i = 0; i < text.length; i++) {
    const gid = resolveDavidLibreGid(font, text.charCodeAt(i));
    sum1000 += font.advanceWidths1000[gid] ?? font.defaultWidth1000;
  }
  return (sum1000 * fontSizePt) / 1000;
}

/**
 * Wraps logical text cleanly within `maxWidthPt` using real hmtx glyph metrics.
 * Wrapping happens in logical reading order BEFORE per-line BiDi visual reordering so multi-line
 * Hebrew paragraphs flow top-to-bottom naturally with zero clipping off the A4 page edge!
 */
function wrapLogicalTextLines(text: string, fontSizePt: number, maxWidthPt: number): string[] {
  const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (!normalized.trim()) return [''];

  const safeMaxWidth = Math.max(20, maxWidthPt);
  const outLines: string[] = [];

  for (const rawPara of normalized.split('\n')) {
    const trimmed = rawPara.trim();
    if (!trimmed) {
      outLines.push('');
      continue;
    }
    if (measureTextWidthPt(trimmed, fontSizePt) <= safeMaxWidth) {
      outLines.push(trimmed);
      continue;
    }

    const words = trimmed.split(/\s+/);
    let currentLine = '';

    const pushHardWrappedWord = (word: string) => {
      let chunk = '';
      for (const ch of Array.from(word)) {
        const next = chunk + ch;
        if (chunk.length > 0 && measureTextWidthPt(next, fontSizePt) > safeMaxWidth) {
          outLines.push(chunk);
          chunk = ch;
        } else {
          chunk = next;
        }
      }
      currentLine = chunk;
    };

    for (const word of words) {
      const candidate = currentLine ? `${currentLine} ${word}` : word;
      if (measureTextWidthPt(candidate, fontSizePt) <= safeMaxWidth) {
        currentLine = candidate;
      } else {
        if (currentLine) {
          outLines.push(currentLine);
          currentLine = '';
        }
        if (measureTextWidthPt(word, fontSizePt) <= safeMaxWidth) {
          currentLine = word;
        } else {
          pushHardWrappedWord(word);
        }
      }
    }
    if (currentLine) {
      outLines.push(currentLine);
    }
  }

  return outLines.length > 0 ? outLines : [''];
}

function buildWArrayForGids(font: LoadedDavidLibreFont, usedGids: Set<number>): string {
  const sorted = [...new Set([0, ...usedGids])].sort((a, b) => a - b);
  const parts: string[] = [];
  let idx = 0;
  while (idx < sorted.length) {
    const startGid = sorted[idx]!;
    const widths: number[] = [font.advanceWidths1000[startGid] ?? font.defaultWidth1000];
    let prev = startGid;
    idx++;
    while (idx < sorted.length && sorted[idx]! === prev + 1 && widths.length < 64) {
      prev = sorted[idx]!;
      widths.push(font.advanceWidths1000[prev] ?? font.defaultWidth1000);
      idx++;
    }
    parts.push(`${startGid} [${widths.join(' ')}]`);
  }
  return parts.join(' ');
}

function buildToUnicodeCmapForGids(font: LoadedDavidLibreFont, usedGids: Set<number>): string {
  const pairs: Array<[number, number]> = [];
  const sorted = [...usedGids].sort((a, b) => a - b);
  for (const gid of sorted) {
    if (gid <= 0) continue;
    const cp = font.gidToUnicode.get(gid);
    if (cp !== undefined) {
      pairs.push([gid, cp]);
    }
  }

  const lines: string[] = [
    '/CIDInit /ProcSet findresource begin',
    '12 dict begin',
    'begincmap',
    '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def',
    '/CMapName /IL-ERP-DavidLibre-UCS def',
    '/CMapType 2 def',
    '1 begincodespacerange',
    '<0000> <FFFF>',
    'endcodespacerange',
  ];

  for (let i = 0; i < pairs.length; i += 100) {
    const chunk = pairs.slice(i, i + 100);
    lines.push(`${chunk.length} beginbfchar`);
    for (const [gid, cp] of chunk) {
      const gHex = gid.toString(16).toUpperCase().padStart(4, '0');
      const uHex = cp.toString(16).toUpperCase().padStart(4, '0');
      lines.push(`<${gHex}> <${uHex}>`);
    }
    lines.push('endbfchar');
  }

  lines.push(
    'endcmap',
    'CMapName currentdict /CMap defineresource pop',
    'end',
    'end'
  );
  return lines.join('\n');
}

/**
 * Pure-TypeScript %PDF-1.7 Tagged PDF/UA-1 (ISO 14289-1) binary generator:
 *   - Embeds REAL vendored OFL-1.1 DavidLibre-Regular.ttf (/FontFile2 FlateDecode + /Length1)
 *     with real per-GID /W advance widths from hmtx and exact GID -> UTF-16BE /ToUnicode CMap
 *   - Proper RTL Unicode BiDi visual glyph ordering in Tj streams with logical /ActualText <FEFF...>
 *   - Right-aligned RTL text layout, right-to-left table columns, A4 line wrapping (505pt usable width),
 *     automatic multi-page overflow pagination (y < 60), and /ViewerPreferences << /DisplayDocTitle true /Direction /R2L >>
 *   - Complete /StructTreeRoot (/Document, /Sect, /Figure /Alt /BBox, /H1, /P, /Table, /THead, /TBody, /TR, /TH, /TD),
 *     /ParentTree, /Tabs /S, and XMP pdfuaid:part=1 + dc:title
 */
export function buildTaggedPdfUaBinary(input: TaggedPdfBuildInput): Buffer {
  const font = loadEmbeddedDavidLibreFont();
  const usedGids = new Set<number>();

  // Pre-seed space + statutory stamp glyphs so downstream PAdES stamping with /F1 always has valid /W & /ToUnicode
  for (let i = 0; i < STATUTORY_STAMP_SEED_CHARS.length; i++) {
    usedGids.add(resolveDavidLibreGid(font, STATUTORY_STAMP_SEED_CHARS.charCodeAt(i)));
  }

  const PAGE_WIDTH = 595;
  const PAGE_HEIGHT = 842;
  const MARGIN_X = 45;
  const USABLE_WIDTH = PAGE_WIDTH - 2 * MARGIN_X; // 505pt
  const TOP_Y = 790;
  const BOTTOM_Y = 60;

  // Object allocator: maps object ID -> raw Buffer of object body (between "N 0 obj\n" and "\nendobj\n")
  let nextObjId = 1;
  const allocId = () => nextObjId++;
  const objects = new Map<number, Buffer>();
  const setObj = (id: number, body: string | Buffer) => {
    objects.set(id, typeof body === 'string' ? Buffer.from(body, 'latin1') : body);
  };
  const setStreamObj = (id: number, dictEntries: string, streamData: Buffer) => {
    const prefix = dictEntries ? `${dictEntries} ` : '';
    const header = Buffer.from(
      `<< ${prefix}/Length ${streamData.length} >>\nstream\n`,
      'latin1'
    );
    const footer = Buffer.from('\nendstream', 'latin1');
    objects.set(id, Buffer.concat([header, streamData, footer]));
  };

  // Core root object IDs
  const catalogId = allocId();
  const pagesId = allocId();
  const fontId = allocId();
  const cidFontId = allocId();
  const fontDescId = allocId();
  const fontFile2Id = allocId();
  const toUnicodeId = allocId();
  const xmpId = allocId();
  const infoId = allocId();
  const structTreeRootId = allocId();
  const parentTreeId = allocId();
  const docStructId = allocId();

  // XMP Metadata Packet (PDF/UA-1 pdfuaid:part = 1 + dc:title + dc:language)
  const xmpXml =
    `<?xpacket begin="\uFEFF" id="W5M0MpCehiHzreSzNTczkc9d"?>\n` +
    `<x:xmpmeta xmlns:x="adobe:ns:meta/">\n` +
    `  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n` +
    `    <rdf:Description rdf:about=""\n` +
    `      xmlns:dc="http://purl.org/dc/elements/1.1/"\n` +
    `      xmlns:xmp="http://ns.adobe.com/xap/1.0/"\n` +
    `      xmlns:pdf="http://ns.adobe.com/pdf/1.3/"\n` +
    `      xmlns:pdfuaid="http://www.aiim.org/pdfua/ns/id/">\n` +
    `      <pdfuaid:part>1</pdfuaid:part>\n` +
    `      <dc:title><rdf:Alt><rdf:li xml:lang="x-default">${escapeXml(input.title)}</rdf:li></rdf:Alt></dc:title>\n` +
    `      <dc:language><rdf:Bag><rdf:li>${input.lang}</rdf:li></rdf:Bag></dc:language>\n` +
    `      <xmp:CreatorTool>IL-ERP-Kernel Statutory PDF/UA-1 Renderer</xmp:CreatorTool>\n` +
    `      <xmp:CreateDate>${escapeXml(formatXmpDate(input.createdIso))}</xmp:CreateDate>\n` +
    `      <pdf:Producer>IL-ERP-Kernel Tagged PDF/UA-1 Engine</pdf:Producer>\n` +
    `    </rdf:Description>\n` +
    `  </rdf:RDF>\n` +
    `</x:xmpmeta>\n` +
    `<?xpacket end="w"?>`;
  setStreamObj(xmpId, '/Type /Metadata /Subtype /XML', Buffer.from(xmpXml, 'utf8'));

  // Info Dictionary (consistent with XMP Metadata)
  setObj(
    infoId,
    `<< /Title ${encodePdfUtf16BeHex(input.title)} ` +
      `/Creator ${encodePdfUtf16BeHex('IL-ERP-Kernel Statutory PDF/UA-1 Renderer')} ` +
      `/Producer (IL-ERP-Kernel Tagged PDF/UA-1 Engine) ` +
      `/CreationDate (${formatPdfDate(input.createdIso)}) >>`
  );

  const primaryRgb = hexColorToPdfRgb(input.palette.primaryText);
  const bgRgb = hexColorToPdfRgb(input.palette.background);
  const tblHeaderBgRgb = hexColorToPdfRgb(input.palette.tableHeaderBg);
  const tblHeaderTextRgb = hexColorToPdfRgb(input.palette.tableHeaderText);
  const borderRgb = hexColorToPdfRgb(input.palette.graphicalBorder);

  // Page state manager supporting clean multi-page pagination when y < BOTTOM_Y
  interface ActivePdfPage {
    pageObjId: number;
    contentObjId: number;
    sectStructId: number;
    structParentIdx: number;
    sectKids: number[];
    pageMcidStructRefs: number[];
    streamChunks: Buffer[];
    mcid: number;
    cursorY: number;
  }

  const builtPages: ActivePdfPage[] = [];

  const openNewPage = (): ActivePdfPage => {
    const page: ActivePdfPage = {
      pageObjId: allocId(),
      contentObjId: allocId(),
      sectStructId: allocId(),
      structParentIdx: builtPages.length,
      sectKids: [],
      pageMcidStructRefs: [],
      streamChunks: [
        Buffer.from(
          `/Artifact << /Type /Background >> BDC\n` +
            `q ${bgRgb} rg 0 0 ${PAGE_WIDTH} ${PAGE_HEIGHT} re f Q\n` +
            `EMC\n`,
          'ascii'
        ),
      ],
      mcid: 0,
      cursorY: TOP_Y,
    };
    builtPages.push(page);
    return page;
  };

  const formatPt = (n: number): string => Number(n.toFixed(2)).toString();

  /** Emits a single tagged PDF/UA element containing one or more right-aligned RTL visual lines. */
  const emitTaggedWrappedLines = (
    page: ActivePdfPage,
    tagName: string,
    logicalText: string,
    wrappedLogicalLines: string[],
    parentStructId: number,
    fontSize: number,
    rightEdgeX: number,
    leftEdgeX: number,
    startBaselineY: number,
    lineHeight: number,
    rgbColor: string,
    extraStructAttrs = ''
  ): number => {
    const elemId = allocId();
    const curMcid = page.mcid++;
    page.pageMcidStructRefs.push(elemId);

    const actualTextAttr =
      logicalText.length > 0 ? ` /ActualText ${encodePdfUtf16BeHex(logicalText)}` : '';
    setObj(
      elemId,
      `<< /Type /StructElem /S /${tagName} /P ${parentStructId} 0 R ` +
        `/Pg ${page.pageObjId} 0 R /K ${curMcid} /Lang (${input.lang})${actualTextAttr}${extraStructAttrs} >>`
    );

    if (logicalText.length > 0) {
      const btLines: string[] = [];
      let y = startBaselineY;
      for (const logicalLine of wrappedLogicalLines) {
        if (logicalLine.length > 0) {
          const visualLine = reorderRtlVisual(logicalLine);
          const lineW = measureTextWidthPt(visualLine, fontSize);
          const x = Math.max(leftEdgeX, rightEdgeX - lineW);
          const gidHex = encodeDavidLibreVisualGidsHex(visualLine, usedGids);
          btLines.push(
            `BT ${rgbColor} rg /F1 ${fontSize} Tf 1 0 0 1 ${formatPt(x)} ${formatPt(y)} Tm ${gidHex} Tj ET`
          );
        }
        y -= lineHeight;
      }
      page.streamChunks.push(
        Buffer.from(
          `/${tagName} << /MCID ${curMcid} >> BDC\n` +
            `${btLines.join('\n')}\n` +
            `EMC\n`,
          'ascii'
        )
      );
    } else {
      page.streamChunks.push(
        Buffer.from(`/${tagName} << /MCID ${curMcid} >> BDC\nEMC\n`, 'ascii')
      );
    }
    return elemId;
  };

  for (let inputPageIdx = 0; inputPageIdx < input.pages.length; inputPageIdx++) {
    const blocks = input.pages[inputPageIdx]!;
    let page = openNewPage();

    const ensureSpace = (neededHeight: number): ActivePdfPage => {
      if (page.cursorY - neededHeight < BOTTOM_Y && page.mcid > 0) {
        page = openNewPage();
      }
      return page;
    };

    for (const blk of blocks) {
      if (blk.tag === 'Figure') {
        const alt = (blk.altText ?? '').trim();
        if (!alt) {
          throw new Error('REG22_MISSING_ALT_TEXT: Every /Figure element must have non-empty /Alt text');
        }
        const captionText = blk.text ?? alt;
        const captionFontSize = 10;
        const captionLineH = 14;
        const wrappedCaption = wrapLogicalTextLines(captionText, captionFontSize, USABLE_WIDTH - 16);
        const boxHeight = wrappedCaption.length * captionLineH + 10;
        page = ensureSpace(boxHeight + 10);

        const figId = allocId();
        const curMcid = page.mcid++;
        page.pageMcidStructRefs.push(figId);
        page.sectKids.push(figId);

        const boxTop = page.cursorY + 12;
        const boxBottom = boxTop - boxHeight;

        setObj(
          figId,
          `<< /Type /StructElem /S /Figure /P ${page.sectStructId} 0 R ` +
            `/Pg ${page.pageObjId} 0 R /K ${curMcid} /Alt ${encodePdfUtf16BeHex(alt)} ` +
            `/ActualText ${encodePdfUtf16BeHex(captionText)} /Lang (${input.lang}) ` +
            `/A << /O /Layout /Placement /Block /BBox [${MARGIN_X} ${formatPt(boxBottom)} ${PAGE_WIDTH - MARGIN_X} ${formatPt(boxTop)}] >> >>`
        );

        const captionDraws: string[] = [];
        let capY = boxTop - 13;
        for (const logicalLine of wrappedCaption) {
          const visualLine = reorderRtlVisual(logicalLine);
          const lineW = measureTextWidthPt(visualLine, captionFontSize);
          const x = Math.max(MARGIN_X + 8, PAGE_WIDTH - MARGIN_X - 8 - lineW);
          const gidHex = encodeDavidLibreVisualGidsHex(visualLine, usedGids);
          captionDraws.push(
            `BT ${primaryRgb} rg /F1 ${captionFontSize} Tf 1 0 0 1 ${formatPt(x)} ${formatPt(capY)} Tm ${gidHex} Tj ET`
          );
          capY -= captionLineH;
        }

        page.streamChunks.push(
          Buffer.from(
            `/Figure << /MCID ${curMcid} >> BDC\n` +
              `q ${borderRgb} RG 0.8 w ${MARGIN_X} ${formatPt(boxBottom)} ${USABLE_WIDTH} ${formatPt(boxHeight)} re S Q\n` +
              `${captionDraws.join('\n')}\n` +
              `EMC\n`,
            'ascii'
          )
        );
        page.cursorY = boxBottom - 18;
      } else if (blk.tag === 'H1') {
        const text = blk.text ?? '';
        const fontSize = blk.fontSize ?? 14;
        const lineHeight = Math.round(fontSize * 1.35);
        const wrapped = wrapLogicalTextLines(text, fontSize, USABLE_WIDTH);
        const blockHeight = wrapped.length * lineHeight + 6;
        page = ensureSpace(blockHeight);

        const h1Id = emitTaggedWrappedLines(
          page,
          'H1',
          text,
          wrapped,
          page.sectStructId,
          fontSize,
          PAGE_WIDTH - MARGIN_X,
          MARGIN_X,
          page.cursorY,
          lineHeight,
          primaryRgb
        );
        page.sectKids.push(h1Id);
        page.cursorY -= blockHeight;
      } else if (blk.tag === 'P') {
        const text = blk.text ?? '';
        const fontSize = blk.fontSize ?? 10;
        const lineHeight = Math.round(fontSize * 1.45);
        const wrapped = wrapLogicalTextLines(text, fontSize, USABLE_WIDTH);
        const blockHeight = wrapped.length * lineHeight + 4;
        page = ensureSpace(blockHeight);

        const pId = emitTaggedWrappedLines(
          page,
          'P',
          text,
          wrapped,
          page.sectStructId,
          fontSize,
          PAGE_WIDTH - MARGIN_X,
          MARGIN_X,
          page.cursorY,
          lineHeight,
          primaryRgb
        );
        page.sectKids.push(pId);
        page.cursorY -= blockHeight;
      } else if (blk.tag === 'Table') {
        const cols = blk.columns ?? [];
        const rows = blk.rows ?? [];
        const numCols = Math.max(1, cols.length, ...rows.map((r) => r.length));
        const colWidth = USABLE_WIDTH / numCols;
        const cellPadX = numCols >= 8 ? 3 : 6;
        const cellFontSize = numCols >= 8 ? 7.5 : 9;
        const cellLineH = numCols >= 8 ? 10.5 : 12.5;
        const cellMaxTextW = Math.max(18, colWidth - 2 * cellPadX);
        const tableRight = PAGE_WIDTH - MARGIN_X;

        // Helper that opens a Table + THead on the current page (called initially and on page-break continuation)
        const openTableSectionOnPage = (targetPage: ActivePdfPage) => {
          const wrappedHeaders = cols.map((c) => wrapLogicalTextLines(c, cellFontSize, cellMaxTextW));
          const maxHdrLines = Math.max(1, ...wrappedHeaders.map((w) => w.length));
          const hdrHeight = maxHdrLines * cellLineH + 8;

          const tableStructId = allocId();
          const theadStructId = allocId();
          const headerRowId = allocId();
          targetPage.sectKids.push(tableStructId);

          const barTop = targetPage.cursorY + 10;
          const barBottom = barTop - hdrHeight;

          // Table header background fill as Artifact
          targetPage.streamChunks.push(
            Buffer.from(
              `/Artifact << /Type /Layout >> BDC\n` +
                `q ${tblHeaderBgRgb} rg ${MARGIN_X} ${formatPt(barBottom)} ${USABLE_WIDTH} ${formatPt(hdrHeight)} re f Q\n` +
                `EMC\n`,
              'ascii'
            )
          );

          // Columns positioned RIGHT-TO-LEFT (col 0 on the right, col N-1 on the left)
          const thIds: number[] = [];
          for (let ci = 0; ci < cols.length; ci++) {
            const colRightX = tableRight - ci * colWidth;
            const colLeftX = colRightX - colWidth;
            const thId = emitTaggedWrappedLines(
              targetPage,
              'TH',
              cols[ci]!,
              wrappedHeaders[ci]!,
              headerRowId,
              cellFontSize,
              colRightX - cellPadX,
              colLeftX + cellPadX,
              barTop - cellLineH,
              cellLineH,
              tblHeaderTextRgb,
              ' /A << /O /Table /Scope /Column >>'
            );
            thIds.push(thId);
          }

          setObj(
            headerRowId,
            `<< /Type /StructElem /S /TR /P ${theadStructId} 0 R /K [${thIds.map((id) => `${id} 0 R`).join(' ')}] >>`
          );
          setObj(
            theadStructId,
            `<< /Type /StructElem /S /THead /P ${tableStructId} 0 R /K [${headerRowId} 0 R] >>`
          );
          targetPage.cursorY = barBottom - 4;

          return {
            tableStructId,
            theadStructId,
            tbodyStructId: allocId(),
            bodyRowIds: [] as number[],
          };
        };

        const closeTableSection = (sec: {
          tableStructId: number;
          theadStructId: number;
          tbodyStructId: number;
          bodyRowIds: number[];
        }) => {
          const tableKids: number[] = [sec.theadStructId];
          // BH-65: the TBody id is allocated when the table opens, so its object is always written. A table with no
          // rows (an empty report is still an output, C-05) gets an empty TBody; the bytes for 1+ rows are unchanged.
          setObj(
            sec.tbodyStructId,
            `<< /Type /StructElem /S /TBody /P ${sec.tableStructId} 0 R /K [${sec.bodyRowIds.map((id) => `${id} 0 R`).join(' ')}] >>`
          );
          tableKids.push(sec.tbodyStructId);
          setObj(
            sec.tableStructId,
            `<< /Type /StructElem /S /Table /P ${page.sectStructId} 0 R /K [${tableKids.map((id) => `${id} 0 R`).join(' ')}] >>`
          );
        };

        // Ensure room for table header + at least first row before opening table
        page = ensureSpace(44);
        let activeTable = openTableSectionOnPage(page);

        for (const r of rows) {
          const rowCellCount = Math.max(cols.length, r.length);
          const wrappedCells: string[][] = [];
          for (let ci = 0; ci < rowCellCount; ci++) {
            wrappedCells.push(wrapLogicalTextLines(r[ci] ?? '', cellFontSize, cellMaxTextW));
          }
          const maxCellLines = Math.max(1, ...wrappedCells.map((w) => w.length));
          const rowHeight = maxCellLines * cellLineH + 6;

          if (page.cursorY - rowHeight < BOTTOM_Y) {
            closeTableSection(activeTable);
            page = openNewPage();
            activeTable = openTableSectionOnPage(page);
          }

          const rowTop = page.cursorY;
          const rowBottom = rowTop - rowHeight;

          const trId = allocId();
          const tdIds: number[] = [];
          for (let ci = 0; ci < rowCellCount; ci++) {
            const colRightX = tableRight - ci * colWidth;
            const colLeftX = colRightX - colWidth;
            const tdId = emitTaggedWrappedLines(
              page,
              'TD',
              r[ci] ?? '',
              wrappedCells[ci]!,
              trId,
              cellFontSize,
              colRightX - cellPadX,
              colLeftX + cellPadX,
              rowTop - cellLineH + 1,
              cellLineH,
              primaryRgb
            );
            tdIds.push(tdId);
          }

          // Subtle horizontal row divider as Artifact
          page.streamChunks.push(
            Buffer.from(
              `/Artifact << /Type /Layout >> BDC\n` +
                `q ${borderRgb} RG 0.4 w ${MARGIN_X} ${formatPt(rowBottom)} m ${tableRight} ${formatPt(rowBottom)} l S Q\n` +
                `EMC\n`,
              'ascii'
            )
          );

          setObj(
            trId,
            `<< /Type /StructElem /S /TR /P ${activeTable.tbodyStructId} 0 R /K [${tdIds.map((id) => `${id} 0 R`).join(' ')}] >>`
          );
          activeTable.bodyRowIds.push(trId);
          page.cursorY = rowBottom - 2;
        }

        closeTableSection(activeTable);
        page.cursorY -= 10;
      }
    }
  }

  // Finalize font objects AFTER collecting all used GIDs across every rendered page!
  const wArrayContent = buildWArrayForGids(font, usedGids);
  const toUnicodeCmap = buildToUnicodeCmapForGids(font, usedGids);

  setStreamObj(toUnicodeId, '', Buffer.from(toUnicodeCmap, 'ascii'));
  setStreamObj(
    fontFile2Id,
    `/Filter /FlateDecode /Length1 ${font.rawBytes.length}`,
    font.compressedBytes
  );
  setObj(
    fontDescId,
    `<< /Type /FontDescriptor /FontName /${EMBEDDED_PDF_FONT_NAME} /Flags 32 ` +
      `/FontBBox [${font.fontBBox1000.join(' ')}] /ItalicAngle 0 ` +
      `/Ascent ${font.ascent1000} /Descent ${font.descent1000} /CapHeight ${font.capHeight1000} /StemV 80 ` +
      `/FontFile2 ${fontFile2Id} 0 R >>`
  );
  setObj(
    cidFontId,
    `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /${EMBEDDED_PDF_FONT_NAME} ` +
      `/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> ` +
      `/FontDescriptor ${fontDescId} 0 R /CIDToGIDMap /Identity /DW ${font.defaultWidth1000} ` +
      `/W [${wArrayContent}] >>`
  );
  setObj(
    fontId,
    `<< /Type /Font /Subtype /Type0 /BaseFont /${EMBEDDED_PDF_FONT_NAME} /Encoding /Identity-H ` +
      `/DescendantFonts [${cidFontId} 0 R] /ToUnicode ${toUnicodeId} 0 R >>`
  );

  // Finalize all built PDF pages, Sections, and ParentTree entries
  const pageObjIds: number[] = [];
  const docStructKids: number[] = [];
  const parentTreeEntries: string[] = [];

  for (const pg of builtPages) {
    pageObjIds.push(pg.pageObjId);
    docStructKids.push(pg.sectStructId);
    setObj(
      pg.sectStructId,
      `<< /Type /StructElem /S /Sect /P ${docStructId} 0 R /K [${pg.sectKids.map((id) => `${id} 0 R`).join(' ')}] >>`
    );
    setStreamObj(pg.contentObjId, '', Buffer.concat(pg.streamChunks));
    setObj(
      pg.pageObjId,
      `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${PAGE_WIDTH} ${PAGE_HEIGHT}] ` +
        `/Tabs /S /StructParents ${pg.structParentIdx} ` +
        `/Resources << /Font << /F1 ${fontId} 0 R >> >> ` +
        `/Contents ${pg.contentObjId} 0 R >>`
    );
    parentTreeEntries.push(
      `${pg.structParentIdx} [${pg.pageMcidStructRefs.map((id) => `${id} 0 R`).join(' ')}]`
    );
  }

  // Finalize Document StructElem, ParentTree, StructTreeRoot, Pages, Catalog (with /Direction /R2L!)
  setObj(
    docStructId,
    `<< /Type /StructElem /S /Document /P ${structTreeRootId} 0 R /Lang (${input.lang}) ` +
      `/K [${docStructKids.map((id) => `${id} 0 R`).join(' ')}] >>`
  );
  setObj(parentTreeId, `<< /Nums [${parentTreeEntries.join(' ')}] >>`);
  setObj(
    structTreeRootId,
    `<< /Type /StructTreeRoot /K [${docStructId} 0 R] /ParentTree ${parentTreeId} 0 R ` +
      `/ParentTreeNextKey ${builtPages.length} >>`
  );
  setObj(
    pagesId,
    `<< /Type /Pages /Count ${pageObjIds.length} /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] >>`
  );
  setObj(
    catalogId,
    `<< /Type /Catalog /Pages ${pagesId} 0 R /Lang (${input.lang}) ` +
      `/MarkInfo << /Marked true >> ` +
      `/ViewerPreferences << /DisplayDocTitle true /Direction /R2L >> ` +
      `/Metadata ${xmpId} 0 R ` +
      `/StructTreeRoot ${structTreeRootId} 0 R >>`
  );

  // Serialize exact byte-offset %PDF-1.7 binary
  const totalObjects = nextObjId; // 0 .. nextObjId - 1
  const chunks: Buffer[] = [];
  let offset = 0;
  const push = (b: Buffer) => {
    chunks.push(b);
    offset += b.length;
  };

  // PDF 1.7 header + 4 high-bit binary comment bytes
  push(Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  const offsets = new Array<number>(totalObjects).fill(0);
  for (let id = 1; id < totalObjects; id++) {
    offsets[id] = offset;
    const body = objects.get(id);
    if (!body) throw new Error(`INTERNAL_PDF_MISSING_OBJ_${id}`);
    push(Buffer.from(`${id} 0 obj\n`, 'ascii'));
    push(body);
    push(Buffer.from('\nendobj\n', 'ascii'));
  }

  const xrefOffset = offset;
  const xrefLines: string[] = [`xref\n0 ${totalObjects}\n`, '0000000000 65535 f \n'];
  for (let id = 1; id < totalObjects; id++) {
    xrefLines.push(`${String(offsets[id]!).padStart(10, '0')} 00000 n \n`);
  }
  push(Buffer.from(xrefLines.join(''), 'ascii'));

  const fileIdHex = crypto
    .createHash('sha256')
    .update(`${input.title}|${input.createdIso}|${totalObjects}`)
    .digest('hex')
    .slice(0, 32)
    .toUpperCase();

  push(
    Buffer.from(
      `trailer\n<< /Size ${totalObjects} /Root ${catalogId} 0 R /Info ${infoId} 0 R /ID [<${fileIdHex}> <${fileIdHex}>] >>\n` +
        `startxref\n${xrefOffset}\n%%EOF\n`,
      'ascii'
    )
  );

  return Buffer.concat(chunks);
}

/** Decodes a PDF UTF-16BE hex string (<FEFF...> or <05D0...>) into Unicode text. */
function decodePdfUtf16BeHex(hexInner: string): string {
  const clean = hexInner.replace(/\s+/g, '');
  if (clean.length < 4 || clean.length % 4 !== 0) return '';
  let start = 0;
  if (clean.slice(0, 4).toUpperCase() === 'FEFF') start = 4;
  let out = '';
  for (let i = start; i < clean.length; i += 4) {
    out += String.fromCharCode(parseInt(clean.slice(i, i + 4), 16));
  }
  return out;
}

/** Parses /ToUnicode CMap streams (beginbfchar & beginbfrange) into GID -> Unicode char lookup. */
function parseToUnicodeCmap(cmapStr: string): Map<number, string> {
  const map = new Map<number, string>();
  const bfCharRe = /beginbfchar([\s\S]*?)endbfchar/g;
  let cm: RegExpExecArray | null;
  while ((cm = bfCharRe.exec(cmapStr)) !== null) {
    const pairRe = /<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g;
    let pm: RegExpExecArray | null;
    while ((pm = pairRe.exec(cm[1]!)) !== null) {
      const gid = parseInt(pm[1]!, 16);
      const uText = decodePdfUtf16BeHex(pm[2]!);
      if (uText) map.set(gid, uText);
    }
  }
  const bfRangeRe = /beginbfrange([\s\S]*?)endbfrange/g;
  let rm: RegExpExecArray | null;
  while ((rm = bfRangeRe.exec(cmapStr)) !== null) {
    const triRe = /<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g;
    let tm: RegExpExecArray | null;
    while ((tm = triRe.exec(rm[1]!)) !== null) {
      const lo = parseInt(tm[1]!, 16);
      const hi = parseInt(tm[2]!, 16);
      const dstStart = parseInt(tm[3]!, 16);
      for (let g = lo; g <= hi; g++) {
        map.set(g, String.fromCharCode(dstStart + (g - lo)));
      }
    }
  }
  return map;
}

/** Extracts text from uncompressed PDF page content stream using /ActualText & BT..ET Tj + ToUnicode CMap. */
function extractLiveTextFromPageStream(
  streamBuf: Buffer,
  toUnicodeMap?: Map<number, string>
): { text: string; mcids: number[] } {
  const latin = streamBuf.toString('latin1');
  const texts: string[] = [];

  // 1. Prefer logical /ActualText <FEFF...> when present in marked-content sequences
  const actualHexRe = /\/ActualText\s*<([0-9A-Fa-f\s]+)>/g;
  let am: RegExpExecArray | null;
  while ((am = actualHexRe.exec(latin)) !== null) {
    const dec = decodePdfUtf16BeHex(am[1]!);
    if (dec) texts.push(dec);
  }

  // 2. Also verify real BT..ET Tj glyph operators backed by ToUnicode CMap
  const btTexts: string[] = [];
  const btRegex = /\bBT\b([\s\S]*?)\bET\b/g;
  let m: RegExpExecArray | null;
  while ((m = btRegex.exec(latin)) !== null) {
    const block = m[1]!;
    const hexTjRegex = /<([0-9A-Fa-f\s]+)>\s*Tj/g;
    let hm: RegExpExecArray | null;
    while ((hm = hexTjRegex.exec(block)) !== null) {
      const clean = hm[1]!.replace(/\s+/g, '');
      if (toUnicodeMap && toUnicodeMap.size > 0 && clean.length >= 4 && clean.length % 4 === 0) {
        let out = '';
        for (let i = 0; i < clean.length; i += 4) {
          const code = parseInt(clean.slice(i, i + 4), 16);
          out += toUnicodeMap.get(code) ?? String.fromCharCode(code);
        }
        if (out) btTexts.push(out);
      } else {
        const decoded = decodePdfUtf16BeHex(clean);
        if (decoded) btTexts.push(decoded);
      }
    }
    const litTjRegex = /\(((?:\\.|[^\\()])*)\)\s*Tj/g;
    let lm: RegExpExecArray | null;
    while ((lm = litTjRegex.exec(block)) !== null) {
      const rawLit = lm[1]!.replace(/\\([()\\])/g, '$1');
      if (rawLit) btTexts.push(rawLit);
    }
  }

  const mcids: number[] = [];
  const mcidRegex = /\/MCID\s+(\d+)/g;
  let mm: RegExpExecArray | null;
  while ((mm = mcidRegex.exec(latin)) !== null) {
    mcids.push(Number(mm[1]));
  }

  // Require actual BT..ET Tj drawing operators (never fake ActualText without drawn glyphs!)
  const combined = btTexts.length > 0 ? (texts.length > 0 ? texts : btTexts).join('\n') : '';
  return { text: combined, mcids };
}

/**
 * Parses a raw PDF binary and verifies ALL structural PDF/UA-1 (ISO 14289-1) invariants:
 *   - %PDF-1.x header
 *   - Valid xref table at startxref byte offset + trailer + %%EOF
 *   - Catalog /MarkInfo << /Marked true >>
 *   - Catalog /Lang (he-IL) (or ar-IL)
 *   - Catalog /ViewerPreferences << /DisplayDocTitle true /Direction /R2L >>
 *   - /Metadata XMP packet containing pdfuaid:part=1 and non-empty dc:title
 *   - /StructTreeRoot containing /Document, /H1, /P or /Table (/TR, /TH, /TD), and /ParentTree
 *   - Non-empty /Alt text on EVERY /Figure element (and at least one verified /Alt)
 *   - Real live Unicode text in BT..ET content streams backed by /ToUnicode CMap
 *   - Strict logical reading order (/Tabs /S, /StructParents, monotonic MCID sequence)
 *   - Embedded genuine TrueType /FontFile2 with >= 10 unique non-empty glyf outlines (rejects tofu fonts!)
 */
export function verifyPdfUaStructure(pdfBytes: Buffer): PdfUaVerificationResult {
  const errors: string[] = [];
  const checks: PdfUaVerificationChecks = {
    pdfHeader: false,
    markedTrue: false,
    structTreeRoot: false,
    langHeIl: false,
    displayDocTitle: false,
    xmpPdfUaId: false,
    altTextPresent: false,
    liveTextPresent: false,
    logicalReadingOrder: false,
    hasXrefAndEof: false,
    embeddedFontFile2: false,
  };
  const extractedPageTexts: string[] = [];
  let uniqueGlyphOutlines = 0;
  let directionR2L = false;

  if (!Buffer.isBuffer(pdfBytes) || pdfBytes.length < 32) {
    return {
      valid: false,
      errors: ['PDF_TOO_SHORT_OR_EMPTY'],
      checks,
      extractedPageTexts,
      uniqueGlyphOutlines: 0,
      directionR2L: false,
    };
  }

  const headerStr = pdfBytes.subarray(0, 8).toString('latin1');
  checks.pdfHeader = /^%PDF-1\.[4-7]|^%PDF-2\.0/.test(headerStr);
  if (!checks.pdfHeader) {
    errors.push(`Invalid PDF header: '${headerStr.replace(/[^\x20-\x7e]/g, '?')}'`);
  }

  const fullLatin = pdfBytes.toString('latin1');

  // Verify xref + startxref + %%EOF at real byte offsets
  const startXrefMatches = [...fullLatin.matchAll(/startxref\s+(\d+)\s+%%EOF/g)];
  const lastMatch = startXrefMatches.at(-1);
  const parsedObjects = new Map<number, { raw: string; streamBuf: Buffer | null }>();
  let rootObjId: number | null = null;

  if (lastMatch) {
    const xrefPos = Number(lastMatch[1]);
    const atXref = pdfBytes.subarray(xrefPos, xrefPos + 4).toString('ascii');
    if (atXref === 'xref') {
      // Parse objects directly using xref offsets (supporting incremental updates via /Prev too)
      const visitedXrefs = new Set<number>();
      let curXrefPos: number | null = xrefPos;
      let xrefOffsetsValid = true;

      while (curXrefPos !== null && !visitedXrefs.has(curXrefPos)) {
        visitedXrefs.add(curXrefPos);
        const sectionStr = pdfBytes.subarray(curXrefPos).toString('latin1');
        const trailerIdx = sectionStr.indexOf('trailer');
        if (trailerIdx < 0) {
          xrefOffsetsValid = false;
          break;
        }
        const xrefBody = sectionStr.slice(0, trailerIdx);
        const eofIdx = sectionStr.indexOf('%%EOF', trailerIdx);
        const trailerPart =
          eofIdx > trailerIdx ? sectionStr.slice(trailerIdx, eofIdx) : sectionStr.slice(trailerIdx);

        if (rootObjId === null) {
          const rootM = /\/Root\s+(\d+)\s+0\s+R/.exec(trailerPart);
          if (rootM) rootObjId = Number(rootM[1]);
        }

        // Parse xref subsections
        const lines = xrefBody.split(/\r?\n/);
        let idx = 1; // skip 'xref'
        while (idx < lines.length) {
          const subM = /^(\d+)\s+(\d+)\s*$/.exec(lines[idx]!.trim());
          if (!subM) {
            idx++;
            continue;
          }
          const startId = Number(subM[1]);
          const count = Number(subM[2]);
          idx++;
          for (let k = 0; k < count && idx < lines.length; k++, idx++) {
            const entryM = /^(\d{10})\s+(\d{5})\s+([nf])/.exec(lines[idx]!);
            if (!entryM) continue;
            if (entryM[3] === 'n') {
              const objId = startId + k;
              const objOff = Number(entryM[1]);
              if (!parsedObjects.has(objId)) {
                const expectedPrefix = `${objId} 0 obj`;
                const actualPrefix = pdfBytes
                  .subarray(objOff, objOff + expectedPrefix.length)
                  .toString('latin1');
                if (actualPrefix !== expectedPrefix) {
                  xrefOffsetsValid = false;
                } else {
                  const sliceFromObj = pdfBytes.subarray(objOff);
                  // Honor direct numeric /Length on stream objects so compressed binary streams never truncate early
                  let endObjIdx = -1;
                  let streamBuf: Buffer | null = null;
                  const firstStreamIdx = sliceFromObj.indexOf(Buffer.from('stream', 'ascii'));
                  const firstEndObjIdx = sliceFromObj.indexOf(Buffer.from('endobj', 'ascii'));
                  if (firstStreamIdx > 0 && (firstEndObjIdx < 0 || firstStreamIdx < firstEndObjIdx)) {
                    const dictHeaderStr = sliceFromObj.subarray(0, firstStreamIdx).toString('latin1');
                    const lenM = /\/Length\s+(\d+)\b/.exec(dictHeaderStr);
                    let sStart = firstStreamIdx + 6;
                    if (sliceFromObj[sStart] === 0x0d && sliceFromObj[sStart + 1] === 0x0a) sStart += 2;
                    else if (sliceFromObj[sStart] === 0x0a) sStart += 1;
                    if (lenM) {
                      const declaredLen = Number(lenM[1]);
                      if (sStart + declaredLen <= sliceFromObj.length) {
                        streamBuf = sliceFromObj.subarray(sStart, sStart + declaredLen);
                        const afterEndStream = sliceFromObj.indexOf(
                          Buffer.from('endobj', 'ascii'),
                          sStart + declaredLen
                        );
                        endObjIdx = afterEndStream;
                      }
                    }
                    if (endObjIdx < 0) {
                      const endStreamIdx = sliceFromObj.indexOf(Buffer.from('endstream', 'ascii'), sStart);
                      if (endStreamIdx >= sStart) {
                        let sEnd = endStreamIdx;
                        if (sEnd > sStart && sliceFromObj[sEnd - 1] === 0x0a) sEnd--;
                        if (sEnd > sStart && sliceFromObj[sEnd - 1] === 0x0d) sEnd--;
                        streamBuf = sliceFromObj.subarray(sStart, sEnd);
                        endObjIdx = sliceFromObj.indexOf(Buffer.from('endobj', 'ascii'), endStreamIdx);
                      }
                    }
                  } else {
                    endObjIdx = firstEndObjIdx;
                  }
                  if (endObjIdx > 0) {
                    const objBuf = sliceFromObj.subarray(0, endObjIdx + 6);
                    // Only decode dictionary portion as latin1 when stream is binary to keep regex matching clean
                    const rawStr =
                      firstStreamIdx > 0 && firstStreamIdx < endObjIdx
                        ? sliceFromObj.subarray(0, firstStreamIdx).toString('latin1')
                        : objBuf.toString('latin1');
                    parsedObjects.set(objId, { raw: rawStr, streamBuf });
                  }
                }
              }
            }
          }
        }

        const prevM = /\/Prev\s+(\d+)/.exec(trailerPart);
        curXrefPos = prevM ? Number(prevM[1]) : null;
      }

      checks.hasXrefAndEof = xrefOffsetsValid && rootObjId !== null && parsedObjects.size > 0;
    }
  }
  if (!checks.hasXrefAndEof) {
    errors.push('Missing or corrupted xref table / startxref / %%EOF / object offsets');
  }

  // Catalog checks
  const catalogObj = rootObjId !== null ? parsedObjects.get(rootObjId) : undefined;
  if (!catalogObj) {
    errors.push('Missing /Catalog root object');
  } else {
    const cat = catalogObj.raw;
    checks.markedTrue = /\/MarkInfo\s*<<[^>]*\/Marked\s+true\b/.test(cat);
    if (!checks.markedTrue) errors.push('Catalog missing /MarkInfo << /Marked true >>');

    checks.langHeIl = /\/Lang\s*\((he-IL|ar-IL)\)/.test(cat);
    if (!checks.langHeIl) errors.push('Catalog missing /Lang (he-IL) or (ar-IL)');

    checks.displayDocTitle = /\/ViewerPreferences\s*<<[^>]*\/DisplayDocTitle\s+true\b/.test(cat);
    if (!checks.displayDocTitle) {
      errors.push('Catalog missing /ViewerPreferences << /DisplayDocTitle true >>');
    }

    directionR2L = /\/ViewerPreferences\s*<<[^>]*\/Direction\s*\/R2L\b/.test(cat);
    if (!directionR2L) {
      errors.push('Catalog /ViewerPreferences missing /Direction /R2L for RTL Hebrew reading direction');
    }

    // XMP Metadata check
    const metaRefM = /\/Metadata\s+(\d+)\s+0\s+R/.exec(cat);
    if (metaRefM) {
      const metaObj = parsedObjects.get(Number(metaRefM[1]));
      const xmpText = metaObj?.streamBuf?.toString('utf8') ?? '';
      const hasPart1 =
        /<pdfuaid:part>\s*1\s*<\/pdfuaid:part>/.test(xmpText) ||
        /pdfuaid:part="1"/.test(xmpText);
      const hasDcTitle = /<dc:title>[\s\S]*?<rdf:li[^>]*>[^<\s][\s\S]*?<\/rdf:li>[\s\S]*?<\/dc:title>/.test(xmpText);
      checks.xmpPdfUaId = hasPart1 && hasDcTitle;
    }
    if (!checks.xmpPdfUaId) {
      errors.push('Missing XMP /Metadata with pdfuaid:part=1 and non-empty dc:title');
    }

    // StructTreeRoot check
    const structRefM = /\/StructTreeRoot\s+(\d+)\s+0\s+R/.exec(cat);
    if (structRefM) {
      const stObj = parsedObjects.get(Number(structRefM[1]));
      if (stObj && /\/Type\s*\/StructTreeRoot\b/.test(stObj.raw) && /\/ParentTree\s+\d+\s+0\s+R/.test(stObj.raw)) {
        const allStructElems = [...parsedObjects.values()].filter((o) =>
          /\/Type\s*\/StructElem\b/.test(o.raw)
        );
        const hasDoc = allStructElems.some((e) => /\/S\s*\/Document\b/.test(e.raw));
        const hasH1 = allStructElems.some((e) => /\/S\s*\/H1\b/.test(e.raw));
        const hasBodyTag = allStructElems.some((e) =>
          /\/S\s*\/(Table|P)\b/.test(e.raw)
        );
        const hasTableComplete =
          !allStructElems.some((e) => /\/S\s*\/Table\b/.test(e.raw)) ||
          (allStructElems.some((e) => /\/S\s*\/TR\b/.test(e.raw)) &&
            allStructElems.some((e) => /\/S\s*\/TH\b/.test(e.raw)));

        checks.structTreeRoot = hasDoc && hasH1 && hasBodyTag && hasTableComplete;
      }
    }
    if (!checks.structTreeRoot) {
      errors.push('Missing or incomplete /StructTreeRoot (/Document, /H1, /Table|/P, /ParentTree)');
    }
  }

  // Alt text verification across ALL /Figure elements
  const figureElems = [...parsedObjects.values()].filter(
    (o) => /\/Type\s*\/StructElem\b/.test(o.raw) && /\/S\s*\/Figure\b/.test(o.raw)
  );
  if (figureElems.length > 0) {
    const allHaveNonEmptyAlt = figureElems.every((f) => {
      const hexAlt = /\/Alt\s*<([0-9A-Fa-f\s]+)>/.exec(f.raw);
      if (hexAlt && decodePdfUtf16BeHex(hexAlt[1]!).trim().length > 0) return true;
      const litAlt = /\/Alt\s*\(([^)]+)\)/.exec(f.raw);
      return Boolean(litAlt && litAlt[1]!.trim().length > 0);
    });
    checks.altTextPresent = allHaveNonEmptyAlt;
  }
  if (!checks.altTextPresent) {
    errors.push('Missing /Figure /Alt accessibility description');
  }

  // ToUnicode CMap + Live Text + Logical Reading Order across ALL /Page objects
  const combinedToUnicodeMap = new Map<number, string>();
  let hasToUnicodeCmap = false;
  for (const o of parsedObjects.values()) {
    const tuM = /\/ToUnicode\s+(\d+)\s+0\s+R/.exec(o.raw);
    if (!tuM) continue;
    const cmapObj = parsedObjects.get(Number(tuM[1]));
    const cmapStr = cmapObj?.streamBuf?.toString('ascii') ?? '';
    if (cmapStr.includes('begincmap') && cmapStr.includes('endcmap')) {
      hasToUnicodeCmap = true;
      for (const [gid, ch] of parseToUnicodeCmap(cmapStr).entries()) {
        if (!combinedToUnicodeMap.has(gid)) combinedToUnicodeMap.set(gid, ch);
      }
    }
  }

  // Index /StructElem /ActualText <FEFF...> by page object ID for logical text extraction
  const structActualTextByPage = new Map<number, string[]>();
  for (const o of parsedObjects.values()) {
    if (!/\/Type\s*\/StructElem\b/.test(o.raw)) continue;
    const pgM = /\/Pg\s+(\d+)\s+0\s+R/.exec(o.raw);
    const actM = /\/ActualText\s*<([0-9A-Fa-f\s]+)>/.exec(o.raw);
    if (pgM && actM) {
      const dec = decodePdfUtf16BeHex(actM[1]!);
      if (dec) {
        const pgId = Number(pgM[1]);
        const list = structActualTextByPage.get(pgId) ?? [];
        list.push(dec);
        structActualTextByPage.set(pgId, list);
      }
    }
  }

  const pageEntries = [...parsedObjects.entries()].filter(
    ([, o]) => /\/Type\s*\/Page\b/.test(o.raw) && !/\/Type\s*\/Pages\b/.test(o.raw)
  );

  let allPagesLiveText = pageEntries.length > 0 && hasToUnicodeCmap;
  let allPagesReadingOrder = pageEntries.length > 0;

  for (const [pageObjId, pg] of pageEntries) {
    const hasTabsS = /\/Tabs\s*\/S\b/.test(pg.raw);
    const hasStructParents = /\/StructParents\s+\d+/.test(pg.raw);
    if (!hasTabsS || !hasStructParents) {
      allPagesReadingOrder = false;
    }

    const contentIds: number[] = [];
    const arrM = /\/Contents\s*\[([^\]]+)\]/.exec(pg.raw);
    if (arrM) {
      for (const refM of arrM[1]!.matchAll(/(\d+)\s+0\s+R/g)) {
        contentIds.push(Number(refM[1]));
      }
    } else {
      const singleM = /\/Contents\s+(\d+)\s+0\s+R/.exec(pg.raw);
      if (singleM) contentIds.push(Number(singleM[1]));
    }

    const pageTexts: string[] = [];
    const pageMcids: number[] = [];
    for (const cid of contentIds) {
      const cObj = parsedObjects.get(cid);
      if (cObj?.streamBuf) {
        const extracted = extractLiveTextFromPageStream(cObj.streamBuf, combinedToUnicodeMap);
        if (extracted.text.trim()) pageTexts.push(extracted.text);
        pageMcids.push(...extracted.mcids);
      }
    }
    const streamCombined = pageTexts.join('\n');
    const logicalStructTexts = structActualTextByPage.get(pageObjId);
    const combinedPageText =
      streamCombined.trim() && logicalStructTexts && logicalStructTexts.length > 0
        ? logicalStructTexts.join('\n')
        : streamCombined;
    extractedPageTexts.push(combinedPageText);
    if (!streamCombined.trim()) {
      allPagesLiveText = false;
    }

    // Verify MCIDs exist and are strictly monotonically increasing 0, 1, 2, ...
    if (pageMcids.length === 0) {
      allPagesReadingOrder = false;
    } else {
      for (let i = 0; i < pageMcids.length; i++) {
        if (pageMcids[i] !== i) {
          allPagesReadingOrder = false;
          break;
        }
      }
    }
  }

  checks.liveTextPresent = allPagesLiveText;
  if (!checks.liveTextPresent) {
    errors.push('Missing live Unicode text streams or /ToUnicode CMap');
  }

  checks.logicalReadingOrder = allPagesReadingOrder;
  if (!checks.logicalReadingOrder) {
    errors.push('Logical reading order check failed (/Tabs /S, /StructParents, or monotonic MCID sequence)');
  }

  // Embedded TrueType font program (/FontFile2 + /W + /CIDToGIDMap) verification (PDF/UA-1 Clause 7.21.4.1 & 7.21.5)
  const cidFontObjs = [...parsedObjects.values()].filter(
    (o) => /\/Subtype\s*\/CIDFontType2\b/.test(o.raw)
  );
  if (cidFontObjs.length > 0) {
    checks.embeddedFontFile2 = cidFontObjs.every((cidObj) => {
      const hasW = /\/W\s*\[[^\]]+\]/.test(cidObj.raw);
      const cidToGidM = /\/CIDToGIDMap\s+(?:\/Identity|(\d+)\s+0\s+R)/.exec(cidObj.raw);
      if (!hasW || !cidToGidM) return false;
      if (cidToGidM[1]) {
        const mapObj = parsedObjects.get(Number(cidToGidM[1]));
        if (!mapObj?.streamBuf || mapObj.streamBuf.length === 0) return false;
      }

      const fdRefM = /\/FontDescriptor\s+(\d+)\s+0\s+R/.exec(cidObj.raw);
      if (!fdRefM) return false;
      const fdObj = parsedObjects.get(Number(fdRefM[1]));
      if (!fdObj || !/\/Type\s*\/FontDescriptor\b/.test(fdObj.raw)) return false;

      const ff2RefM = /\/FontFile2\s+(\d+)\s+0\s+R/.exec(fdObj.raw);
      if (!ff2RefM) return false;
      const ff2Obj = parsedObjects.get(Number(ff2RefM[1]));
      if (!ff2Obj?.streamBuf || ff2Obj.streamBuf.length === 0) return false;

      let ttfBytes: Buffer;
      if (/\/Filter\s*\/FlateDecode\b/.test(ff2Obj.raw)) {
        try {
          ttfBytes = zlib.inflateSync(ff2Obj.streamBuf);
        } catch {
          return false;
        }
      } else {
        ttfBytes = ff2Obj.streamBuf;
      }

      const len1M = /\/Length1\s+(\d+)\b/.exec(ff2Obj.raw);
      if (len1M && Number(len1M[1]) !== ttfBytes.length) return false;
      if (ttfBytes.length < 12) return false;

      // Validate TrueType sfnt header, mandatory tables, AND genuine distinct glyph outlines (reject tofu fonts!)
      const tables = parseSfntTables(ttfBytes);
      if (!tables) return false;
      for (const reqTag of ['head', 'hhea', 'maxp', 'hmtx', 'cmap', 'loca', 'glyf']) {
        if (!tables.has(reqTag)) return false;
      }
      const outlineStats = countUniqueTrueTypeGlyphOutlines(ttfBytes, tables);
      uniqueGlyphOutlines = Math.max(uniqueGlyphOutlines, outlineStats.uniqueGlyphOutlines);
      if (!outlineStats.valid || outlineStats.uniqueGlyphOutlines < 10) {
        return false;
      }
      return true;
    });
  }
  if (!checks.embeddedFontFile2) {
    errors.push(
      uniqueGlyphOutlines > 0 && uniqueGlyphOutlines < 10
        ? `Embedded TrueType /FontFile2 has only ${uniqueGlyphOutlines} unique glyph outlines (< 10; synthetic tofu font rejected)`
        : 'Missing or invalid embedded TrueType /FontFile2, /W widths, or /CIDToGIDMap on CIDFontType2 (PDF/UA-1 Clause 7.21.4.1)'
    );
  }

  const valid = errors.length === 0 && Object.values(checks).every(Boolean);
  return { valid, errors, checks, extractedPageTexts, uniqueGlyphOutlines, directionR2L };
}

// ----------------------------------------------------------------------------
// Statutory Report Renderer (REG-01, REG-05, REG-22)
// ----------------------------------------------------------------------------

export interface StatutoryReportMetadata {
  taxpayerName: string;
  taxpayerVatId: string;
  periodLabel: string;
  outputNature: string;
  /**
   * @deprecated Optional for backwards compatibility; ignored for statutory timestamping.
   * `renderStatutoryReport()` always stamps the authoritative server UTC clock (`new Date().toISOString()`).
   */
  generatedAtIso?: string;
  language?: 'he' | 'ar';
  logoAltTextHe?: string;
  primaryColorHex?: string;
  backgroundColorHex?: string;
  palette?: Partial<WcagColorPalette>;
}

export interface RenderedReportPage {
  pageNo: number;
  totalPages: number;
  headerText: string;
  bodyHtml: string;
  footerText: string;
}

export interface RenderedStatutoryReport {
  documentTitle: string;
  lang: 'he-IL' | 'ar-IL';
  dir: 'rtl';
  pdfUaTagged: boolean;
  pdfBytes: Buffer;
  pdfUaVerification: PdfUaVerificationResult;
  contrastRatio: number;
  paletteValidation: WcagPaletteValidationResult;
  pages: RenderedReportPage[];
  fullHtml: string;
  plainText: string;
}

/**
 * Renders a paginated statutory report enforcing:
 *   - ALL 6 Annex E(a) mandatory items + '*** סוף הפלט ***' on the final page ONLY
 *   - Full 7-role WCAG 2.1 AA contrast validation (throwing WCAG_CONTRAST_FAILURE on any failure)
 *   - Real %PDF-1.7 tagged PDF/UA-1 binary generation verified by verifyPdfUaStructure(pdfBytes)
 */
export function renderStatutoryReport(
  meta: StatutoryReportMetadata,
  columns: string[],
  rows: string[][],
  rowsPerPage = 40
): RenderedStatutoryReport {
  if (!meta.taxpayerName.trim()) throw new Error('REG01_MISSING_TAXPAYER_NAME');
  if (!meta.periodLabel.trim()) throw new Error('REG01_MISSING_PERIOD');
  if (!meta.outputNature.trim()) throw new Error('REG01_MISSING_OUTPUT_NATURE');
  if (meta.logoAltTextHe !== undefined && !meta.logoAltTextHe.trim()) {
    throw new Error('REG22_MISSING_ALT_TEXT: logoAltTextHe cannot be blank');
  }

  // REG-01 Gap #4: Always stamp authoritative server UTC clock (never trust caller-backdated generatedAtIso)
  const authoritativeGeneratedAtIso = new Date().toISOString();

  // Merge full WCAG 2.1 AA palette (supporting both legacy primaryColorHex/backgroundColorHex and full palette)
  const paletteInput: Partial<WcagColorPalette> = {
    ...meta.palette,
    ...(meta.primaryColorHex ? { primaryText: meta.primaryColorHex } : {}),
    ...(meta.backgroundColorHex ? { background: meta.backgroundColorHex } : {}),
  };
  const paletteValidation = validateWcagPalette(paletteInput);
  if (!paletteValidation.valid) {
    const detail = paletteValidation.failures
      .map(
        (f) =>
          `${f.role}=${f.rawRatio.toFixed(4)}:1 (< ${f.minRequired}:1, ${f.foreground} on ${f.background})`
      )
      .join('; ');
    throw new Error(`WCAG_CONTRAST_FAILURE (REG22_CONTRAST_VIOLATION): ${detail}`);
  }

  const pal = paletteValidation.palette;
  const contrastRatio = paletteValidation.checks.find((c) => c.role === 'primaryText')!.ratio;

  const lang: 'he-IL' | 'ar-IL' = meta.language === 'ar' ? 'ar-IL' : 'he-IL';
  const pageCount = Math.max(1, Math.ceil(rows.length / Math.max(1, rowsPerPage)));
  const pages: RenderedReportPage[] = [];
  const pdfPages: PdfPageBlock[][] = [];
  const documentTitle = `${meta.outputNature} — ${meta.taxpayerName} (${meta.periodLabel})`;
  const emblemAltText =
    meta.logoAltTextHe?.trim() || `סמל מערכת הפקת דוחות סטטוטוריים — ${meta.taxpayerName}`;

  for (let p = 0; p < pageCount; p++) {
    const pageNo = p + 1;
    const slice = rows.slice(p * rowsPerPage, (p + 1) * rowsPerPage);
    const isLast = pageNo === pageCount;
    const headerText = [
      `נישום: ${meta.taxpayerName} (ע.מ./ח.פ. ${meta.taxpayerVatId})`,
      `מהות הפלט: ${meta.outputNature}`,
      `תקופה: ${meta.periodLabel}`,
      `תאריך הפקה: ${authoritativeGeneratedAtIso}`,
    ].join(' | ');
    const footerText = isLast
      ? `עמוד ${pageNo} מתוך ${pageCount} | ${STATUTORY_REPORT_END_MARKER}`
      : `עמוד ${pageNo} מתוך ${pageCount}`;

    const ths = columns
      .map(
        (c) =>
          `<th scope="col" style="background:${pal.tableHeaderBg};color:${pal.tableHeaderText};border:1px solid ${pal.graphicalBorder}">${escapeHtml(c)}</th>`
      )
      .join('');
    const trs = slice
      .map(
        (r) =>
          `<tr>${r
            .map((cell) => `<td style="border:1px solid ${pal.graphicalBorder}">${escapeHtml(cell)}</td>`)
            .join('')}</tr>`
      )
      .join('\n');

    const bodyHtml = `<section aria-label="עמוד ${pageNo} מתוך ${pageCount}">
  <header><p style="color:${pal.secondaryText}">${escapeHtml(headerText)}</p></header>
  <table style="border-collapse:collapse;border:1px solid ${pal.graphicalBorder}"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table>
  <footer><p style="color:${pal.secondaryText}">${escapeHtml(footerText)}</p></footer>
</section>`;

    pages.push({ pageNo, totalPages: pageCount, headerText, bodyHtml, footerText });

    const pageBlocks: PdfPageBlock[] = [];
    if (p === 0) {
      pageBlocks.push({
        tag: 'Figure',
        altText: emblemAltText,
        text: emblemAltText,
      });
      pageBlocks.push({
        tag: 'H1',
        text: documentTitle,
        fontSize: 14,
      });
    }
    pageBlocks.push({ tag: 'P', text: headerText, fontSize: 10 });
    pageBlocks.push({ tag: 'Table', columns, rows: slice });
    pageBlocks.push({ tag: 'P', text: footerText, fontSize: 10 });
    pdfPages.push(pageBlocks);
  }

  const logoHtml = `<img src="logo.png" alt="${escapeHtml(emblemAltText)}" />`;
  const fullHtml = `<!DOCTYPE html>
<html lang="${lang}" dir="rtl">
<head><meta charset="UTF-8" /><title>${escapeHtml(documentTitle)}</title>
<style>
  body { color:${pal.primaryText}; background:${pal.background}; }
  h1 { color:${pal.largeHeadingText}; }
  a { color:${pal.linkText}; }
  :focus-visible { outline: 2px solid ${pal.focusIndicator}; }
</style></head>
<body>
  <main>
    ${logoHtml}
    <h1>${escapeHtml(documentTitle)}</h1>
    ${pages.map((pg) => pg.bodyHtml).join('\n')}
  </main>
</body>
</html>`;

  const plainText = pages
    .map((pg) => {
      const slice = rows.slice((pg.pageNo - 1) * rowsPerPage, pg.pageNo * rowsPerPage);
      const bodyLines = slice.map((r) => r.join('\t')).join('\n');
      return `${pg.headerText}\n${columns.join('\t')}\n${bodyLines}\n${pg.footerText}`;
    })
    .join('\n---\n');

  // Generate REAL tagged %PDF-1.7 binary & strictly verify PDF/UA-1 structure!
  const pdfBytes = buildTaggedPdfUaBinary({
    title: documentTitle,
    lang,
    createdIso: authoritativeGeneratedAtIso,
    palette: pal,
    pages: pdfPages,
  });

  const pdfUaVerification = verifyPdfUaStructure(pdfBytes);
  if (!pdfUaVerification.valid) {
    throw new Error(
      `REG22_PDF_UA_VERIFICATION_FAILED: ${pdfUaVerification.errors.join('; ')}`
    );
  }

  return {
    documentTitle,
    lang,
    dir: 'rtl',
    pdfUaTagged: pdfUaVerification.valid,
    pdfBytes,
    pdfUaVerification,
    contrastRatio,
    paletteValidation,
    pages,
    fullHtml,
    plainText,
  };
}

// ----------------------------------------------------------------------------
// Server-Issued Original Claim Proof & Channel Document Renderer (REG-01, REG-03, REG-09)
// ----------------------------------------------------------------------------

/**
 * Unexported module-private capability symbol minted EXCLUSIVELY inside
 * `claimAndRenderDocumentForChannel()` after PostgreSQL's `ledger.claim_or_read_document_original()`
 * authorizes a first-time 'מקור' claim. External callers CANNOT forge or supply this symbol.
 */
const DB_ORIGINAL_CLAIM_CAPABILITY = Symbol('IL_ERP_DB_ORIGINAL_CLAIM_CAPABILITY');
const MINTED_ORIGINAL_CLAIM_PROOFS = new WeakSet<object>();

/**
 * Authoritative server-issued proof returned directly by PostgreSQL `ledger.claim_or_read_document_original()`.
 * Only a sealed capability proof minted inside `claimAndRenderDocumentForChannel()` may render 'מקור'.
 */
export interface OriginalClaimProof {
  claimedOriginal: boolean;
  signatureId: string;
  originalIssuedAtIso: string;
  labelHe: 'מקור' | 'העתק';
  /** Optional server-computed HMAC/MAC hex returned by PG `ledger.claim_or_read_document_original()`. */
  claimMacHex?: string;
}

interface SealedOriginalClaimProof extends OriginalClaimProof {
  readonly [DB_ORIGINAL_CLAIM_CAPABILITY]?: true;
}

function mintSealedOriginalClaimProof(
  proof: OriginalClaimProof,
  isAuthoritativeOriginal: boolean
): OriginalClaimProof {
  const sealed: SealedOriginalClaimProof = {
    claimedOriginal: isAuthoritativeOriginal,
    signatureId: proof.signatureId,
    originalIssuedAtIso: proof.originalIssuedAtIso,
    labelHe: isAuthoritativeOriginal ? 'מקור' : 'העתק',
    ...(proof.claimMacHex ? { claimMacHex: proof.claimMacHex } : {}),
  };
  if (isAuthoritativeOriginal) {
    Object.defineProperty(sealed, DB_ORIGINAL_CLAIM_CAPABILITY, {
      value: true,
      enumerable: false,
      writable: false,
      configurable: false,
    });
    MINTED_ORIGINAL_CLAIM_PROOFS.add(sealed);
  }
  return Object.freeze(sealed);
}

function stripCapabilityFromClaimProof(
  proof: OriginalClaimProof | null
): OriginalClaimProof | null {
  if (!proof) return null;
  return {
    claimedOriginal: proof.claimedOriginal,
    signatureId: proof.signatureId,
    originalIssuedAtIso: proof.originalIssuedAtIso,
    labelHe: proof.labelHe,
    ...(proof.claimMacHex ? { claimMacHex: proof.claimMacHex } : {}),
  };
}

export const STATUTORY_DOC_TYPE_TITLES_HE: Readonly<Record<string, string>> = Object.freeze({
  '100': 'הזמנה',
  '200': 'תעודת משלוח',
  '205': 'תעודת משלוח — העברה בין מחסנים',
  '210': 'תעודת החזרה',
  '300': 'חשבונית עסקה',
  '305': 'חשבונית מס',
  '310': 'חשבונית מס מרכזת',
  '320': 'חשבונית מס / קבלה',
  '330': 'חשבונית זיכוי',
  '331': 'הודעת זיכוי',
  '332': 'חשבונית עסקה',
  '340': 'חשבונית שריון',
  '345': 'חשבונית סוכן',
  '400': 'קבלה',
  '405': 'קבלה על תרומה',
  '410': 'יציאה מקופה',
  '420': 'קבלה — תשלום מקדמה',
  '500': 'הזמנת רכש',
  '600': 'תעודת כניסה למלאי',
  '610': 'תעודת החזרה לספק',
  '700': 'חשבונית ספק',
  '710': 'חשבונית זיכוי ספק',
  '800': 'יתרת פתיחה',
  '810': 'כניסה כללית למלאי',
  '820': 'יציאה כללית מהמלאי',
  '830': 'העברה בין מחסנים',
  '840': 'עדכון בעקבות ספירה',
  '900': 'דוח ייצור - כניסה',
  '910': 'דוח ייצור - יציאה',
});

export function getStatutoryDocumentTitleHe(docType: string): string {
  const code = docType.trim();
  return STATUTORY_DOC_TYPE_TITLES_HE[code] ?? `מסמך ${code}`;
}

const PAYMENT_METHOD_LABELS_HE: Readonly<Record<string, string>> = Object.freeze({
  '1': 'מזומן',
  '2': 'שיק',
  '3': 'כרטיס אשראי',
  '4': 'העברה בנקאית',
  '5': 'תו קנייה',
  '6': 'שטר חוב',
  '7': 'הוראת קבע',
  '8': 'אפליקציית תשלום',
  '9': 'אחר',
});

function formatPaymentMethodHe(method: string): string {
  return PAYMENT_METHOD_LABELS_HE[method.trim()] ?? method.trim();
}

function formatAgorotAsIls(agorot: bigint | number): string {
  const n = typeof agorot === 'bigint' ? Number(agorot) : agorot;
  return `${(n / 100).toFixed(2)} ₪`;
}

export interface StatutoryDocumentLineItem {
  lineNo?: number;
  description: string;
  quantity: number | string;
  lineTotalExVatAgorot: bigint | number;
  /** VAT rate in basis points (e.g. 1800 = 18.00%) or percentage string/number via `vatRate`. */
  vatRateBps?: number;
  vatRate?: number | string;
  lineVatAgorot: bigint | number;
}

export interface StatutoryDocumentPaymentItem {
  paymentLineNo?: number;
  paymentMethod: string;
  amountAgorot: bigint | number;
  checkNoNorm?: string | null;
  cardLast4?: string | null;
}

export interface DocumentChannelRenderInput {
  status: 'DRAFT' | 'PENDING_SHAAM' | 'FINALIZED' | 'CANCELLED_BEFORE_ISSUE' | 'VOIDED_ORDER';
  docType: string;
  docNo: string | null;
  draftUuid: string;
  /** Server-issued claim proof from PG `ledger.claim_document_original()`. */
  claimProof?: OriginalClaimProof | null;
  /** Recorded delivery mode from DB claim; `DIGITAL_CERTIFIED`/`DIGITAL_SECURE` ALWAYS emits 'מסמך ממוחשב'. */
  deliveryMode?: 'PAPER_ORIGINAL_ONLY' | 'DIGITAL_CERTIFIED' | 'DIGITAL_SECURE';
  /** True when issued as a computerized electronic document under Sec 18b ('מסמך ממוחשב'). */
  isComputerizedDocument?: boolean;
  /** Alias for `isComputerizedDocument` preserved for caller ergonomics. */
  isElectronicDocument?: boolean;
  mandatoryPrintLegendCode: PrintLegendCode;
  channel: 'UI' | 'PDF' | 'API';
  taxpayerName: string;
  taxpayerVatId: string;
  docDate: string;
  totalIncVatAgorot: bigint;
  /** Optional counterparty / customer legal name (snapshot_name). */
  customerName?: string | null;
  /** Optional counterparty / customer VAT ID (snapshot_vat_id). */
  customerVatId?: string | null;
  /** Optional itemized statutory document lines (ledger.document_lines). */
  lines?: StatutoryDocumentLineItem[];
  /** Optional payment detail lines (ledger.document_payments). */
  payments?: StatutoryDocumentPaymentItem[];
  /** Optional net amount after discount before VAT (amount_after_discount_agorot). */
  netAgorot?: bigint;
  /** Optional total VAT amount (vat_amount_agorot). */
  vatAgorot?: bigint;
  /** Optional due date (YYYY-MM-DD) for payment terms display on sales invoices (Priority 1.5). */
  dueDate?: string | null;
  /** Optional Hebrew payment term name (e.g. "מזומן", "שוטף+30"). */
  paymentTermName?: string | null;
  /** Optional customer GL balance in integer agorot ("יתרה בהנה״ש"). */
  customerGlBalanceAgorot?: bigint | null;
  allocationNumber9?: string | null;
  /** Mandatory goods departure time for delivery notes 200/205 (C-12, Schedule A/B). */
  dispatchTimestamp?: string | null;
  palette?: Partial<WcagColorPalette>;
  /** @internal Authoritative DB `now()` UTC timestamp supplied by `claimAndRenderDocumentForChannel()`. */
  authoritativeServerNowIso?: string;
  /** @deprecated Kept optional for diagnostic >1 guard only; NEVER authorizes 'מקור'. */
  originalIssueCount?: number;
  /** @deprecated IGNORED for 'מקור' authorization (REG-01 P1 security hardening: spoof-proof). */
  isFirstOriginalClaim?: boolean;
}

export interface RenderedDocumentLabelSet {
  channel: 'UI' | 'PDF' | 'API';
  displayDocNo: string;
  copyStatusBadge: 'טיוטה' | 'מקור' | 'העתק';
  watermarkText: string | null;
  electronicDocLabel: 'מסמך ממוחשב' | null;
  mandatoryLegendHe: string | null;
  renderedHtml: string;
  pdfBytes: Buffer;
  pdfUaTagged: boolean;
  pdfUaVerification: PdfUaVerificationResult;
  claimProof: OriginalClaimProof | null;
}

/**
 * Enforces REG-01 (DRAFT watermark without permanent doc_no; server-issued claimProof binding
 * single 'מקור' vs 'העתק'; server-clock /CreationDate), REG-02 (statutory titles, counterparty,
 * itemized lines, VAT summary, payment details), REG-03 ('מסמך ממוחשב' bound strictly to deliveryMode),
 * REG-09 mandatory print legends, and REG-22 real tagged PDF/UA-1 generation consistently across UI, PDF, and API!
 *
 * SECURITY INVARIANT (REG-01 P1):
 *   'מקור' is rendered IF AND ONLY IF:
 *     status === 'FINALIZED' &&
 *     claimProof?.claimedOriginal === true &&
 *     claimProof.labelHe === 'מקור' &&
 *     Boolean(claimProof.signatureId.trim())
 *   Any missing, reused, or non-claiming proof ALWAYS yields 'העתק'.
 *   Caller-supplied `isFirstOriginalClaim` booleans are NEVER trusted.
 */
export function renderDocumentForChannel(inp: DocumentChannelRenderInput): RenderedDocumentLabelSet {
  const paletteValidation = validateWcagPalette(inp.palette);
  if (!paletteValidation.valid) {
    const detail = paletteValidation.failures
      .map((f) => `${f.role}=${f.rawRatio.toFixed(4)}:1 (< ${f.minRequired}:1)`)
      .join('; ');
    throw new Error(`WCAG_CONTRAST_FAILURE (REG22_CONTRAST_VIOLATION): ${detail}`);
  }
  const pal = paletteValidation.palette;

  // REG-01 Gap #4: Authoritative server UTC clock (never backdated caller timestamp)
  const authoritativeGeneratedAtIso = inp.authoritativeServerNowIso ?? new Date().toISOString();
  const statutoryTitleHe = getStatutoryDocumentTitleHe(inp.docType);

  if (inp.status === 'DRAFT' || inp.status === 'PENDING_SHAAM') {
    if (inp.docNo && inp.status === 'DRAFT') {
      throw new Error('REG01_DRAFT_MUST_NOT_CARRY_FINAL_DOC_NO');
    }
    const displayDocNo = `DRAFT-${inp.draftUuid}`;
    const draftTitle = `טיוטה — ${statutoryTitleHe} (${inp.docType}) (${displayDocNo})`;
    const draftHeader = `נישום: ${inp.taxpayerName} (ע.מ./ח.פ. ${inp.taxpayerVatId}) | תאריך מסמך: ${inp.docDate} | תאריך הפקה: ${authoritativeGeneratedAtIso} | מספר: ${displayDocNo}`;
    const draftDispatchLine =
      inp.dispatchTimestamp && inp.dispatchTimestamp.trim()
        ? `שעת יציאת הטובין: ${inp.dispatchTimestamp.trim()}`
        : null;
    const draftBlocks: PdfPageBlock[] = [
      {
        tag: 'Figure',
        altText: 'חותמת טיוטה — מסמך לא סופי',
        text: 'טיוטה',
      },
      { tag: 'H1', text: draftTitle, fontSize: 14 },
      {
        tag: 'P',
        text: draftHeader,
        fontSize: 10,
      },
    ];
    if (draftDispatchLine) {
      draftBlocks.push({ tag: 'P', text: draftDispatchLine, fontSize: 10 });
    }
    draftBlocks.push({
      tag: 'P',
      text: `עמוד 1 מתוך 1 | ${STATUTORY_REPORT_END_MARKER}`,
      fontSize: 10,
    });
    const pdfBytes = buildTaggedPdfUaBinary({
      title: draftTitle,
      lang: 'he-IL',
      createdIso: authoritativeGeneratedAtIso,
      palette: pal,
      pages: [draftBlocks],
    });
    const pdfUaVerification = verifyPdfUaStructure(pdfBytes);
    if (!pdfUaVerification.valid) {
      throw new Error(`REG22_PDF_UA_VERIFICATION_FAILED: ${pdfUaVerification.errors.join('; ')}`);
    }

    return {
      channel: inp.channel,
      displayDocNo,
      copyStatusBadge: 'טיוטה',
      watermarkText: 'טיוטה',
      electronicDocLabel: null,
      mandatoryLegendHe: null,
      renderedHtml: `<article lang="he-IL" dir="rtl" data-watermark="טיוטה"><h1>${escapeHtml(draftTitle)}</h1><p>${escapeHtml(draftHeader)}</p>${draftDispatchLine ? `<p>${escapeHtml(draftDispatchLine)}</p>` : ''}</article>`,
      pdfBytes,
      pdfUaTagged: pdfUaVerification.valid,
      pdfUaVerification,
      claimProof: null,
    };
  }

  // Defense-in-depth: reject corrupted DB state (>1 original claimed)
  if (inp.originalIssueCount !== undefined && inp.originalIssueCount > 1) {
    throw new Error('REG01_DUPLICATE_ORIGINAL_FORBIDDEN');
  }

  // Strictly bind 'מקור' ONLY to an unforgeable DB-backed capability minted inside claimAndRenderDocumentForChannel()
  const claimProof = (inp.claimProof ?? null) as SealedOriginalClaimProof | null;
  if (
    claimProof !== null &&
    (claimProof.claimedOriginal === true || claimProof.labelHe === 'מקור')
  ) {
    if (
      claimProof[DB_ORIGINAL_CLAIM_CAPABILITY] !== true ||
      !MINTED_ORIGINAL_CLAIM_PROOFS.has(claimProof)
    ) {
      throw new Error(
        "REG01_FORGED_ORIGINAL_CLAIM_PROOF: Original ('מקור') rendering requires an unforgeable DB-backed claim capability from claimAndRenderDocumentForChannel()"
      );
    }
  }

  const isAuthoritativeOriginal =
    inp.status === 'FINALIZED' &&
    claimProof !== null &&
    claimProof[DB_ORIGINAL_CLAIM_CAPABILITY] === true &&
    MINTED_ORIGINAL_CLAIM_PROOFS.has(claimProof) &&
    claimProof.claimedOriginal === true &&
    claimProof.labelHe === 'מקור' &&
    typeof claimProof.signatureId === 'string' &&
    claimProof.signatureId.trim().length > 0;

  const copyStatusBadge: 'מקור' | 'העתק' = isAuthoritativeOriginal ? 'מקור' : 'העתק';

  // REG-03 Gap #10: Derive 'מסמך ממוחשב' strictly from recorded deliveryMode when present
  // (DIGITAL_CERTIFIED / DIGITAL_SECURE ALWAYS emits 'מסמך ממוחשב', ignoring isElectronicDocument: false!)
  const isComputerized =
    inp.deliveryMode === 'DIGITAL_CERTIFIED' || inp.deliveryMode === 'DIGITAL_SECURE'
      ? true
      : inp.deliveryMode === 'PAPER_ORIGINAL_ONLY'
        ? false
        : Boolean(inp.isComputerizedDocument ?? inp.isElectronicDocument);
  const electronicDocLabel: 'מסמך ממוחשב' | null = isComputerized ? 'מסמך ממוחשב' : null;
  const mandatoryLegendHe = inp.mandatoryPrintLegendCode
    ? MANDATORY_PRINT_LEGENDS_HE[inp.mandatoryPrintLegendCode]
    : null;

  const displayDocNo = inp.docNo ?? '';
  const allocText = inp.allocationNumber9 ? `מספר הקצאה: ${inp.allocationNumber9}` : null;
  const dispatchText =
    inp.dispatchTimestamp && inp.dispatchTimestamp.trim()
      ? `שעת יציאת הטובין: ${inp.dispatchTimestamp.trim()}`
      : null;
  const totalText = `סה"כ לתשלום: ${formatAgorotAsIls(inp.totalIncVatAgorot)}`;
  const headingText = `${statutoryTitleHe} (${inp.docType}) מס' ${displayDocNo} — ${copyStatusBadge}`;
  const headerLine = `${inp.taxpayerName} (ע.מ./ח.פ. ${inp.taxpayerVatId}) | תאריך מסמך: ${inp.docDate} | תאריך הפקה: ${authoritativeGeneratedAtIso}`;
  const counterpartyParts: string[] = [];
  if (inp.customerName && inp.customerName.trim()) {
    counterpartyParts.push(`לכבוד: ${inp.customerName.trim()}`);
  }
  if (inp.customerVatId && inp.customerVatId.trim()) {
    counterpartyParts.push(`ח.פ./ע.מ. לקוח: ${inp.customerVatId.trim()}`);
  }
  const counterpartyLine = counterpartyParts.length > 0 ? counterpartyParts.join(' | ') : null;

  // Priority 1.5: Due date ("לתשלום עד: DD/MM/YY"), payment terms, and customer GL balance ("יתרה בהנה״ש")
  const formatShortIlDate = (iso: string): string => {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso.trim());
    if (!m) return iso;
    return `${m[3]}/${m[2]}/${m[1]!.slice(2)}`;
  };
  const docTypeTrimmed = inp.docType.trim();
  const isPaidInFullDoc = docTypeTrimmed === '400' || docTypeTrimmed === '320';
  const paymentTermsParts: string[] = [];
  if (isPaidInFullDoc) {
    paymentTermsParts.push('שולם');
  } else if (inp.dueDate) {
    paymentTermsParts.push(`לתשלום עד: ${formatShortIlDate(inp.dueDate)}`);
  }
  if (inp.paymentTermName) {
    paymentTermsParts.push(`תנאי תשלום: ${inp.paymentTermName}`);
  }
  if (inp.customerGlBalanceAgorot !== undefined && inp.customerGlBalanceAgorot !== null) {
    paymentTermsParts.push(`יתרה בהנה״ש: ${formatAgorotAsIls(inp.customerGlBalanceAgorot)}`);
  }
  const paymentTermsLine = paymentTermsParts.length > 0 ? paymentTermsParts.join(' | ') : null;

  const vatSummaryParts: string[] = [];
  if (inp.netAgorot !== undefined) {
    vatSummaryParts.push(`סה"כ לפני מע"מ: ${formatAgorotAsIls(inp.netAgorot)}`);
  }
  if (inp.vatAgorot !== undefined) {
    vatSummaryParts.push(`מע"מ: ${formatAgorotAsIls(inp.vatAgorot)}`);
  }
  vatSummaryParts.push(totalText);
  const vatSummaryLine = vatSummaryParts.join(' | ');

  const footerLine = `עמוד 1 מתוך 1 | ${STATUTORY_REPORT_END_MARKER}`;

  // Format itemized document lines (REG-02)
  const formattedLineRows: string[][] = (inp.lines ?? []).map((ln) => {
    const vatRateText =
      ln.vatRate !== undefined
        ? typeof ln.vatRate === 'number'
          ? `${ln.vatRate.toFixed(2)}%`
          : String(ln.vatRate)
        : ln.vatRateBps !== undefined
          ? `${(ln.vatRateBps / 100).toFixed(2)}%`
          : '';
    return [
      ln.description,
      String(ln.quantity),
      formatAgorotAsIls(ln.lineTotalExVatAgorot),
      vatRateText,
      formatAgorotAsIls(ln.lineVatAgorot),
    ];
  });

  // Format payment detail rows (REG-02)
  const formattedPaymentRows: string[][] = (inp.payments ?? []).map((pm) => {
    const details: string[] = [];
    if (pm.checkNoNorm) details.push(`שיק מס' ${pm.checkNoNorm}`);
    if (pm.cardLast4) details.push(`כרטיס המסתיים ב-${pm.cardLast4}`);
    return [
      formatPaymentMethodHe(pm.paymentMethod),
      formatAgorotAsIls(pm.amountAgorot),
      details.join(' | ') || '-',
    ];
  });

  const allocHtml = allocText ? `<p>${escapeHtml(allocText)}</p>` : '';
  const dispatchHtml = dispatchText ? `<p>${escapeHtml(dispatchText)}</p>` : '';
  const counterpartyHtml = counterpartyLine ? `<p>${escapeHtml(counterpartyLine)}</p>` : '';
  const paymentTermsHtml = paymentTermsLine ? `<p>${escapeHtml(paymentTermsLine)}</p>` : '';
  const legendHtml = mandatoryLegendHe
    ? `<p role="note"><strong>${escapeHtml(mandatoryLegendHe)}</strong></p>`
    : '';
  const elecHtml = electronicDocLabel ? `<p>${electronicDocLabel}</p>` : '';

  const linesHtml =
    formattedLineRows.length > 0
      ? `<table><thead><tr><th>תיאור</th><th>כמות</th><th>סכום לפני מע"מ</th><th>שיעור מע"מ</th><th>מע"מ</th></tr></thead><tbody>${formattedLineRows
          .map((r) => `<tr>${r.map((c) => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`)
          .join('')}</tbody></table>`
      : '';

  const paymentsHtml =
    formattedPaymentRows.length > 0
      ? `<table><thead><tr><th>אמצעי תשלום</th><th>סכום</th><th>פרטי תשלום</th></tr></thead><tbody>${formattedPaymentRows
          .map((r) => `<tr>${r.map((c) => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`)
          .join('')}</tbody></table>`
      : '';

  const renderedHtml = `<article lang="he-IL" dir="rtl" data-copy-status="${copyStatusBadge}">
  <h1>${escapeHtml(headingText)}</h1>
  ${elecHtml}
  <p>${escapeHtml(headerLine)}</p>
  ${counterpartyHtml}
  ${paymentTermsHtml}
  ${dispatchHtml}
  ${allocHtml}
  ${legendHtml}
  ${linesHtml}
  <p>${escapeHtml(vatSummaryLine)}</p>
  ${paymentsHtml}
  <footer>${STATUTORY_REPORT_END_MARKER}</footer>
</article>`;

  const pdfBlocks: PdfPageBlock[] = [
    {
      tag: 'Figure',
      altText: `חותמת סטטוס מסמך: ${copyStatusBadge}${electronicDocLabel ? ' — ' + electronicDocLabel : ''}`,
      text: `${copyStatusBadge}${electronicDocLabel ? ' | ' + electronicDocLabel : ''}`,
    },
    { tag: 'H1', text: headingText, fontSize: 14 },
  ];
  if (electronicDocLabel) {
    pdfBlocks.push({ tag: 'P', text: electronicDocLabel, fontSize: 12 });
  }
  pdfBlocks.push({ tag: 'P', text: headerLine, fontSize: 10 });
  if (counterpartyLine) {
    pdfBlocks.push({ tag: 'P', text: counterpartyLine, fontSize: 10 });
  }
  if (paymentTermsLine) {
    pdfBlocks.push({ tag: 'P', text: paymentTermsLine, fontSize: 10 });
  }
  if (dispatchText) {
    pdfBlocks.push({ tag: 'P', text: dispatchText, fontSize: 10 });
  }
  if (allocText) {
    pdfBlocks.push({ tag: 'P', text: allocText, fontSize: 10 });
  }
  if (mandatoryLegendHe) {
    pdfBlocks.push({ tag: 'P', text: mandatoryLegendHe, fontSize: 10 });
  }
  if (formattedLineRows.length > 0) {
    pdfBlocks.push({
      tag: 'Table',
      columns: ['תיאור', 'כמות', 'סכום לפני מע"מ', 'שיעור מע"מ', 'מע"מ'],
      rows: formattedLineRows,
    });
  }
  pdfBlocks.push({ tag: 'P', text: vatSummaryLine, fontSize: 10 });
  if (formattedPaymentRows.length > 0) {
    pdfBlocks.push({
      tag: 'Table',
      columns: ['אמצעי תשלום', 'סכום', 'פרטי תשלום'],
      rows: formattedPaymentRows,
    });
  }
  pdfBlocks.push({
    tag: 'Table',
    columns: ['סוג מסמך', 'מספר מסמך', 'מעמד עותק', 'סכום'],
    rows: [[`${statutoryTitleHe} (${inp.docType})`, displayDocNo, copyStatusBadge, totalText]],
  });
  pdfBlocks.push({ tag: 'P', text: footerLine, fontSize: 10 });

  const pdfBytes = buildTaggedPdfUaBinary({
    title: headingText,
    lang: 'he-IL',
    createdIso: authoritativeGeneratedAtIso,
    palette: pal,
    pages: [pdfBlocks],
  });
  const pdfUaVerification = verifyPdfUaStructure(pdfBytes);
  if (!pdfUaVerification.valid) {
    throw new Error(`REG22_PDF_UA_VERIFICATION_FAILED: ${pdfUaVerification.errors.join('; ')}`);
  }

  return {
    channel: inp.channel,
    displayDocNo,
    copyStatusBadge,
    watermarkText: null,
    electronicDocLabel,
    mandatoryLegendHe,
    renderedHtml,
    pdfBytes,
    pdfUaTagged: pdfUaVerification.valid,
    pdfUaVerification,
    claimProof: stripCapabilityFromClaimProof(claimProof),
  };
}

export interface ClaimAndRenderDocumentParams
  extends Partial<Omit<DocumentChannelRenderInput, 'claimProof' | 'authoritativeServerNowIso'>> {
  tenantId: string;
  documentId: string;
  actorUserId: string;
  channel: 'UI' | 'PDF' | 'API';
  deliveryMode?: 'PAPER_ORIGINAL_ONLY' | 'DIGITAL_CERTIFIED' | 'DIGITAL_SECURE';
  signingProfileId?: string | null;
  customerConsentId?: string | null;
  deliveredToEmail?: string | null;
  pdfSha256?: Buffer | null;
  pdfStorageUri?: string | null;
}

interface AuthoritativeDbDocumentRow {
  id: string;
  doc_type: string;
  status: 'DRAFT' | 'PENDING_SHAAM' | 'FINALIZED' | 'CANCELLED_BEFORE_ISSUE' | 'VOIDED_ORDER';
  doc_no: string | null;
  doc_date: string;
  due_date: string | null;
  payment_term_name: string | null;
  customer_gl_balance_agorot: string | null;
  dispatch_timestamp_il: string | null;
  snapshot_name: string | null;
  snapshot_vat_id: string | null;
  amount_after_discount_agorot: string;
  vat_amount_agorot: string;
  total_inc_vat_agorot: string;
  mandatory_print_legend_code: PrintLegendCode;
  taxpayer_name: string;
  taxpayer_vat_id: string;
  allocation_number_9: string | null;
  server_now: Date | string;
}

interface AuthoritativeDbDocumentLineRow {
  line_no: number;
  description: string;
  quantity_scaled4: string;
  line_total_ex_vat_agorot: string;
  vat_rate_bps_snapshot: number;
  line_vat_agorot: string;
}

interface AuthoritativeDbDocumentPaymentRow {
  payment_line_no: number;
  payment_method: string;
  amount_agorot: string;
  check_no_norm: string | null;
  card_last4: string | null;
}

async function loadAuthoritativeDocumentFromPg(
  client: ClientBase,
  tenantId: string,
  documentId: string
): Promise<{
  doc: AuthoritativeDbDocumentRow;
  lines: StatutoryDocumentLineItem[];
  payments: StatutoryDocumentPaymentItem[];
}> {
  const docRes = await client.query<AuthoritativeDbDocumentRow>(
    `SELECT d.id::text AS id,
            TRIM(d.doc_type)::text AS doc_type,
            d.status,
            d.doc_no,
            d.doc_date::text AS doc_date,
            d.due_date::text AS due_date,
            COALESCE(
              pt.term_name,
              CASE
                WHEN TRIM(d.doc_type) IN ('320', '400') THEN 'מזומן'
                WHEN d.due_date IS NOT NULL AND d.due_date = d.doc_date THEN 'מזומן'
                WHEN d.due_date IS NOT NULL THEN 'שוטף+' || (d.due_date - d.doc_date)::text
                ELSE NULL
              END
            ) AS payment_term_name,
            CASE
              WHEN cu.gl_account_id IS NOT NULL THEN (
                SELECT COALESCE(SUM(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0)::text
                  FROM ledger.journal_lines jl
                  JOIN ledger.journal_entries je
                    ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
                 WHERE jl.tenant_id = d.tenant_id
                   AND jl.account_id = cu.gl_account_id
                   AND je.status = 'POSTED'
              )
              ELSE NULL
            END AS customer_gl_balance_agorot,
            CASE
              WHEN d.dispatch_timestamp IS NOT NULL
              THEN to_char(d.dispatch_timestamp AT TIME ZONE 'Asia/Jerusalem', 'DD/MM/YYYY HH24:MI') || ' (Asia/Jerusalem)'
              ELSE NULL
            END AS dispatch_timestamp_il,
            d.snapshot_name,
            TRIM(d.snapshot_vat_id)::text AS snapshot_vat_id,
            d.amount_after_discount_agorot::text AS amount_after_discount_agorot,
            d.vat_amount_agorot::text AS vat_amount_agorot,
            d.total_inc_vat_agorot::text AS total_inc_vat_agorot,
            d.mandatory_print_legend_code,
            t.legal_name AS taxpayer_name,
            TRIM(t.vat_id)::text AS taxpayer_vat_id,
            (
              SELECT TRIM(sa.allocation_number_9)::text
                FROM ledger.shaam_allocations sa
               WHERE sa.tenant_id = d.tenant_id
                 AND sa.document_id = d.id
                 AND sa.status = 'APPROVED'
                 AND sa.allocation_number_9 IS NOT NULL
               ORDER BY sa.attempt_no DESC
               LIMIT 1
            ) AS allocation_number_9,
            now() AS server_now
       FROM ledger.documents d
       JOIN ledger.tenants t ON t.id = d.tenant_id
       LEFT JOIN ledger.customers cu ON cu.tenant_id = d.tenant_id AND cu.id = d.customer_id
       LEFT JOIN ledger.payment_terms pt ON pt.tenant_id = d.tenant_id AND pt.id = COALESCE(d.payment_term_id, cu.payment_term_id)
      WHERE d.tenant_id = $1
        AND d.id = $2
      LIMIT 1`,
    [tenantId, documentId]
  );

  const doc = docRes.rows[0];
  if (!doc) {
    throw new Error(
      `REG01_DOCUMENT_NOT_FOUND: Document '${documentId}' not found for tenant '${tenantId}'`
    );
  }

  const [linesRes, paymentsRes] = await Promise.all([
    client.query<AuthoritativeDbDocumentLineRow>(
      `SELECT line_no::int AS line_no,
              description,
              quantity_scaled4::text AS quantity_scaled4,
              line_total_ex_vat_agorot::text AS line_total_ex_vat_agorot,
              vat_rate_bps_snapshot::int AS vat_rate_bps_snapshot,
              line_vat_agorot::text AS line_vat_agorot
         FROM ledger.document_lines
        WHERE tenant_id = $1
          AND document_id = $2
        ORDER BY line_no ASC`,
      [tenantId, documentId]
    ),
    client.query<AuthoritativeDbDocumentPaymentRow>(
      `SELECT payment_line_no::int AS payment_line_no,
              TRIM(payment_method)::text AS payment_method,
              amount_agorot::text AS amount_agorot,
              check_no_norm,
              TRIM(card_last4)::text AS card_last4
         FROM ledger.document_payments
        WHERE tenant_id = $1
          AND document_id = $2
        ORDER BY payment_line_no ASC`,
      [tenantId, documentId]
    ),
  ]);

  const lines: StatutoryDocumentLineItem[] = linesRes.rows.map((r) => {
    const qtyNum = Number(r.quantity_scaled4) / 10000;
    const qtyFormatted = Number.isInteger(qtyNum) ? String(qtyNum) : qtyNum.toFixed(4).replace(/\.?0+$/, '');
    return {
      lineNo: r.line_no,
      description: r.description,
      quantity: qtyFormatted,
      lineTotalExVatAgorot: BigInt(r.line_total_ex_vat_agorot),
      vatRateBps: r.vat_rate_bps_snapshot,
      lineVatAgorot: BigInt(r.line_vat_agorot),
    };
  });

  const payments: StatutoryDocumentPaymentItem[] = paymentsRes.rows.map((p) => ({
    paymentLineNo: p.payment_line_no,
    paymentMethod: p.payment_method,
    amountAgorot: BigInt(p.amount_agorot),
    checkNoNorm: p.check_no_norm,
    cardLast4: p.card_last4,
  }));

  return { doc, lines, payments };
}

/**
 * REG-01 / REG-02 / REG-03 Authoritative PG Claim + Render Helper:
 *   1. Inspects authoritative DB status for `(tenantId, documentId)`.
 *   2. For non-DRAFT documents, atomically claims/reads original status inside PostgreSQL via
 *      `ledger.claim_or_read_document_original()` (first atomic DB claim returns `'מקור'`;
 *      every subsequent call returns `'העתק'`).
 *   3. Reloads the authoritative document, tenant, itemized lines, payment details, recorded
 *      `delivery_mode`, and DB `now()` strictly from PostgreSQL — ignoring caller-supplied
 *      `docType`, `docNo`, `taxpayerName`, `taxpayerVatId`, `docDate`, `totalIncVatAgorot`,
 *      or `isElectronicDocument: false`!
 */
export async function claimAndRenderDocumentForChannel(
  client: ClientBase,
  params: ClaimAndRenderDocumentParams
): Promise<RenderedDocumentLabelSet> {
  // Check authoritative status in PostgreSQL first (never trust caller params.status alone!)
  const preStatusRes = await client.query<{ status: AuthoritativeDbDocumentRow['status'] }>(
    `SELECT status FROM ledger.documents WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
    [params.tenantId, params.documentId]
  );
  const dbStatus = preStatusRes.rows[0]?.status;
  if (!dbStatus) {
    throw new Error(
      `REG01_DOCUMENT_NOT_FOUND: Document '${params.documentId}' not found for tenant '${params.tenantId}'`
    );
  }

  if (dbStatus === 'DRAFT' || dbStatus === 'PENDING_SHAAM') {
    const { doc, lines, payments } = await loadAuthoritativeDocumentFromPg(
      client,
      params.tenantId,
      params.documentId
    );
    return renderDocumentForChannel({
      status: doc.status,
      docType: doc.doc_type,
      docNo: doc.doc_no,
      draftUuid: doc.id,
      claimProof: null,
      mandatoryPrintLegendCode: doc.mandatory_print_legend_code,
      channel: params.channel,
      taxpayerName: doc.taxpayer_name,
      taxpayerVatId: doc.taxpayer_vat_id,
      docDate: doc.doc_date,
      dueDate: doc.due_date,
      paymentTermName: doc.payment_term_name,
      customerGlBalanceAgorot:
        doc.customer_gl_balance_agorot !== null ? BigInt(doc.customer_gl_balance_agorot) : null,
      totalIncVatAgorot: BigInt(doc.total_inc_vat_agorot),
      netAgorot: BigInt(doc.amount_after_discount_agorot),
      vatAgorot: BigInt(doc.vat_amount_agorot),
      customerName: doc.snapshot_name,
      customerVatId: doc.snapshot_vat_id,
      lines,
      payments,
      allocationNumber9: doc.allocation_number_9,
      dispatchTimestamp: doc.dispatch_timestamp_il,
      palette: params.palette,
      authoritativeServerNowIso: new Date(doc.server_now).toISOString(),
    });
  }

  const isComputerized = Boolean(params.isComputerizedDocument ?? params.isElectronicDocument);
  const requestedDeliveryMode: 'PAPER_ORIGINAL_ONLY' | 'DIGITAL_CERTIFIED' | 'DIGITAL_SECURE' =
    params.deliveryMode ?? (isComputerized ? 'DIGITAL_CERTIFIED' : 'PAPER_ORIGINAL_ONLY');

  // Inspect available overloads of ledger.claim_or_read_document_original in pg_proc (read-only, tx-safe)
  const overloadRes = await client.query<{ pronargs: number }>(
    `SELECT p.pronargs::int AS pronargs
       FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'ledger'
        AND p.proname = 'claim_or_read_document_original'`
  );
  const argCounts = new Set(overloadRes.rows.map((r) => Number(r.pronargs)));

  let claimProof: OriginalClaimProof;

  if (argCounts.has(8) || argCounts.has(4)) {
    // Hardened REG-01 PG function:
    //   claim_or_read_document_original(p_tenant_id, p_document_id, p_actor_id, p_delivery_mode,
    //                                   [p_signing_profile_id, p_customer_consent_id, p_pdf_sha256, p_pdf_storage_uri])
    //   RETURNS TABLE (claimed_original BOOLEAN, signature_id UUID, original_issued_at TIMESTAMPTZ, label_he TEXT, ...)
    const hasExtra =
      argCounts.has(8) &&
      (params.signingProfileId || params.customerConsentId || params.pdfSha256 || params.pdfStorageUri);

    const claimRes = hasExtra
      ? await client.query<{
          claimed_original?: boolean;
          signature_id?: string | null;
          original_issued_at?: string | Date | null;
          label_he?: string | null;
          claim_mac_hex?: string | null;
        }>(`SELECT * FROM ledger.claim_or_read_document_original($1, $2, $3, $4, $5, $6, $7, $8)`, [
          params.tenantId,
          params.documentId,
          params.actorUserId,
          requestedDeliveryMode,
          params.signingProfileId ?? null,
          params.customerConsentId ?? null,
          params.pdfSha256 ?? null,
          params.pdfStorageUri ?? null,
        ])
      : await client.query<{
          claimed_original?: boolean;
          signature_id?: string | null;
          original_issued_at?: string | Date | null;
          label_he?: string | null;
          claim_mac_hex?: string | null;
        }>(`SELECT * FROM ledger.claim_or_read_document_original($1, $2, $3, $4)`, [
          params.tenantId,
          params.documentId,
          params.actorUserId,
          requestedDeliveryMode,
        ]);

    const row = claimRes.rows[0];
    const claimedOriginal = Boolean(row?.claimed_original);
    const sigId = String(row?.signature_id ?? '');
    const issuedAtIso = row?.original_issued_at
      ? new Date(row.original_issued_at).toISOString()
      : new Date().toISOString();
    const rawMac = row?.claim_mac_hex;
    if (claimedOriginal && row && Object.prototype.hasOwnProperty.call(row, 'claim_mac_hex')) {
      if (typeof rawMac !== 'string' || !/^[0-9a-fA-F]{64}$/.test(rawMac)) {
        throw new Error(
          'REG01_INVALID_DB_CLAIM_MAC: PostgreSQL returned malformed claim_mac_hex for original claim'
        );
      }
    }
    const labelHe: 'מקור' | 'העתק' =
      claimedOriginal && row?.label_he === 'מקור' && sigId.length > 0 ? 'מקור' : 'העתק';
    const authorizedOriginal = claimedOriginal && labelHe === 'מקור';

    claimProof = mintSealedOriginalClaimProof(
      {
        claimedOriginal: authorizedOriginal,
        signatureId: sigId,
        originalIssuedAtIso: issuedAtIso,
        labelHe,
        ...(typeof rawMac === 'string' && rawMac.length > 0 ? { claimMacHex: rawMac } : {}),
      },
      authorizedOriginal
    );
  } else {
    // Legacy 7-arg Ring 2 signature fallback (pre-0011 hardening)
    const existingRes = await client.query<{
      id: string;
      original_issued_at: Date | string | null;
    }>(
      `SELECT id, original_issued_at
         FROM ledger.document_signatures
        WHERE tenant_id = $1 AND document_id = $2
        LIMIT 1`,
      [params.tenantId, params.documentId]
    );

    if (existingRes.rows.length > 0) {
      const existing = existingRes.rows[0]!;
      claimProof = mintSealedOriginalClaimProof(
        {
          claimedOriginal: false,
          signatureId: existing.id,
          originalIssuedAtIso: existing.original_issued_at
            ? new Date(existing.original_issued_at).toISOString()
            : new Date().toISOString(),
          labelHe: 'העתק',
        },
        false
      );
    } else {
      const claimRes = await client.query<{ signature_id: string }>(
        `SELECT ledger.claim_document_original($1, $2, $3, $4, $5, $6, $7) AS signature_id`,
        [
          params.tenantId,
          params.documentId,
          requestedDeliveryMode,
          params.signingProfileId ?? null,
          params.customerConsentId ?? null,
          params.deliveredToEmail ?? null,
          params.actorUserId,
        ]
      );
      const sigId = claimRes.rows[0]?.signature_id ?? '';
      const tsRes = await client.query<{ original_issued_at: Date | string | null }>(
        `SELECT original_issued_at FROM ledger.document_signatures WHERE tenant_id = $1 AND id = $2`,
        [params.tenantId, sigId]
      );
      const issuedAtIso = tsRes.rows[0]?.original_issued_at
        ? new Date(tsRes.rows[0].original_issued_at).toISOString()
        : new Date().toISOString();

      const authorizedOriginal = sigId.length > 0;
      claimProof = mintSealedOriginalClaimProof(
        {
          claimedOriginal: authorizedOriginal,
          signatureId: sigId,
          originalIssuedAtIso: issuedAtIso,
          labelHe: authorizedOriginal ? 'מקור' : 'העתק',
        },
        authorizedOriginal
      );
    }
  }

  // REG-01 Gap #2 & REG-02 Gap #5 & REG-03 Gap #10:
  // Load authoritative document, tenant, lines, payments, and recorded delivery_mode strictly from PG!
  const [{ doc, lines, payments }, sigMetaRes] = await Promise.all([
    loadAuthoritativeDocumentFromPg(client, params.tenantId, params.documentId),
    client.query<{ delivery_mode: 'PAPER_ORIGINAL_ONLY' | 'DIGITAL_CERTIFIED' | 'DIGITAL_SECURE' }>(
      `SELECT delivery_mode
         FROM ledger.document_signatures
        WHERE tenant_id = $1
          AND document_id = $2
        LIMIT 1`,
      [params.tenantId, params.documentId]
    ),
  ]);

  const recordedDeliveryMode = sigMetaRes.rows[0]?.delivery_mode ?? requestedDeliveryMode;

  return renderDocumentForChannel({
    status: doc.status,
    docType: doc.doc_type,
    docNo: doc.doc_no,
    draftUuid: doc.id,
    claimProof,
    deliveryMode: recordedDeliveryMode,
    mandatoryPrintLegendCode: doc.mandatory_print_legend_code,
    channel: params.channel,
    taxpayerName: doc.taxpayer_name,
    taxpayerVatId: doc.taxpayer_vat_id,
    docDate: doc.doc_date,
    dueDate: doc.due_date,
    paymentTermName: doc.payment_term_name,
    customerGlBalanceAgorot:
      doc.customer_gl_balance_agorot !== null ? BigInt(doc.customer_gl_balance_agorot) : null,
    totalIncVatAgorot: BigInt(doc.total_inc_vat_agorot),
    netAgorot: BigInt(doc.amount_after_discount_agorot),
    vatAgorot: BigInt(doc.vat_amount_agorot),
    customerName: doc.snapshot_name,
    customerVatId: doc.snapshot_vat_id,
    lines,
    payments,
    allocationNumber9: doc.allocation_number_9,
    dispatchTimestamp: doc.dispatch_timestamp_il,
    palette: params.palette,
    authoritativeServerNowIso: new Date(doc.server_now).toISOString(),
  });
}

// ----------------------------------------------------------------------------
// Sequence Integrity Report Exporter (REG-01 Annex E(a)(5))
// ----------------------------------------------------------------------------

export interface SequenceIntegrityRow {
  sequence_kind: string;
  series_label: string;
  expected_count: string | number;
  actual_count: string | number;
  gap_count: string | number;
  duplicate_count: string | number;
  min_number: string | number | null;
  max_number: string | number | null;
  status: string;
  sample_anomalies?: Array<string | number> | null;
}

/** REG-01 Annex E(a)(5): Exports sequence integrity audit results as CSV + tagged PDF/UA-1 report. */
export function exportSequenceIntegrityReport(
  meta: Omit<StatutoryReportMetadata, 'outputNature'>,
  rows: SequenceIntegrityRow[]
): { csv: string; report: RenderedStatutoryReport; hasAnomalies: boolean } {
  const columns = ['סוג רצף', 'סדרה', 'צפוי', 'בפועל', 'פערים', 'כפילויות', 'מינימום', 'מקסימום', 'סטטוס', 'מספרים חסרים (דגימה)'];
  const matrix = rows.map((r) => [
    r.sequence_kind,
    r.series_label,
    String(r.expected_count),
    String(r.actual_count),
    String(r.gap_count),
    String(r.duplicate_count),
    String(r.min_number ?? ''),
    String(r.max_number ?? ''),
    r.status,
    Array.isArray(r.sample_anomalies) && r.sample_anomalies.length > 0 ? r.sample_anomalies.map(String).join(';') : '',
  ]);
  const csv = [columns.join(','), ...matrix.map((m) => m.join(',')), STATUTORY_REPORT_END_MARKER].join('\r\n');
  const report = renderStatutoryReport(
    { ...meta, outputNature: 'דוח בדיקת רצף מסמכים ורשומות (נספח ה(א)(5))' },
    columns,
    matrix
  );
  const hasAnomalies = rows.some((r) => r.status === 'ANOMALY_DETECTED');
  return { csv, report, hasAnomalies };
}

// ----------------------------------------------------------------------------
// Non-Statutory Quotation PDF/UA-1 Renderer (WP-03, C-25(b))
// ----------------------------------------------------------------------------

export const QUOTATION_TITLE_HE = 'הצעת מחיר';
export const QUOTATION_NON_STATUTORY_NOTICE_HE =
  'מסמך זה הינו הצעת מחיר לא-סטטוטורית ואינו מהווה חשבונית מס או דרישת תשלום';

export interface QuotationLineRenderInput {
  lineNo: number;
  description: string;
  extendedNotes?: string | null;
  transUomDesc?: string;
  quantityScaled4: bigint | number;
  unitPriceExVatTxMicros: bigint | number;
  lineDiscountTxMinor?: bigint | number;
  lineTotalExVatTxMinor: bigint | number;
  vatRateBps: number;
}

export interface QuotationPdfRenderInput {
  quoteNo: string;
  status: string;
  validUntil: string;
  currencyCode: string;
  taxpayerName: string;
  taxpayerVatId: string;
  customerName: string;
  customerVatId?: string | null;
  subtotalExVatTxMinor: bigint | number;
  discountTxMinor: bigint | number;
  vatEstimateTxMinor: bigint | number;
  totalIncVatTxMinor: bigint | number;
  notes?: string | null;
  lines: QuotationLineRenderInput[];
  createdAtIso?: string;
  palette?: Partial<WcagColorPalette>;
}

export interface RenderedQuotationPdf {
  titleHe: string;
  quoteNo: string;
  validUntil: string;
  nonStatutoryNoticeHe: string;
  pdfBytes: Buffer;
  pdfUaTagged: boolean;
  pdfUaVerification: PdfUaVerificationResult;
}

function formatMinorWithCurrency(minor: bigint | number, currencyCode: string): string {
  const n = typeof minor === 'bigint' ? Number(minor) : minor;
  const code = currencyCode.trim().toUpperCase();
  if (code === 'ILS') return `${(n / 100).toFixed(2)} ₪`;
  return `${(n / 100).toFixed(2)} ${code}`;
}

function formatScaled4Quantity(qtyScaled4: bigint | number): string {
  const n = typeof qtyScaled4 === 'bigint' ? Number(qtyScaled4) : qtyScaled4;
  return (n / 10000).toFixed(4).replace(/\.?0+$/, '');
}

/**
 * Renders a non-statutory quotation (`הצעת מחיר`) into a real tagged %PDF-1.7 (PDF/UA-1)
 * document with quote number, valid-until date, customer details, lines, totals, and
 * explicit non-statutory notice.
 */
export function renderQuotationPdf(inp: QuotationPdfRenderInput): RenderedQuotationPdf {
  const palValidation = validateWcagPalette(inp.palette);
  if (!palValidation.valid) {
    const failed = palValidation.failures
      .map((f) => `${f.role} (${f.displayRatio}:1 < ${f.minRequired}:1)`)
      .join(', ');
    throw new Error(`REG22_WCAG_CONTRAST_FAILURE: ${failed}`);
  }
  const pal = palValidation.palette;
  const createdIso = inp.createdAtIso ?? new Date().toISOString();
  const titleHe = QUOTATION_TITLE_HE;
  const headingText = `${titleHe} מס' ${inp.quoteNo}`;
  const headerLine = `${inp.taxpayerName} (ע.מ./ח.פ. ${inp.taxpayerVatId}) | בתוקף עד: ${inp.validUntil} | סטטוס: ${inp.status}`;
  const customerParts = [`לכבוד: ${inp.customerName}`];
  if (inp.customerVatId && inp.customerVatId.trim()) {
    customerParts.push(`ח.פ./ע.מ. לקוח: ${inp.customerVatId.trim()}`);
  }
  const customerLine = customerParts.join(' | ');

  const formattedRows: string[][] = inp.lines.map((ln) => [
    ln.extendedNotes ? `${ln.description} — ${ln.extendedNotes}` : ln.description,
    `${formatScaled4Quantity(ln.quantityScaled4)} ${ln.transUomDesc ?? 'יחידה'}`,
    formatMinorWithCurrency(ln.lineTotalExVatTxMinor, inp.currencyCode),
    `${(ln.vatRateBps / 100).toFixed(2)}%`,
  ]);

  const summaryParts = [
    `סה"כ לפני מע"מ: ${formatMinorWithCurrency(inp.subtotalExVatTxMinor, inp.currencyCode)}`,
  ];
  if (BigInt(inp.discountTxMinor) > 0n) {
    summaryParts.push(`הנחה: ${formatMinorWithCurrency(inp.discountTxMinor, inp.currencyCode)}`);
  }
  summaryParts.push(
    `אומדן מע"מ: ${formatMinorWithCurrency(inp.vatEstimateTxMinor, inp.currencyCode)}`,
    `סה"כ כולל מע"מ: ${formatMinorWithCurrency(inp.totalIncVatTxMinor, inp.currencyCode)}`
  );
  const summaryLine = summaryParts.join(' | ');

  const pdfBlocks: PdfPageBlock[] = [
    {
      tag: 'Figure',
      altText: `${titleHe} — ${inp.quoteNo}`,
      text: `${titleHe} | ${inp.quoteNo}`,
    },
    { tag: 'H1', text: headingText, fontSize: 14 },
    { tag: 'P', text: headerLine, fontSize: 10 },
    { tag: 'P', text: customerLine, fontSize: 10 },
    { tag: 'P', text: QUOTATION_NON_STATUTORY_NOTICE_HE, fontSize: 10 },
  ];

  if (formattedRows.length > 0) {
    pdfBlocks.push({
      tag: 'Table',
      columns: ['תיאור', 'כמות', 'סכום לפני מע"מ', 'שיעור מע"מ'],
      rows: formattedRows,
    });
  }

  pdfBlocks.push({ tag: 'P', text: summaryLine, fontSize: 10 });
  if (inp.notes && inp.notes.trim()) {
    pdfBlocks.push({ tag: 'P', text: `הערות: ${inp.notes.trim()}`, fontSize: 10 });
  }
  pdfBlocks.push({ tag: 'P', text: `עמוד 1 מתוך 1 | ${STATUTORY_REPORT_END_MARKER}`, fontSize: 10 });

  const pdfBytes = buildTaggedPdfUaBinary({
    title: headingText,
    lang: 'he-IL',
    createdIso,
    palette: pal,
    pages: [pdfBlocks],
  });

  const pdfUaVerification = verifyPdfUaStructure(pdfBytes);
  if (!pdfUaVerification.valid) {
    throw new Error(`REG22_PDF_UA_VERIFICATION_FAILED: ${pdfUaVerification.errors.join('; ')}`);
  }

  return {
    titleHe,
    quoteNo: inp.quoteNo,
    validUntil: inp.validUntil,
    nonStatutoryNoticeHe: QUOTATION_NON_STATUTORY_NOTICE_HE,
    pdfBytes,
    pdfUaTagged: pdfUaVerification.valid,
    pdfUaVerification,
  };
}
