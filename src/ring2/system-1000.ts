import type { Client } from 'pg';
import { CRLF, fmtAlpha, fmtNum, getJerusalemNowParts, isValidIlId } from '../ring1/encoding.js';

// ============================================================================
// System 1000 Supplier Withholding Cert Exchange (REG-12)
//   - Exports official ITA System 1000 input batch files chunked strictly to
//     <= 1,000 suppliers/file (total cap 3,000 suppliers):
//       A header: 10B + CRLF ('A' + 9-digit payer deductions file)
//       B detail: 43B + CRLF ('B' + A(15) supplierCode + N(9) taxFile + N(9) vatFile + N(9) entityId)
//       Z footer: 14B + CRLF ('Z' + 9-digit payer deductions file + N(4) recordCount)
//   - Parses BOTH official 175-byte ITA System 1000 B return files (with 18B A / 22B Z)
//     AND compact 32-byte test return fixtures using exact ITA rate-code semantics:
//       '99'     -> EXEMPT_99 (0% withholding!)
//       '00'     -> NO_CERT_00 (30% default, 35% for section 6 rent)
//       '01'..'98' -> REDUCED_RATE (exact numeric %)
//   - Persists parsed return rows into ledger.supplier_withholding_certs with real expiry check!
// ============================================================================

export const SYSTEM_1000_MAX_RECORDS_PER_FILE = 1000;
export const SYSTEM_1000_MAX_TOTAL_SUPPLIERS = 3000;

export type System1000CertStatus = 'EXEMPT_99' | 'REDUCED_RATE' | 'NO_CERT_00' | 'EXPIRED';

export interface System1000QuerySupplier {
  supplierVatId: string; // 9 digits
  sectionNo?: 1 | 2 | 3 | 4 | 5 | 6;
  supplierCode?: string; // up to 15 chars (A(15))
  incomeTaxFileNo?: string; // 9 digits (defaults to supplierVatId)
  entityId?: string; // 9 digits (defaults to supplierVatId)
}

export interface System1000ExportBatch {
  batchIndex: number;
  totalBatches: number;
  recordCount: number;
  fileName: string;
  fileBuffer: Buffer;
}

export interface System1000ReturnRow {
  supplierVatId: string;
  sectionNo: number;
  whtRatePct: number;
  rawRateCode?: string;
  certStatus?: System1000CertStatus;
  whtValidFrom?: string | null; // YYYY-MM-DD
  whtValidUntil: string | null; // YYYY-MM-DD
  hasBookkeepingCert: boolean;
  bookkeepingValidFrom?: string | null; // YYYY-MM-DD
  bookkeepingValidUntil: string | null; // YYYY-MM-DD
  statusCode: string;
}

/**
 * Decodes an official ITA System 1000 2-digit withholding rate code:
 *   - '99'       => EXEMPT_99 (0% withholding — full exemption!)
 *   - '00'       => NO_CERT_00 (no certificate / no data — statutory default 30%, 35% for section 6 rent)
 *   - '01'..'98' => REDUCED_RATE (exact integer withholding percentage)
 */
export function decodeSystem1000RateCode(
  rawCode: string,
  sectionNo = 1
): { certStatus: 'EXEMPT_99' | 'REDUCED_RATE' | 'NO_CERT_00'; whtRatePct: number; rawRateCode: string } {
  const defaultNoCertRate = sectionNo === 6 ? 35 : 30;
  const trimmed = rawCode.trim();
  if (!/^\d{1,2}$/.test(trimmed)) {
    return { certStatus: 'NO_CERT_00', whtRatePct: defaultNoCertRate, rawRateCode: '00' };
  }
  const code = trimmed.padStart(2, '0');
  if (code === '99') {
    return { certStatus: 'EXEMPT_99', whtRatePct: 0, rawRateCode: '99' };
  }
  if (code === '00') {
    return { certStatus: 'NO_CERT_00', whtRatePct: defaultNoCertRate, rawRateCode: '00' };
  }
  const pct = Number(code);
  return { certStatus: 'REDUCED_RATE', whtRatePct: pct, rawRateCode: code };
}

/**
 * Exports official ITA System 1000 batch query files automatically chunked at 1,000 suppliers/file:
 *   - A opening record: 10 bytes + CRLF ('A' + 9-digit payer deductions file)
 *   - B detail record:  43 bytes + CRLF ('B' + A(15) supplierCode + N(9) taxFile + N(9) vatFile + N(9) entityId)
 *   - Z closing record: 14 bytes + CRLF ('Z' + 9-digit payer deductions file + N(4) recordCount)
 */
export function exportSystem1000Batches(
  payerDeductionsFileNo: string,
  suppliers: System1000QuerySupplier[]
): System1000ExportBatch[] {
  if (typeof payerDeductionsFileNo !== 'string') {
    throw new Error(
      'SYSTEM1000_INVALID_PAYER_DEDUCTIONS_FILE_NO: payer deductions file number is required'
    );
  }
  const payer9 = payerDeductionsFileNo.trim();
  if (!payer9 || !/^9[0-9]{8}$/.test(payer9) || !isValidIlId(payer9)) {
    throw new Error(
      `SYSTEM1000_INVALID_PAYER_DEDUCTIONS_FILE_NO: invalid payer deductions file number '${payerDeductionsFileNo}' (expected valid 9-digit Israeli deductions file starting with '9' passing Mod-10 check digit)`
    );
  }
  if (suppliers.length === 0) {
    throw new Error('SYSTEM1000_EMPTY_SUPPLIER_LIST');
  }
  if (suppliers.length > SYSTEM_1000_MAX_TOTAL_SUPPLIERS) {
    throw new Error(
      `SYSTEM_1000_MAX_3000_SUPPLIERS_EXCEEDED: received ${suppliers.length} suppliers, ITA System 1000 total cap is ${SYSTEM_1000_MAX_TOTAL_SUPPLIERS}`
    );
  }

  for (const s of suppliers) {
    if (typeof s.supplierVatId !== 'string' || !isValidIlId(s.supplierVatId)) {
      throw new Error(`SYSTEM1000_INVALID_SUPPLIER_ID: '${s.supplierVatId}'`);
    }
  }

  const totalBatches = Math.ceil(suppliers.length / SYSTEM_1000_MAX_RECORDS_PER_FILE);
  const batches: System1000ExportBatch[] = [];

  for (let b = 0; b < totalBatches; b++) {
    const slice = suppliers.slice(
      b * SYSTEM_1000_MAX_RECORDS_PER_FILE,
      (b + 1) * SYSTEM_1000_MAX_RECORDS_PER_FILE
    );
    const aHeader = Buffer.concat([Buffer.from('A', 'ascii'), fmtNum(payer9, 9), CRLF]); // 10B + CRLF
    const bLines = slice.map((s) => {
      const taxFile = s.incomeTaxFileNo ?? s.supplierVatId;
      const entityId = s.entityId ?? s.supplierVatId;
      const bRec = Buffer.concat([
        Buffer.from('B', 'ascii'),                  // pos 1      (1B)
        fmtAlpha(s.supplierCode ?? s.supplierVatId, 15), // pos 2-16  (15B)
        fmtNum(taxFile, 9),                         // pos 17-25  (9B)
        fmtNum(s.supplierVatId, 9),                 // pos 26-34  (9B)
        fmtNum(entityId, 9),                        // pos 35-43  (9B)
      ]);
      if (bRec.length !== 43) {
        throw new Error(`SYSTEM1000_INVALID_B_RECORD_LEN: got ${bRec.length}, expected 43`);
      }
      return Buffer.concat([bRec, CRLF]);
    });
    const zFooter = Buffer.concat([
      Buffer.from('Z', 'ascii'),                    // pos 1      (1B)
      fmtNum(payer9, 9),                            // pos 2-10   (9B)
      fmtNum(slice.length, 4),                      // pos 11-14  (4B)
      CRLF,
    ]); // 14B + CRLF

    batches.push({
      batchIndex: b + 1,
      totalBatches,
      recordCount: slice.length,
      fileName: `SYS1000_${payer9}_B${String(b + 1).padStart(2, '0')}.TXT`,
      fileBuffer: Buffer.concat([aHeader, ...bLines, zFooter]),
    });
  }

  return batches;
}

function yyyymmddToIso(s: string): string | null {
  if (!/^\d{8}$/.test(s) || s === '00000000') return null;
  return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
}

function pickNonZero9(...candidates: string[]): string {
  for (const c of candidates) {
    const d = c.replace(/\D/g, '');
    if (d.length === 9 && !/^0+$/.test(d)) return d;
  }
  return (candidates[0] ?? '000000000').replace(/\D/g, '').padStart(9, '0');
}

/**
 * Parses System 1000 return files in BOTH formats:
 *   1. Official ITA 175-byte format (18B 'A' header + 175B 'B' detail rows + 22B 'Z' trailer),
 *      emitting all 6 sections per supplier (sections 1-5 at cols 76-85, section 6 at cols 150-151)
 *   2. Compact 32-byte test fixture lines:
 *      pos 1-9:   supplierVatId (9)
 *      pos 10:    sectionNo (1)
 *      pos 11-12: official ITA rate code ('99'=EXEMPT_99 -> 0%, '00'=NO_CERT_00 -> 30%/35%, '01'..'98'=rate%)
 *      pos 13-20: whtValidUntil YYYYMMDD (8)
 *      pos 21:    hasBookkeepingCert ('1'|'0')
 *      pos 22-29: bookkeepingValidUntil YYYYMMDD (8)
 *      pos 30-32: statusCode (3, e.g. '000' OK)
 */
export function parseSystem1000ReturnFile(buf: Buffer): System1000ReturnRow[] {
  const text = buf.toString('latin1');
  const rawLines = text.split(/\r?\n/).filter((l) => l.length > 0);
  const rows: System1000ReturnRow[] = [];

  for (const line of rawLines) {
    // Skip official ITA return header (18B 'A') and trailer (22B 'Z')
    if (line[0] === 'A' && line.length === 18) continue;
    if (line[0] === 'Z' && line.length === 22) continue;

    // Official ITA 175-byte 'B' return record (post-01.01.2023 reform)
    if (line[0] === 'B' && line.length >= 175) {
      const inputVat = line.slice(25, 34);
      const locatedTax = line.slice(34, 43);
      const locatedVat = line.slice(43, 52);
      const locatedEntity = line.slice(140, 149);
      const supplierVatId = pickNonZero9(locatedVat, locatedEntity, inputVat, locatedTax);

      const hasBookkeepingCert = line.slice(74, 75) === '1';
      const whtValidFrom = yyyymmddToIso(line.slice(85, 93));
      const whtValidUntil = yyyymmddToIso(line.slice(93, 101));
      const bookkeepingValidFrom = yyyymmddToIso(line.slice(151, 159));
      const bookkeepingValidUntil = yyyymmddToIso(line.slice(159, 167));

      const sectionCodes: Array<[number, string]> = [
        [1, line.slice(75, 77)],
        [2, line.slice(77, 79)],
        [3, line.slice(79, 81)],
        [4, line.slice(81, 83)],
        [5, line.slice(83, 85)],
        [6, line.slice(149, 151)],
      ];

      for (const [sectionNo, rawCode] of sectionCodes) {
        const decoded = decodeSystem1000RateCode(rawCode, sectionNo);
        rows.push({
          supplierVatId,
          sectionNo,
          whtRatePct: decoded.whtRatePct,
          rawRateCode: decoded.rawRateCode,
          certStatus: decoded.certStatus,
          whtValidFrom,
          whtValidUntil,
          hasBookkeepingCert,
          bookkeepingValidFrom,
          bookkeepingValidUntil,
          statusCode: '000',
        });
      }
      continue;
    }

    // Compact 32-byte fixture line with official ITA 99=EXEMPT_99 / 00=NO_CERT_00 semantics
    if (line.length < 32) {
      throw new Error(`SYSTEM1000_MALFORMED_RETURN_LINE: length ${line.length} < 32`);
    }
    const sectionNo = Number(line.slice(9, 10));
    const rawCode = line.slice(10, 12);
    const decoded = decodeSystem1000RateCode(rawCode, sectionNo);
    rows.push({
      supplierVatId: line.slice(0, 9),
      sectionNo,
      whtRatePct: decoded.whtRatePct,
      rawRateCode: decoded.rawRateCode,
      certStatus: decoded.certStatus,
      whtValidUntil: yyyymmddToIso(line.slice(12, 20)),
      hasBookkeepingCert: line.slice(20, 21) === '1',
      bookkeepingValidUntil: yyyymmddToIso(line.slice(21, 29)),
      statusCode: line.slice(29, 32),
    });
  }

  return rows;
}

export interface System1000SyncResult {
  matched: number;
  upserted: number;
  unmatchedVatIds: string[];
}

function addOneDayIso(isoDate: string): string {
  const [y, m, d] = isoDate.split('-').map(Number);
  const next = new Date(Date.UTC(y!, m! - 1, d! + 1));
  return next.toISOString().slice(0, 10);
}

/**
 * Persists parsed System 1000 return rows into `ledger.supplier_withholding_certs`.
 * Matches suppliers by 9-digit `vat_id` within `tenantId`, derives valid cert_status &
 * non-overlapping validity ranges (respecting immutable certs referenced by
 * `withholding_tax_ledger`), checks expiry against `asOfDate`, and upserts cleanly.
 */
export async function syncSystem1000ReturnToDb(
  client: Client,
  tenantId: string,
  returnRows: ReadonlyArray<System1000ReturnRow>,
  _actorId?: string,
  opts?: { effectiveFrom?: string; asOfDate?: string; fileSha256?: Buffer }
): Promise<System1000SyncResult> {
  if (opts?.fileSha256 && opts.fileSha256.length !== 32) {
    throw new Error(`SYSTEM1000_INVALID_SHA256: expected 32 bytes, got ${opts.fileSha256.length}`);
  }

  let matched = 0;
  let upserted = 0;
  const unmatchedVatIds: string[] = [];
  // BH-115: today is the Israeli calendar date (Asia/Jerusalem), not the UTC date
  const ymd = getJerusalemNowParts(new Date()).yyyymmdd;
  const todayIso = `${ymd.slice(0, 4)}-${ymd.slice(4, 6)}-${ymd.slice(6, 8)}`;
  const asOfDate = opts?.asOfDate ?? todayIso;
  const currentYear = asOfDate.slice(0, 4);

  for (const row of returnRows) {
    const vat9 = row.supplierVatId.replace(/\D/g, '').padStart(9, '0');
    const supRes = await client.query<{ id: string }>(
      `SELECT id FROM ledger.suppliers
        WHERE tenant_id = $1 AND vat_id = $2
        LIMIT 1`,
      [tenantId, vat9]
    );
    if (supRes.rows.length === 0) {
      unmatchedVatIds.push(vat9);
      continue;
    }
    matched += 1;
    const supplierId = supRes.rows[0]!.id;

    const sectionNo = row.sectionNo >= 1 && row.sectionNo <= 6 ? row.sectionNo : 1;
    const defaultNoCertRate = sectionNo === 6 ? 35 : 30;
    const validTo = row.whtValidUntil ?? `${currentYear}-12-31`;
    let validFrom = row.whtValidFrom ?? opts?.effectiveFrom ?? `${validTo.slice(0, 4)}-01-01`;
    if (validFrom > validTo) {
      validFrom = validTo;
    }

    let certStatus: System1000CertStatus;
    let ratePct = Math.max(0, Math.min(100, Math.round(row.whtRatePct)));

    if (!row.whtValidUntil || row.statusCode !== '000') {
      certStatus = 'NO_CERT_00';
      if (ratePct < defaultNoCertRate) ratePct = defaultNoCertRate;
    } else if (row.whtValidUntil < asOfDate) {
      // Compare against asOfDate (NOT clamped validFrom!) so expired certs ALWAYS import as EXPIRED!
      certStatus = 'EXPIRED';
      if (ratePct < defaultNoCertRate) ratePct = defaultNoCertRate;
    } else if (row.rawRateCode === '99' || row.certStatus === 'EXEMPT_99' || ratePct === 99) {
      certStatus = 'EXEMPT_99';
      ratePct = 0;
    } else if (row.rawRateCode === '00' || row.certStatus === 'NO_CERT_00' || ratePct === 0) {
      certStatus = 'NO_CERT_00';
      ratePct = defaultNoCertRate;
    } else if (ratePct >= 1 && ratePct <= 98) {
      certStatus = 'REDUCED_RATE';
    } else {
      certStatus = 'NO_CERT_00';
      if (ratePct < defaultNoCertRate) ratePct = defaultNoCertRate;
    }

    const bkValidTo = row.hasBookkeepingCert ? row.bookkeepingValidUntil : null;
    let bkValidFrom = row.hasBookkeepingCert
      ? (row.bookkeepingValidFrom ?? (bkValidTo ? `${bkValidTo.slice(0, 4)}-01-01` : null))
      : null;
    if (bkValidFrom && bkValidTo && bkValidFrom > bkValidTo) {
      bkValidFrom = bkValidTo;
    }

    // Inspect overlapping certs for (tenant, supplier, section) to preserve GiST non-overlap!
    const overlapRes = await client.query<{
      id: string;
      wht_valid_from: string;
      wht_valid_to: string;
      is_locked: boolean;
    }>(
      `SELECT c.id,
              c.wht_valid_from::text AS wht_valid_from,
              c.wht_valid_to::text   AS wht_valid_to,
              EXISTS (
                SELECT 1 FROM ledger.withholding_tax_ledger w
                 WHERE w.tenant_id = c.tenant_id AND w.cert_id_snapshot = c.id
              ) AS is_locked
         FROM ledger.supplier_withholding_certs c
        WHERE c.tenant_id = $1
          AND c.supplier_id = $2
          AND c.system1000_section_no = $3
          AND daterange(c.wht_valid_from, c.wht_valid_to, '[]') && daterange($4::date, $5::date, '[]')
        ORDER BY c.wht_valid_from`,
      [tenantId, supplierId, sectionNo, validFrom, validTo]
    );

    const lockedOverlaps = overlapRes.rows.filter((o) => o.is_locked);
    const mutableOverlaps = overlapRes.rows.filter((o) => !o.is_locked);

    if (lockedOverlaps.length > 0) {
      // Cannot mutate locked certs referenced by withholding_tax_ledger: advance validFrom past the latest locked cert.
      const maxLockedTo = lockedOverlaps.reduce(
        (acc, o) => (o.wht_valid_to > acc ? o.wht_valid_to : acc),
        lockedOverlaps[0]!.wht_valid_to
      );
      const nextStart = addOneDayIso(maxLockedTo);
      if (nextStart > validTo) {
        // Entire window is already covered by immutable referenced certificate(s).
        continue;
      }
      validFrom = nextStart;
    }

    if (mutableOverlaps.length === 1 && lockedOverlaps.length === 0) {
      await client.query(
        `UPDATE ledger.supplier_withholding_certs
            SET cert_status                = $1,
                withholding_rate_pct       = $2,
                wht_valid_from             = $3::date,
                wht_valid_to               = $4::date,
                has_valid_bookkeeping_cert = $5,
                bookkeeping_valid_from     = $6::date,
                bookkeeping_valid_to       = $7::date,
                system1000_file_sha256     = COALESCE($8, system1000_file_sha256),
                verified_at                = now()
          WHERE tenant_id = $9 AND id = $10`,
        [
          certStatus,
          ratePct,
          validFrom,
          validTo,
          row.hasBookkeepingCert,
          bkValidFrom,
          bkValidTo,
          opts?.fileSha256 ?? null,
          tenantId,
          mutableOverlaps[0]!.id,
        ]
      );
      upserted += 1;
      continue;
    }

    // Remove any unreferenced overlapping rows before inserting the canonical non-overlapping cert
    for (const m of mutableOverlaps) {
      await client.query(
        `DELETE FROM ledger.supplier_withholding_certs WHERE tenant_id = $1 AND id = $2`,
        [tenantId, m.id]
      );
    }

    await client.query(
      `INSERT INTO ledger.supplier_withholding_certs (
         tenant_id, supplier_id, system1000_section_no, cert_status,
         withholding_rate_pct, wht_valid_from, wht_valid_to,
         has_valid_bookkeeping_cert, bookkeeping_valid_from, bookkeeping_valid_to,
         system1000_file_sha256, verified_at
       ) VALUES ($1,$2,$3,$4,$5,$6::date,$7::date,$8,$9::date,$10::date,$11,now())`,
      [
        tenantId,
        supplierId,
        sectionNo,
        certStatus,
        ratePct,
        validFrom,
        validTo,
        row.hasBookkeepingCert,
        bkValidFrom,
        bkValidTo,
        opts?.fileSha256 ?? null,
      ]
    );
    upserted += 1;
  }

  return { matched, upserted, unmatchedVatIds };
}
