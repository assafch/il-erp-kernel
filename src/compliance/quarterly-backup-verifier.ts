import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Client } from 'pg';
import {
  renderStatutoryReport,
  STATUTORY_REPORT_END_MARKER,
  verifyPdfUaStructure,
} from './statutory-report-renderer.js';

// ============================================================================
// Israel Data Residency Policy, Real PostgreSQL Off-Site Encrypted Backup &
// Isolated Restore Verifier, On-Demand Backup Engine, and REG-06 Marketing Guard
// Covers:
//   - REG-05 (Instructions 21(b), 25(a), 25(g)-(d), 25(v)(2), Annex E(a)(6))
//   - REG-06 (Annex E(h), broadened Hebrew + English prohibited marketing guard)
// ============================================================================

export const ALLOWED_ISRAEL_REGIONS = new Set([
  'il-central-1',   // AWS Tel Aviv
  'me-west1',       // GCP Tel Aviv
  'israelcentral',  // Azure Israel Central
  'IL_ONPREM',      // Physical Israeli data center
]);

export interface ResidencyConfig {
  tenantLegalName: string;
  tenantVatId: string;
  dbRegion: string;
  objectStorageRegion: string;
  offsiteBackupRegion: string;
  primaryLanguage: 'he' | 'ar' | 'en';
  ita130a2ResidencyRef?: string | null;
  s130a2ExemptionRef?: string | null;
  ita130a2LanguageRef?: string | null;
}

/** Hard-validates Instruction 25(a) & 21(b) Israel data residency + distinct off-site backup region. */
export function assertIsraeliResidencyPolicy(cfg: ResidencyConfig): {
  valid: true;
  hostingLocationStatementHe: string;
} {
  const residencyExemption = cfg.ita130a2ResidencyRef ?? cfg.s130a2ExemptionRef ?? null;
  const allInIsrael =
    ALLOWED_ISRAEL_REGIONS.has(cfg.dbRegion) &&
    ALLOWED_ISRAEL_REGIONS.has(cfg.objectStorageRegion) &&
    ALLOWED_ISRAEL_REGIONS.has(cfg.offsiteBackupRegion);

  if (!allInIsrael && !residencyExemption) {
    throw new Error(
      `REG05_NON_ISRAEL_RESIDENCY_FORBIDDEN: Regions (${cfg.dbRegion}, ${cfg.objectStorageRegion}, ${cfg.offsiteBackupRegion}) must be in Israel unless an s.130(a)(2) ITA exemption is recorded`
    );
  }
  if (cfg.offsiteBackupRegion === cfg.dbRegion) {
    throw new Error(
      `REG05_OFFSITE_BACKUP_SAME_REGION: Quarterly backup region (${cfg.offsiteBackupRegion}) must be physically separate from production DB region (${cfg.dbRegion})`
    );
  }
  if (cfg.primaryLanguage === 'en' && !cfg.ita130a2LanguageRef) {
    throw new Error(
      `REG05_LANGUAGE_EXEMPTION_REQUIRED: Instruction 21(b) requires Hebrew or Arabic unless s.130(a)(2) exemption is recorded`
    );
  }

  const hostingLocationStatementHe =
    `הצהרת מיקום מערכת חשבונות (הוראה 25(א) ו-25(ו)(2)): ` +
    `הנישום ${cfg.tenantLegalName} (ח.פ./ע.מ. ${cfg.tenantVatId}) מנהל את מערכת החשבונות הממוחשבת בישראל ` +
    `(בסיס נתונים: ${cfg.dbRegion}, ארכיון מסמכים: ${cfg.objectStorageRegion}, גיבוי רבעוני באתר פיזי נפרד: ${cfg.offsiteBackupRegion}).`;

  return { valid: true, hostingLocationStatementHe };
}

// ----------------------------------------------------------------------------
// Asia/Jerusalem Quarterly First-Week Window Helper (Jan/Apr/Jul/Oct days 1..7)
// ----------------------------------------------------------------------------

export function getAsiaJerusalemDateParts(date: Date = new Date()): {
  year: number;
  month: number;
  day: number;
  isoDate: string;
} {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Jerusalem',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  });
  const parts = fmt.formatToParts(date);
  const year = Number(parts.find((p) => p.type === 'year')!.value);
  const month = Number(parts.find((p) => p.type === 'month')!.value);
  const day = Number(parts.find((p) => p.type === 'day')!.value);
  const isoDate = `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  return { year, month, day, isoDate };
}

export function assertQuarterlyBackupWindow(
  backupDate: string,
  quarter: 1 | 2 | 3 | 4,
  taxYear?: number
): { year: number; month: number; day: number } {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(backupDate);
  if (!m) {
    throw new Error(`REG05_QUARTERLY_WINDOW_VIOLATION: Invalid backupDate format '${backupDate}'`);
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day
  ) {
    throw new Error(`REG05_QUARTERLY_WINDOW_VIOLATION: Non-existent calendar date '${backupDate}'`);
  }
  const expectedMonth = (quarter - 1) * 3 + 1; // Jan=1, Apr=4, Jul=7, Oct=10
  if ((taxYear !== undefined && year !== taxYear) || month !== expectedMonth || day < 1 || day > 7) {
    throw new Error(
      `REG05_QUARTERLY_WINDOW_VIOLATION: Quarter ${quarter} backup must occur during days 1-7 of month ${expectedMonth}` +
        `${taxYear !== undefined ? ` in ${taxYear}` : ''} (Asia/Jerusalem; got ${backupDate})`
    );
  }
  return { year, month, day };
}

// ----------------------------------------------------------------------------
// AES-256-GCM Offsite Encrypted Backup Store (Durable WORM FS + S3 Object Lock)
// ----------------------------------------------------------------------------

export type OffsiteImmutabilityLevel =
  | 'CLOUD_OBJECT_LOCK_COMPLIANCE'
  | 'OS_IMMUTABLE_VERIFIED'
  | 'FS_READONLY_MODE_ONLY'
  | 'NONE';

export interface OffsiteBackupWormMetadata {
  objectLockMode: 'COMPLIANCE' | 'GOVERNANCE' | 'FS_READONLY_MODE_ONLY';
  retainUntilIso: string;
  immutableVerified: boolean;
  immutabilityLevel: OffsiteImmutabilityLevel;
  storageBackend: 'DURABLE_FS_WORM' | 'S3_OBJECT_LOCK' | 'IN_MEMORY_TEST_ONLY';
  offsiteRegionIl: string;
  encFilePath?: string;
  metaFilePath?: string;
  bucketName?: string;
  objectKey?: string;
  versionId?: string;
  etagOrSha256Hex: string;
}

export interface OffsiteBackupArtifact {
  uri: string;
  offsiteRegionIl: string;
  ciphertext: Buffer;
  ivHex: string;
  authTagHex: string;
  aad: string;
  keyId: string;
  plaintextSha256Hex: string;
  ciphertextSha256Hex: string;
  createdAtIso: string;
  wormMetadata?: OffsiteBackupWormMetadata;
}

export interface OffsiteBackupStore {
  readonly isDurableOffsiteStore?: boolean;
  putEncryptedSnapshot(artifact: OffsiteBackupArtifact): Promise<void> | void;
  getEncryptedSnapshot(uri: string): Promise<OffsiteBackupArtifact | null> | OffsiteBackupArtifact | null;
}

/**
 * Isolated test-fixture-only in-memory store.
 * STRICTLY FORBIDDEN in production (`productionMode === true || process.env.NODE_ENV === 'production'`).
 */
export class InMemoryOffsiteBackupStore implements OffsiteBackupStore {
  readonly isDurableOffsiteStore = false;
  readonly isInMemoryTestStore = true;
  private readonly store = new Map<string, OffsiteBackupArtifact>();

  putEncryptedSnapshot(artifact: OffsiteBackupArtifact): void {
    this.store.set(artifact.uri, {
      ...artifact,
      ciphertext: Buffer.from(artifact.ciphertext),
    });
  }

  getEncryptedSnapshot(uri: string): OffsiteBackupArtifact | null {
    const found = this.store.get(uri);
    return found ? { ...found, ciphertext: Buffer.from(found.ciphertext) } : null;
  }

  listUris(): string[] {
    return [...this.store.keys()];
  }
}

interface DurableFsMetaFile {
  uri: string;
  offsiteRegionIl: string;
  ivHex: string;
  authTagHex: string;
  aad: string;
  keyId: string;
  plaintextSha256Hex: string;
  ciphertextSha256Hex: string;
  createdAtIso: string;
  wormMetadata: OffsiteBackupWormMetadata;
}

function addYearsIso(isoStr: string, years: number): string {
  const dt = new Date(isoStr);
  const base = Number.isNaN(dt.getTime()) ? new Date() : dt;
  const target = new Date(base.getTime());
  target.setUTCFullYear(target.getUTCFullYear() + years);
  return target.toISOString();
}

function writeAtomicFsyncReadOnly(finalPath: string, data: Buffer | string): void {
  const tmpPath = `${finalPath}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const fd = fs.openSync(tmpPath, 'wx', 0o600);
  try {
    if (typeof data === 'string') {
      fs.writeFileSync(fd, data, 'utf8');
    } else {
      fs.writeFileSync(fd, data);
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  // Lock file read-only (WORM 0o444) before atomic rename into final immutable slot
  fs.chmodSync(tmpPath, 0o444);
  fs.renameSync(tmpPath, finalPath);
}

/**
 * REG-05 Durable On-Disk Offsite Backup Store:
 *   - Writes encrypted `.enc` + `.meta.json` atomically (`writeFileSync` + `fsyncSync` + `chmod 0o444`)
 *   - Refuses overwrite of any existing URI (`REG05_WORM_IMMUTABLE_OVERWRITE_FORBIDDEN`)
 *   - Survives process restarts via deterministic SHA-256 URI keying
 *   - Honestly reports `objectLockMode: 'FS_READONLY_MODE_ONLY'`, `immutableVerified: false`,
 *     `immutabilityLevel: 'FS_READONLY_MODE_ONLY'` because POSIX `chmod 0o444` is read-only mode
 *     rather than OS-level immutable flags (`uchg`/`chattr +i`) or Cloud Object Lock COMPLIANCE.
 */
export class DurableFsWormOffsiteBackupStore implements OffsiteBackupStore {
  readonly isDurableOffsiteStore = true;
  readonly baseDir: string;
  readonly retentionYears: number;
  readonly regionIl?: string;

  constructor(baseDir: string, opts?: { retentionYears?: number; regionIl?: string }) {
    if (!baseDir || !baseDir.trim()) {
      throw new Error('REG05_DURABLE_STORE_DIR_REQUIRED: baseDir must be a non-empty directory path');
    }
    if (opts?.regionIl && !ALLOWED_ISRAEL_REGIONS.has(opts.regionIl)) {
      throw new Error(
        `REG05_NON_ISRAEL_RESIDENCY_FORBIDDEN: DurableFsWormOffsiteBackupStore region '${opts.regionIl}' is not an allowed Israeli region`
      );
    }
    this.baseDir = path.resolve(baseDir);
    this.retentionYears = Math.max(7, opts?.retentionYears ?? 10);
    this.regionIl = opts?.regionIl;
    fs.mkdirSync(this.baseDir, { recursive: true, mode: 0o750 });
  }

  private getPathsForUri(uri: string): { encPath: string; metaPath: string } {
    const keyHash = crypto.createHash('sha256').update(uri, 'utf8').digest('hex');
    return {
      encPath: path.join(this.baseDir, `${keyHash}.enc`),
      metaPath: path.join(this.baseDir, `${keyHash}.meta.json`),
    };
  }

  putEncryptedSnapshot(artifact: OffsiteBackupArtifact): void {
    const { encPath, metaPath } = this.getPathsForUri(artifact.uri);
    if (fs.existsSync(encPath) || fs.existsSync(metaPath)) {
      throw new Error(
        `REG05_WORM_IMMUTABLE_OVERWRITE_FORBIDDEN: Backup URI '${artifact.uri}' already exists in WORM store`
      );
    }

    const retainUntilIso = addYearsIso(artifact.createdAtIso, this.retentionYears);
    // REG-05 Gap #14: Honest immutability reporting — POSIX chmod 0o444 is read-only mode only,
    // NOT Cloud Object Lock COMPLIANCE or verified OS-level immutability (uchg / chattr +i).
    const wormMetadata: OffsiteBackupWormMetadata = {
      objectLockMode: 'FS_READONLY_MODE_ONLY',
      retainUntilIso,
      immutableVerified: false,
      immutabilityLevel: 'FS_READONLY_MODE_ONLY',
      storageBackend: 'DURABLE_FS_WORM',
      offsiteRegionIl: this.regionIl ?? artifact.offsiteRegionIl,
      encFilePath: encPath,
      metaFilePath: metaPath,
      etagOrSha256Hex: artifact.ciphertextSha256Hex,
    };

    const metaRecord: DurableFsMetaFile = {
      uri: artifact.uri,
      offsiteRegionIl: artifact.offsiteRegionIl,
      ivHex: artifact.ivHex,
      authTagHex: artifact.authTagHex,
      aad: artifact.aad,
      keyId: artifact.keyId,
      plaintextSha256Hex: artifact.plaintextSha256Hex,
      ciphertextSha256Hex: artifact.ciphertextSha256Hex,
      createdAtIso: artifact.createdAtIso,
      wormMetadata,
    };

    writeAtomicFsyncReadOnly(encPath, artifact.ciphertext);
    writeAtomicFsyncReadOnly(metaPath, JSON.stringify(metaRecord, null, 2));

    // Best-effort directory fsync to flush rename entries durably to disk
    try {
      const dirFd = fs.openSync(this.baseDir, 'r');
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    } catch {
      // Directory fsync may be unsupported on some virtual filesystems
    }
  }

  getEncryptedSnapshot(uri: string): OffsiteBackupArtifact | null {
    const { encPath, metaPath } = this.getPathsForUri(uri);
    if (!fs.existsSync(encPath) || !fs.existsSync(metaPath)) {
      return null;
    }

    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as DurableFsMetaFile;
    if (meta.uri !== uri) {
      throw new Error(`REG05_WORM_URI_MISMATCH: Stored metadata URI '${meta.uri}' != requested '${uri}'`);
    }
    const ciphertext = fs.readFileSync(encPath);
    const actualSha = crypto.createHash('sha256').update(ciphertext).digest('hex');
    if (actualSha !== meta.ciphertextSha256Hex) {
      throw new Error(
        `REG05_WORM_INTEGRITY_VIOLATION: On-disk ciphertext SHA-256 mismatch for '${uri}'`
      );
    }

    const encStat = fs.statSync(encPath);
    const metaStat = fs.statSync(metaPath);
    const isReadOnlyMode = (encStat.mode & 0o222) === 0 && (metaStat.mode & 0o222) === 0;
    const immutabilityLevel: OffsiteImmutabilityLevel = isReadOnlyMode
      ? 'FS_READONLY_MODE_ONLY'
      : 'NONE';

    return {
      uri: meta.uri,
      offsiteRegionIl: meta.offsiteRegionIl,
      ciphertext,
      ivHex: meta.ivHex,
      authTagHex: meta.authTagHex,
      aad: meta.aad,
      keyId: meta.keyId,
      plaintextSha256Hex: meta.plaintextSha256Hex,
      ciphertextSha256Hex: meta.ciphertextSha256Hex,
      createdAtIso: meta.createdAtIso,
      wormMetadata: {
        ...meta.wormMetadata,
        objectLockMode: 'FS_READONLY_MODE_ONLY',
        immutableVerified: false,
        immutabilityLevel,
      },
    };
  }

  getWormMetadata(uri: string): OffsiteBackupWormMetadata | null {
    const loaded = this.getEncryptedSnapshot(uri);
    return loaded?.wormMetadata ?? null;
  }

  listUris(): string[] {
    if (!fs.existsSync(this.baseDir)) return [];
    const uris: string[] = [];
    for (const entry of fs.readdirSync(this.baseDir)) {
      if (!entry.endsWith('.meta.json')) continue;
      try {
        const meta = JSON.parse(
          fs.readFileSync(path.join(this.baseDir, entry), 'utf8')
        ) as DurableFsMetaFile;
        if (meta.uri) uris.push(meta.uri);
      } catch {
        // Skip unrelated/malformed files
      }
    }
    return uris.sort();
  }
}

/**
 * Configuration contract for cloud WORM Object Lock offsite buckets in Israeli regions
 * (AWS Tel Aviv `il-central-1`, GCP Tel Aviv `me-west1`, Azure `israelcentral`).
 */
export interface S3ObjectLockOffsiteBackupStoreConfig {
  provider: 'AWS_S3_IL_CENTRAL_1' | 'GCP_GCS_ME_WEST1' | 'AZURE_IMMUTABLE_ISRAELCENTRAL';
  regionIl: 'il-central-1' | 'me-west1' | 'israelcentral';
  bucketName: string;
  keyPrefix?: string;
  kmsKeyArn: string;
  objectLockMode: 'COMPLIANCE';
  /** Minimum 2555 days (7 statutory years under Bookkeeping Instructions Sec. 25). */
  retentionDays: number;
  endpointUrl?: string;
}

export interface S3ObjectLockTransport {
  headObject?(req: {
    bucket: string;
    key: string;
  }): Promise<{ exists: boolean; versionId?: string; etag?: string }>;
  putObjectWithLock(req: {
    bucket: string;
    key: string;
    body: Buffer;
    metadata: Record<string, string>;
    objectLockMode: 'COMPLIANCE';
    retainUntilIso: string;
    kmsKeyArn: string;
    sha256Hex: string;
    ifNoneMatch?: string;
  }): Promise<{ etag: string; versionId?: string }>;
  getObjectWithLock(req: {
    bucket: string;
    key: string;
    versionId: string;
  }): Promise<{
    body: Buffer;
    metadata: Record<string, string>;
    objectLockMode?: string;
    retainUntilIso?: string;
    etag?: string;
    versionId?: string;
  } | null>;
}

/**
 * REG-05 Cloud Object Lock Offsite Backup Store adapter (AWS S3 `il-central-1` / GCP `me-west1` / Azure `israelcentral`).
 * Enforces Israeli residency, `COMPLIANCE` Object Lock mode, >= 7-year retention, versionId pinning, and KMS encryption.
 */
export class S3ObjectLockOffsiteBackupStore implements OffsiteBackupStore {
  readonly isDurableOffsiteStore = true;
  readonly config: Readonly<S3ObjectLockOffsiteBackupStoreConfig>;
  private readonly transport: S3ObjectLockTransport;
  private readonly versionIdsByUri = new Map<string, string>();

  constructor(config: S3ObjectLockOffsiteBackupStoreConfig, transport: S3ObjectLockTransport) {
    if (!ALLOWED_ISRAEL_REGIONS.has(config.regionIl)) {
      throw new Error(
        `REG05_NON_ISRAEL_RESIDENCY_FORBIDDEN: S3 Object Lock region '${config.regionIl}' must be in Israel`
      );
    }
    if (config.objectLockMode !== 'COMPLIANCE') {
      throw new Error(
        `REG05_WORM_COMPLIANCE_MODE_REQUIRED: Object Lock mode must be 'COMPLIANCE'`
      );
    }
    if (!Number.isInteger(config.retentionDays) || config.retentionDays < 2555) {
      throw new Error(
        `REG05_WORM_RETENTION_TOO_SHORT: Statutory retention must be >= 2555 days (7 years), got ${config.retentionDays}`
      );
    }
    if (!config.bucketName.trim() || !config.kmsKeyArn.trim()) {
      throw new Error('REG05_S3_CONFIG_INVALID: bucketName and kmsKeyArn are required');
    }
    this.config = Object.freeze({ ...config });
    this.transport = transport;
  }

  private resolveObjectKey(uri: string): string {
    const hash = crypto.createHash('sha256').update(uri, 'utf8').digest('hex');
    const prefix = this.config.keyPrefix ? `${this.config.keyPrefix.replace(/\/+$/, '')}/` : '';
    return `${prefix}${hash}.enc`;
  }

  async putEncryptedSnapshot(artifact: OffsiteBackupArtifact): Promise<void> {
    const key = this.resolveObjectKey(artifact.uri);
    // Use HEAD (never an unpinned GET!) + conditional If-None-Match: * to prevent overwrites!
    if (this.versionIdsByUri.has(artifact.uri)) {
      throw new Error(
        `REG05_WORM_IMMUTABLE_OVERWRITE_FORBIDDEN: S3 Object Lock key '${key}' already exists`
      );
    }
    if (this.transport.headObject) {
      const head = await this.transport.headObject({
        bucket: this.config.bucketName,
        key,
      });
      if (head.exists) {
        throw new Error(
          `REG05_WORM_IMMUTABLE_OVERWRITE_FORBIDDEN: S3 Object Lock key '${key}' already exists`
        );
      }
    }

    const baseDate = new Date(artifact.createdAtIso);
    const retainUntil = new Date(
      (Number.isNaN(baseDate.getTime()) ? Date.now() : baseDate.getTime()) +
        this.config.retentionDays * 24 * 60 * 60 * 1000
    ).toISOString();

    const putRes = await this.transport.putObjectWithLock({
      bucket: this.config.bucketName,
      key,
      body: artifact.ciphertext,
      metadata: {
        uri: artifact.uri,
        offsiteRegionIl: artifact.offsiteRegionIl,
        ivHex: artifact.ivHex,
        authTagHex: artifact.authTagHex,
        aad: artifact.aad,
        keyId: artifact.keyId,
        plaintextSha256Hex: artifact.plaintextSha256Hex,
        ciphertextSha256Hex: artifact.ciphertextSha256Hex,
        createdAtIso: artifact.createdAtIso,
      },
      objectLockMode: 'COMPLIANCE',
      retainUntilIso: retainUntil,
      kmsKeyArn: this.config.kmsKeyArn,
      sha256Hex: artifact.ciphertextSha256Hex,
      ifNoneMatch: '*',
    });
    const versionId = putRes.versionId?.trim();
    if (!versionId) {
      throw new Error(
        `REG05_CLOUD_WORM_MISSING_VERSION_ID: S3 Object Lock PUT for '${key}' did not return a non-empty versionId`
      );
    }
    this.versionIdsByUri.set(artifact.uri, versionId);
  }

  async getEncryptedSnapshot(uri: string, expectedVersionId?: string): Promise<OffsiteBackupArtifact | null> {
    const key = this.resolveObjectKey(uri);
    const pinnedVersionId = expectedVersionId?.trim() || this.versionIdsByUri.get(uri)?.trim();
    if (!pinnedVersionId) {
      throw new Error(
        `REG05_CLOUD_WORM_VERSION_ID_REQUIRED_ON_GET: Readback for '${uri}' requires an explicit or PUT-recorded S3 versionId (unpinned GET is forbidden)`
      );
    }
    const obj = await this.transport.getObjectWithLock({
      bucket: this.config.bucketName,
      key,
      versionId: pinnedVersionId,
    });
    if (!obj) return null;

    if (obj.objectLockMode !== 'COMPLIANCE') {
      throw new Error(
        `REG05_S3_OBJECT_LOCK_NOT_CONFIRMED: Expected objectLockMode='COMPLIANCE', got '${obj.objectLockMode ?? 'NONE'}'`
      );
    }
    const returnedVersionId = obj.versionId?.trim();
    if (!returnedVersionId) {
      throw new Error(
        `REG05_CLOUD_WORM_VERSION_ID_MISSING: Readback for pinned versionId='${pinnedVersionId}' omitted x-amz-version-id`
      );
    }
    if (returnedVersionId !== pinnedVersionId) {
      throw new Error(
        `REG05_CLOUD_WORM_VERSION_ID_MISMATCH: Expected versionId='${pinnedVersionId}', got '${returnedVersionId}'`
      );
    }

    const retainUntilIso = obj.retainUntilIso?.trim() ?? '';
    const retainMs = Date.parse(retainUntilIso);
    if (!retainUntilIso || Number.isNaN(retainMs)) {
      throw new Error(
        `REG05_WORM_RETENTION_UNVERIFIED: Readback for '${key}' returned missing or unparseable retainUntilIso='${retainUntilIso}'`
      );
    }
    const m = obj.metadata;
    const createdAtIso = m.createdAtIso ?? '';
    const createdMs = Date.parse(createdAtIso);
    const baseMs = Number.isNaN(createdMs) ? Date.now() : createdMs;
    const minConfiguredRetainMs = baseMs + (this.config.retentionDays - 1) * 24 * 60 * 60 * 1000;
    const createdYear = new Date(baseMs).getUTCFullYear();
    const minStatutoryFyRetainMs = Date.UTC(createdYear + 7, 11, 31, 0, 0, 0);
    const requiredRetainMs = Math.max(minConfiguredRetainMs, minStatutoryFyRetainMs);
    if (retainMs < requiredRetainMs) {
      throw new Error(
        `REG05_WORM_RETENTION_TOO_SHORT: Provider retainUntilIso='${retainUntilIso}' is shorter than required statutory minimum '${new Date(requiredRetainMs).toISOString()}'`
      );
    }

    return {
      uri: m.uri ?? uri,
      offsiteRegionIl: m.offsiteRegionIl ?? this.config.regionIl,
      ciphertext: obj.body,
      ivHex: m.ivHex ?? '',
      authTagHex: m.authTagHex ?? '',
      aad: m.aad ?? '',
      keyId: m.keyId ?? this.config.kmsKeyArn,
      plaintextSha256Hex: m.plaintextSha256Hex ?? '',
      ciphertextSha256Hex: m.ciphertextSha256Hex ?? '',
      createdAtIso: createdAtIso || new Date().toISOString(),
      wormMetadata: {
        objectLockMode: 'COMPLIANCE',
        retainUntilIso,
        immutableVerified: true,
        immutabilityLevel: 'CLOUD_OBJECT_LOCK_COMPLIANCE',
        storageBackend: 'S3_OBJECT_LOCK',
        offsiteRegionIl: this.config.regionIl,
        bucketName: this.config.bucketName,
        objectKey: key,
        versionId: returnedVersionId,
        etagOrSha256Hex: obj.etag ?? m.ciphertextSha256Hex ?? '',
      },
    };
  }
}

export function encryptBackupSnapshot(params: {
  plaintext: Buffer;
  kmsKey: Buffer;
  kmsKeyId: string;
  uri: string;
  offsiteRegionIl: string;
  aad: string;
  createdAtIso: string;
}): OffsiteBackupArtifact {
  if (params.kmsKey.length !== 32) {
    throw new Error('REG05_INVALID_KMS_KEY_LENGTH: AES-256-GCM requires a 32-byte key');
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', params.kmsKey, iv);
  cipher.setAAD(Buffer.from(params.aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(params.plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const plaintextSha256Hex = crypto.createHash('sha256').update(params.plaintext).digest('hex');
  const ciphertextSha256Hex = crypto.createHash('sha256').update(ciphertext).digest('hex');

  return {
    uri: params.uri,
    offsiteRegionIl: params.offsiteRegionIl,
    ciphertext,
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    aad: params.aad,
    keyId: params.kmsKeyId,
    plaintextSha256Hex,
    ciphertextSha256Hex,
    createdAtIso: params.createdAtIso,
  };
}

export function decryptBackupSnapshot(artifact: OffsiteBackupArtifact, kmsKey: Buffer): Buffer {
  if (kmsKey.length !== 32) {
    throw new Error('REG05_INVALID_KMS_KEY_LENGTH: AES-256-GCM requires a 32-byte key');
  }
  const actualCipherSha = crypto.createHash('sha256').update(artifact.ciphertext).digest('hex');
  if (actualCipherSha !== artifact.ciphertextSha256Hex) {
    throw new Error('REG05_BACKUP_CIPHERTEXT_SHA256_MISMATCH');
  }
  try {
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      kmsKey,
      Buffer.from(artifact.ivHex, 'hex')
    );
    decipher.setAAD(Buffer.from(artifact.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(artifact.authTagHex, 'hex'));
    const plaintext = Buffer.concat([decipher.update(artifact.ciphertext), decipher.final()]);
    const actualPlainSha = crypto.createHash('sha256').update(plaintext).digest('hex');
    if (actualPlainSha !== artifact.plaintextSha256Hex) {
      throw new Error('REG05_BACKUP_PLAINTEXT_SHA256_MISMATCH');
    }
    return plaintext;
  } catch (err) {
    throw new Error(
      `REG05_BACKUP_DECRYPTION_FAILED: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

// ----------------------------------------------------------------------------
// Real PostgreSQL Logical Snapshot Extraction & Isolated Schema/Temp Restore
// Covers ALL 21 Built Ring 1/2 Statutory Tenant Tables (REG-05 25(v)(2) & Annex E(a)(6))
// ----------------------------------------------------------------------------

export const CORE_TYPED_BACKUP_TABLES = [
  'journal_entries',
  'journal_lines',
  'documents',
  'document_lines',
  'audit_events',
  'security_audit_log',
] as const;

export const EXTENDED_STATUTORY_BACKUP_TABLES = [
  'gl_accounts',
  'fiscal_years',
  'fiscal_periods',
  'customers',
  'suppliers',
  'document_payments',
  'checks',
  'journal_vat_facts',
  'reconciliations',
  'reconciliation_lines',
  'withholding_tax_ledger',
  'document_signatures',
  'customer_esign_consents',
  'business_bank_accounts',
  'statutory_exports',
] as const;

export const ALL_STATUTORY_BACKUP_TABLES = [
  ...CORE_TYPED_BACKUP_TABLES,
  ...EXTENDED_STATUTORY_BACKUP_TABLES,
] as const;

export type CoreTypedBackupTableName = (typeof CORE_TYPED_BACKUP_TABLES)[number];
export type ExtendedStatutoryBackupTableName = (typeof EXTENDED_STATUTORY_BACKUP_TABLES)[number];
export type StatutoryBackupTableName = (typeof ALL_STATUTORY_BACKUP_TABLES)[number];

export type BackupTableRowCounts = Record<StatutoryBackupTableName, number> & Record<string, number>;
export type BackupTableChecksums = Record<StatutoryBackupTableName, string> & Record<string, string>;

/**
 * Explicit non-books exclusion list for dynamic full-accounting-system snapshot discovery:
 * ONLY internal guard secrets, transient session contexts, idempotency/API-key auth tables,
 * vendor-only tables, and the backup-verification log table itself are excluded!
 * EVERY other tenant-scoped ledger table (including ap_inbox_files, ap_inbox_invoices,
 * shaam_allocations, scanned_document_archives, annual_tax_return_filings,
 * paper_destruction_authorizations, document_series, users, tenants, fx_rates, vat_rules,
 * form102_filings, check_lifecycle_events, cash_law_deal_ledger, document_line_links,
 * journal_line_dimensions, etc.) IS INCLUDED AND RESTORE-VERIFIED!
 */
export const NON_BOOKS_BACKUP_EXCLUSIONS: ReadonlySet<string> = new Set([
  'quarterly_backup_verifications',
  '_guard_internal_keys',
  '_session_auth_contexts',
  'worm_verifier_hmac_keys',
  'idempotency_keys',
  'api_keys',
  'vendor_customers_ledger',
  'vendor_customers_seq_counter',
]);

interface SnapshotJournalEntryRow {
  id: string;
  tenant_id: string;
  fiscal_year_id: string;
  fiscal_period_id: string;
  entry_no: string | null;
  status: string;
  entry_mode: string;
  posting_date: string;
  doc_date: string;
  description: string | null;
}

interface SnapshotJournalLineRow {
  id: string;
  tenant_id: string;
  journal_entry_id: string;
  line_no: number;
  account_id: string;
  side: string;
  base_amount_agorot: string;
}

interface SnapshotDocumentRow {
  id: string;
  tenant_id: string;
  doc_type: string;
  status: string;
  doc_no: string | null;
  doc_no_numeric: string | null;
  doc_date: string;
  amount_after_discount_agorot: string;
  vat_amount_agorot: string;
  total_inc_vat_agorot: string;
}

interface SnapshotDocumentLineRow {
  id: string;
  tenant_id: string;
  document_id: string;
  line_no: number;
  description: string;
  line_total_ex_vat_agorot: string;
  line_vat_agorot: string;
}

interface SnapshotAuditEventRow {
  id: string;
  tenant_id: string;
  event_seq: string;
  prev_hash_hex: string;
  event_hash_hex: string;
  event_type: string;
  entity_table: string;
  entity_id: string;
}

interface SnapshotSecurityAuditRow {
  id: string;
  tenant_id: string;
  chain_seq: string;
  actor_label: string;
  resource_component: string;
  access_kind: string;
  outcome: string;
  prev_hash_hex: string;
  row_hash_hex: string;
}

interface SnapshotGenericJsonRow {
  id: string;
  tenant_id: string;
  row_json: string;
  row_sha256: string;
}

type ExtendedSnapshotTablesMap = Record<ExtendedStatutoryBackupTableName, SnapshotGenericJsonRow[]>;

interface LogicalTenantSnapshot {
  schemaVersion: '1.5';
  tenantId: string;
  backupKind: 'QUARTERLY' | 'ON_DEMAND';
  periodLabel: string;
  backupDate: string;
  primaryRegionIl: string;
  offsiteRegionIl: string;
  tableChecksums: BackupTableChecksums;
  canonicalSnapshotSha256Hex: string;
  tables: {
    journal_entries: SnapshotJournalEntryRow[];
    journal_lines: SnapshotJournalLineRow[];
    documents: SnapshotDocumentRow[];
    document_lines: SnapshotDocumentLineRow[];
    audit_events: SnapshotAuditEventRow[];
    security_audit_log: SnapshotSecurityAuditRow[];
  } & ExtendedSnapshotTablesMap;
  /** All additional tenant-scoped accounting-system tables dynamically discovered from information_schema (plus ledger.tenants). */
  additionalTables: Record<string, SnapshotGenericJsonRow[]>;
}

function sha256HexUtf8(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function computeCanonicalTypedRowsSha256(
  tableName: CoreTypedBackupTableName,
  rows: ReadonlyArray<object>
): string {
  const h = crypto.createHash('sha256');
  h.update(`table:${tableName}|count:${rows.length}\n`, 'utf8');
  for (const row of rows) {
    const rec = row as Record<string, unknown>;
    const keys = Object.keys(rec).sort();
    const normalized: Record<string, unknown> = {};
    for (const k of keys) normalized[k] = rec[k] ?? null;
    h.update(JSON.stringify(normalized), 'utf8');
    h.update('\n', 'utf8');
  }
  return h.digest('hex');
}

function computeCanonicalGenericRowsSha256(
  tableName: string,
  rows: ReadonlyArray<SnapshotGenericJsonRow>
): string {
  const h = crypto.createHash('sha256');
  h.update(`table:${tableName}|count:${rows.length}\n`, 'utf8');
  for (const r of rows) {
    h.update(`${r.id}\u0000${r.tenant_id}\u0000${r.row_json}\n`, 'utf8');
  }
  return h.digest('hex');
}

function computeAggregateSnapshotChecksum(tableChecksums: BackupTableChecksums): string {
  const h = crypto.createHash('sha256');
  for (const tblName of Object.keys(tableChecksums).sort()) {
    h.update(`${tblName}=${tableChecksums[tblName]}\n`, 'utf8');
  }
  return h.digest('hex');
}

async function discoverAdditionalTenantLedgerTables(client: Client): Promise<string[]> {
  const known = new Set<string>([
    ...ALL_STATUTORY_BACKUP_TABLES,
    ...NON_BOOKS_BACKUP_EXCLUSIONS,
  ]);
  const res = await client.query<{ table_name: string }>(
    `SELECT DISTINCT c.table_name
       FROM information_schema.columns c
       JOIN information_schema.tables t
         ON t.table_schema = c.table_schema AND t.table_name = c.table_name
      WHERE c.table_schema = 'ledger'
        AND c.column_name = 'tenant_id'
        AND t.table_type = 'BASE TABLE'
      ORDER BY c.table_name ASC`
  );
  const discovered: string[] = [];
  if (!known.has('tenants')) {
    discovered.push('tenants');
  }
  for (const r of res.rows) {
    if (!known.has(r.table_name) && /^[a-z0-9_]+$/.test(r.table_name)) {
      discovered.push(r.table_name);
    }
  }
  return discovered.sort();
}

function deriveAuditChainHeadHash(
  tenantId: string,
  auditEventsHeadHex: string | null,
  securityAuditHeadHex: string | null
): { headHashBuf: Buffer; headHashHex: string } {
  const chosenHex =
    auditEventsHeadHex ??
    securityAuditHeadHex ??
    crypto.createHash('sha256').update(`${tenantId}:GENESIS_AUDIT_CHAIN`).digest('hex');
  return {
    headHashBuf: Buffer.from(chosenHex, 'hex'),
    headHashHex: chosenHex,
  };
}

async function extractTenantSnapshotFromPg(
  client: Client,
  params: {
    tenantId: string;
    backupKind: 'QUARTERLY' | 'ON_DEMAND';
    periodLabel: string;
    backupDate: string;
    primaryRegionIl: string;
    offsiteRegionIl: string;
  }
): Promise<{
  snapshot: LogicalTenantSnapshot;
  rowCounts: BackupTableRowCounts;
  tableChecksums: BackupTableChecksums;
  canonicalSnapshotSha256Hex: string;
  auditEventsHeadHex: string | null;
  securityAuditHeadHex: string | null;
  auditChainHeadHashBuf: Buffer;
  auditChainHeadHashHex: string;
}> {
  const [jeRes, jlRes, docRes, dlRes, aeRes, salRes] = await Promise.all([
    client.query<SnapshotJournalEntryRow>(
      `SELECT id::text, tenant_id::text, fiscal_year_id::text, fiscal_period_id::text,
              entry_no::text, status, entry_mode, posting_date::text, doc_date::text, description
         FROM ledger.journal_entries
        WHERE tenant_id = $1
        ORDER BY id ASC`,
      [params.tenantId]
    ),
    client.query<SnapshotJournalLineRow>(
      `SELECT id::text, tenant_id::text, journal_entry_id::text, line_no::int,
              account_id::text, side, base_amount_agorot::text
         FROM ledger.journal_lines
        WHERE tenant_id = $1
        ORDER BY journal_entry_id ASC, line_no ASC`,
      [params.tenantId]
    ),
    client.query<SnapshotDocumentRow>(
      `SELECT id::text, tenant_id::text, doc_type::text, status, doc_no,
              doc_no_numeric::text, doc_date::text,
              amount_after_discount_agorot::text, vat_amount_agorot::text, total_inc_vat_agorot::text
         FROM ledger.documents
        WHERE tenant_id = $1
        ORDER BY id ASC`,
      [params.tenantId]
    ),
    client.query<SnapshotDocumentLineRow>(
      `SELECT id::text, tenant_id::text, document_id::text, line_no::int,
              description, line_total_ex_vat_agorot::text, line_vat_agorot::text
         FROM ledger.document_lines
        WHERE tenant_id = $1
        ORDER BY document_id ASC, line_no ASC`,
      [params.tenantId]
    ),
    client.query<SnapshotAuditEventRow>(
      `SELECT ae.id::text, ae.tenant_id::text, ae.event_seq::text,
              encode(ae.prev_hash, 'hex') AS prev_hash_hex,
              encode(ae.event_hash, 'hex') AS event_hash_hex,
              ae.event_type, ae.entity_table, ae.entity_id::text
         FROM ledger.audit_events ae
        WHERE ae.tenant_id = $1
        ORDER BY ae.event_seq ASC`,
      [params.tenantId]
    ),
    client.query<SnapshotSecurityAuditRow>(
      `SELECT sal.id::text, sal.tenant_id::text, sal.chain_seq::text, sal.actor_label,
              sal.resource_component, sal.access_kind, sal.outcome,
              encode(sal.prev_hash, 'hex') AS prev_hash_hex,
              encode(sal.row_hash, 'hex') AS row_hash_hex
         FROM ledger.security_audit_log sal
        WHERE sal.tenant_id = $1
        ORDER BY sal.chain_seq ASC`,
      [params.tenantId]
    ),
  ]);

  // Extract all 15 additional built Ring 1/2 statutory tenant tables losslessly via canonical to_jsonb(t)
  const extendedResults = await Promise.all(
    EXTENDED_STATUTORY_BACKUP_TABLES.map(async (tableName) => {
      const res = await client.query<{ id: string; tenant_id: string; row_json: string }>(
        `SELECT t.id::text AS id,
                t.tenant_id::text AS tenant_id,
                to_jsonb(t)::text AS row_json
           FROM ledger.${tableName} t
          WHERE t.tenant_id = $1
          ORDER BY t.id ASC`,
        [params.tenantId]
      );
      const rows: SnapshotGenericJsonRow[] = res.rows.map((r) => ({
        id: r.id,
        tenant_id: r.tenant_id,
        row_json: r.row_json,
        row_sha256: sha256HexUtf8(r.row_json),
      }));
      return [tableName, rows] as const;
    })
  );

  const extendedTables = {} as ExtendedSnapshotTablesMap;
  for (const [tableName, rows] of extendedResults) {
    extendedTables[tableName] = rows;
  }

  // Dynamically discover & extract ALL remaining tenant-scoped ledger tables (full accounting system coverage!)
  const additionalTableNames = await discoverAdditionalTenantLedgerTables(client);
  const additionalTables: Record<string, SnapshotGenericJsonRow[]> = {};
  for (const tblName of additionalTableNames) {
    const whereClause = tblName === 'tenants' ? 't.id = $1' : 't.tenant_id = $1';
    const res = await client.query<{ row_json: string }>(
      `SELECT to_jsonb(t)::text AS row_json
         FROM ledger.${tblName} t
        WHERE ${whereClause}
        ORDER BY to_jsonb(t)::text ASC`,
      [params.tenantId]
    );
    additionalTables[tblName] = res.rows.map((r, idx) => ({
      id: `${tblName}:${idx}`,
      tenant_id: params.tenantId,
      row_json: r.row_json,
      row_sha256: sha256HexUtf8(r.row_json),
    }));
  }

  const tables: LogicalTenantSnapshot['tables'] = {
    journal_entries: jeRes.rows,
    journal_lines: jlRes.rows,
    documents: docRes.rows,
    document_lines: dlRes.rows,
    audit_events: aeRes.rows,
    security_audit_log: salRes.rows,
    ...extendedTables,
  };

  const rowCounts = {} as BackupTableRowCounts;
  for (const t of ALL_STATUTORY_BACKUP_TABLES) {
    rowCounts[t] = tables[t].length;
  }
  for (const t of additionalTableNames) {
    rowCounts[t] = additionalTables[t]!.length;
  }

  const tableChecksums = {
    journal_entries: computeCanonicalTypedRowsSha256('journal_entries', tables.journal_entries),
    journal_lines: computeCanonicalTypedRowsSha256('journal_lines', tables.journal_lines),
    documents: computeCanonicalTypedRowsSha256('documents', tables.documents),
    document_lines: computeCanonicalTypedRowsSha256('document_lines', tables.document_lines),
    audit_events: computeCanonicalTypedRowsSha256('audit_events', tables.audit_events),
    security_audit_log: computeCanonicalTypedRowsSha256('security_audit_log', tables.security_audit_log),
  } as BackupTableChecksums;

  for (const t of EXTENDED_STATUTORY_BACKUP_TABLES) {
    tableChecksums[t] = computeCanonicalGenericRowsSha256(t, tables[t]);
  }
  for (const t of additionalTableNames) {
    tableChecksums[t] = computeCanonicalGenericRowsSha256(t, additionalTables[t]!);
  }
  const canonicalSnapshotSha256Hex = computeAggregateSnapshotChecksum(tableChecksums);

  const auditEventsHeadHex =
    tables.audit_events.length > 0
      ? tables.audit_events[tables.audit_events.length - 1]!.event_hash_hex
      : null;
  const securityAuditHeadHex =
    tables.security_audit_log.length > 0
      ? tables.security_audit_log[tables.security_audit_log.length - 1]!.row_hash_hex
      : null;

  const { headHashBuf, headHashHex } = deriveAuditChainHeadHash(
    params.tenantId,
    auditEventsHeadHex,
    securityAuditHeadHex
  );

  return {
    snapshot: {
      schemaVersion: '1.5',
      tenantId: params.tenantId,
      backupKind: params.backupKind,
      periodLabel: params.periodLabel,
      backupDate: params.backupDate,
      primaryRegionIl: params.primaryRegionIl,
      offsiteRegionIl: params.offsiteRegionIl,
      tableChecksums,
      canonicalSnapshotSha256Hex,
      tables,
      additionalTables,
    },
    rowCounts,
    tableChecksums,
    canonicalSnapshotSha256Hex,
    auditEventsHeadHex,
    securityAuditHeadHex,
    auditChainHeadHashBuf: headHashBuf,
    auditChainHeadHashHex: headHashHex,
  };
}

interface RestoredVerificationOutcome {
  restoredRowCounts: BackupTableRowCounts;
  restoredTableChecksums: BackupTableChecksums;
  restoredCanonicalSnapshotSha256Hex: string;
  restoredAuditEventsHeadHex: string | null;
  restoredSecurityAuditHeadHex: string | null;
  restoredAuditChainHeadHashHex: string;
  restoredDocSummaryRows: Array<{ doc_type: string; cnt: number; total_agorot: string }>;
  restoredGlSideSummaryRows: Array<{ side: string; cnt: number; total_agorot: string }>;
  isolationTarget: string;
}

/**
 * Restores a decrypted 21-table tenant logical snapshot into an isolated temporary PostgreSQL schema
 * (`backup_verify_<hex>`) — or session-isolated `pg_temp` tables if the connected PG role lacks
 * database-level `CREATE` privilege — loads every single restored row across all 21 statutory tables,
 * verifies row counts, per-table canonical SHA-256 checksums, hash-chain heads, and ledger totals
 * directly from PostgreSQL, and cleans up in `finally`.
 */
async function restoreSnapshotIntoIsolatedPgAndVerify(
  client: Client,
  snapshot: LogicalTenantSnapshot
): Promise<RestoredVerificationOutcome> {
  const verifyHex = crypto.randomBytes(8).toString('hex');
  const schemaName = `backup_verify_${verifyHex}`;

  const privRes = await client.query<{ can_create_schema: boolean }>(
    `SELECT has_database_privilege(current_database(), 'CREATE') AS can_create_schema`
  );
  const useDedicatedSchema = Boolean(privRes.rows[0]?.can_create_schema);

  const tbl = (base: string) =>
    useDedicatedSchema ? `${schemaName}.${base}` : `pg_temp.${schemaName}_${base}`;
  const createPrefix = useDedicatedSchema ? 'CREATE TABLE' : 'CREATE TEMP TABLE';

  try {
    if (useDedicatedSchema) {
      await client.query(`CREATE SCHEMA ${schemaName}`);
    }

    // 1. Create the 6 core typed relational verification tables
    await client.query(`
      ${createPrefix} ${tbl('journal_entries')} (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        fiscal_year_id TEXT NOT NULL,
        fiscal_period_id TEXT NOT NULL,
        entry_no BIGINT,
        status TEXT NOT NULL,
        entry_mode TEXT NOT NULL,
        posting_date DATE NOT NULL,
        doc_date DATE NOT NULL,
        description TEXT
      )
    `);
    await client.query(`
      ${createPrefix} ${tbl('journal_lines')} (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        journal_entry_id TEXT NOT NULL,
        line_no INTEGER NOT NULL,
        account_id TEXT NOT NULL,
        side TEXT NOT NULL,
        base_amount_agorot BIGINT NOT NULL
      )
    `);
    await client.query(`
      ${createPrefix} ${tbl('documents')} (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        doc_type TEXT NOT NULL,
        status TEXT NOT NULL,
        doc_no TEXT,
        doc_no_numeric BIGINT,
        doc_date DATE NOT NULL,
        amount_after_discount_agorot BIGINT NOT NULL,
        vat_amount_agorot BIGINT NOT NULL,
        total_inc_vat_agorot BIGINT NOT NULL
      )
    `);
    await client.query(`
      ${createPrefix} ${tbl('document_lines')} (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        document_id TEXT NOT NULL,
        line_no INTEGER NOT NULL,
        description TEXT NOT NULL,
        line_total_ex_vat_agorot BIGINT NOT NULL,
        line_vat_agorot BIGINT NOT NULL
      )
    `);
    await client.query(`
      ${createPrefix} ${tbl('audit_events')} (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        event_seq BIGINT NOT NULL,
        prev_hash_hex TEXT NOT NULL,
        event_hash_hex TEXT NOT NULL,
        event_type TEXT NOT NULL,
        entity_table TEXT NOT NULL,
        entity_id TEXT NOT NULL
      )
    `);
    await client.query(`
      ${createPrefix} ${tbl('security_audit_log')} (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        chain_seq BIGINT NOT NULL,
        actor_label TEXT NOT NULL,
        resource_component TEXT NOT NULL,
        access_kind TEXT NOT NULL,
        outcome TEXT NOT NULL,
        prev_hash_hex TEXT NOT NULL,
        row_hash_hex TEXT NOT NULL
      )
    `);

    // 2. Create the 15 additional statutory verification tables + dynamic full-books verification table
    for (const extTable of EXTENDED_STATUTORY_BACKUP_TABLES) {
      await client.query(`
        ${createPrefix} ${tbl(extTable)} (
          id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          row_sha256 TEXT NOT NULL,
          row_data JSONB NOT NULL
        )
      `);
    }
    await client.query(`
      ${createPrefix} ${tbl('additional_statutory_rows')} (
        table_name TEXT NOT NULL,
        id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        row_sha256 TEXT NOT NULL,
        row_data JSONB NOT NULL,
        PRIMARY KEY (table_name, id)
      )
    `);

    // 3. Load every restored row into all 21 isolated PostgreSQL verification tables
    for (const r of snapshot.tables.journal_entries) {
      await client.query(
        `INSERT INTO ${tbl('journal_entries')}
           (id, tenant_id, fiscal_year_id, fiscal_period_id, entry_no, status, entry_mode, posting_date, doc_date, description)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [
          r.id,
          r.tenant_id,
          r.fiscal_year_id,
          r.fiscal_period_id,
          r.entry_no,
          r.status,
          r.entry_mode,
          r.posting_date,
          r.doc_date,
          r.description,
        ]
      );
    }
    for (const r of snapshot.tables.journal_lines) {
      await client.query(
        `INSERT INTO ${tbl('journal_lines')}
           (id, tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [r.id, r.tenant_id, r.journal_entry_id, r.line_no, r.account_id, r.side, r.base_amount_agorot]
      );
    }
    for (const r of snapshot.tables.documents) {
      await client.query(
        `INSERT INTO ${tbl('documents')}
           (id, tenant_id, doc_type, status, doc_no, doc_no_numeric, doc_date,
            amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [
          r.id,
          r.tenant_id,
          r.doc_type,
          r.status,
          r.doc_no,
          r.doc_no_numeric,
          r.doc_date,
          r.amount_after_discount_agorot,
          r.vat_amount_agorot,
          r.total_inc_vat_agorot,
        ]
      );
    }
    for (const r of snapshot.tables.document_lines) {
      await client.query(
        `INSERT INTO ${tbl('document_lines')}
           (id, tenant_id, document_id, line_no, description, line_total_ex_vat_agorot, line_vat_agorot)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [
          r.id,
          r.tenant_id,
          r.document_id,
          r.line_no,
          r.description,
          r.line_total_ex_vat_agorot,
          r.line_vat_agorot,
        ]
      );
    }
    for (const r of snapshot.tables.audit_events) {
      await client.query(
        `INSERT INTO ${tbl('audit_events')}
           (id, tenant_id, event_seq, prev_hash_hex, event_hash_hex, event_type, entity_table, entity_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [
          r.id,
          r.tenant_id,
          r.event_seq,
          r.prev_hash_hex,
          r.event_hash_hex,
          r.event_type,
          r.entity_table,
          r.entity_id,
        ]
      );
    }
    for (const r of snapshot.tables.security_audit_log) {
      await client.query(
        `INSERT INTO ${tbl('security_audit_log')}
           (id, tenant_id, chain_seq, actor_label, resource_component, access_kind, outcome, prev_hash_hex, row_hash_hex)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          r.id,
          r.tenant_id,
          r.chain_seq,
          r.actor_label,
          r.resource_component,
          r.access_kind,
          r.outcome,
          r.prev_hash_hex,
          r.row_hash_hex,
        ]
      );
    }

    for (const extTable of EXTENDED_STATUTORY_BACKUP_TABLES) {
      const extRows = snapshot.tables[extTable] ?? [];
      if (extRows.length === 0) continue;
      await client.query(
        `INSERT INTO ${tbl(extTable)} (id, tenant_id, row_sha256, row_data)
         SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::jsonb[])`,
        [
          extRows.map((r) => r.id),
          extRows.map((r) => r.tenant_id),
          extRows.map((r) => r.row_sha256),
          extRows.map((r) => r.row_json),
        ]
      );
    }

    const additionalTables = snapshot.additionalTables ?? {};
    const additionalTableNames = Object.keys(additionalTables).sort();
    for (const addTable of additionalTableNames) {
      const addRows = additionalTables[addTable] ?? [];
      if (addRows.length === 0) continue;
      await client.query(
        `INSERT INTO ${tbl('additional_statutory_rows')} (table_name, id, tenant_id, row_sha256, row_data)
         SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::jsonb[])`,
        [
          addTable,
          addRows.map((r) => r.id),
          addRows.map((r) => r.tenant_id),
          addRows.map((r) => r.row_sha256),
          addRows.map((r) => r.row_json),
        ]
      );
    }

    // 4. Query restored row counts directly from ALL isolated PostgreSQL tables (21 core/extended + all dynamically discovered books tables!)
    const countSelectList = ALL_STATUTORY_BACKUP_TABLES.map(
      (t) => `(SELECT COUNT(*)::int FROM ${tbl(t)}) AS ${t}`
    ).join(',\n        ');
    const countRes = await client.query<Record<StatutoryBackupTableName, number>>(
      `SELECT\n        ${countSelectList}`
    );
    const cr = countRes.rows[0]!;
    const restoredRowCounts = {} as BackupTableRowCounts;
    for (const t of ALL_STATUTORY_BACKUP_TABLES) {
      restoredRowCounts[t] = Number(cr[t]);
    }
    const addCountRes = await client.query<{ table_name: string; cnt: number }>(
      `SELECT table_name, COUNT(*)::int AS cnt FROM ${tbl('additional_statutory_rows')} GROUP BY table_name`
    );
    const addCountMap = new Map(addCountRes.rows.map((r) => [r.table_name, Number(r.cnt)]));
    for (const addTable of additionalTableNames) {
      restoredRowCounts[addTable] = addCountMap.get(addTable) ?? 0;
    }

    // 5. Read back deterministically ordered rows from ALL 21 restored tables & verify canonical SHA-256 checksums!
    const [rJeRes, rJlRes, rDocRes, rDlRes, rAeRes, rSalRes] = await Promise.all([
      client.query<SnapshotJournalEntryRow>(
        `SELECT id::text, tenant_id::text, fiscal_year_id::text, fiscal_period_id::text,
                entry_no::text, status, entry_mode, posting_date::text, doc_date::text, description
           FROM ${tbl('journal_entries')}
          ORDER BY id ASC`
      ),
      client.query<SnapshotJournalLineRow>(
        `SELECT id::text, tenant_id::text, journal_entry_id::text, line_no::int,
                account_id::text, side, base_amount_agorot::text
           FROM ${tbl('journal_lines')}
          ORDER BY journal_entry_id ASC, line_no ASC`
      ),
      client.query<SnapshotDocumentRow>(
        `SELECT id::text, tenant_id::text, doc_type::text, status, doc_no,
                doc_no_numeric::text, doc_date::text,
                amount_after_discount_agorot::text, vat_amount_agorot::text, total_inc_vat_agorot::text
           FROM ${tbl('documents')}
          ORDER BY id ASC`
      ),
      client.query<SnapshotDocumentLineRow>(
        `SELECT id::text, tenant_id::text, document_id::text, line_no::int,
                description, line_total_ex_vat_agorot::text, line_vat_agorot::text
           FROM ${tbl('document_lines')}
          ORDER BY document_id ASC, line_no ASC`
      ),
      client.query<SnapshotAuditEventRow>(
        `SELECT ae.id::text, ae.tenant_id::text, ae.event_seq::text,
                ae.prev_hash_hex, ae.event_hash_hex, ae.event_type, ae.entity_table, ae.entity_id::text
           FROM ${tbl('audit_events')} ae
          ORDER BY ae.event_seq ASC`
      ),
      client.query<SnapshotSecurityAuditRow>(
        `SELECT sal.id::text, sal.tenant_id::text, sal.chain_seq::text, sal.actor_label,
                sal.resource_component, sal.access_kind, sal.outcome, sal.prev_hash_hex, sal.row_hash_hex
           FROM ${tbl('security_audit_log')} sal
          ORDER BY sal.chain_seq ASC`
      ),
    ]);

    const restoredTableChecksums = {
      journal_entries: computeCanonicalTypedRowsSha256('journal_entries', rJeRes.rows),
      journal_lines: computeCanonicalTypedRowsSha256('journal_lines', rJlRes.rows),
      documents: computeCanonicalTypedRowsSha256('documents', rDocRes.rows),
      document_lines: computeCanonicalTypedRowsSha256('document_lines', rDlRes.rows),
      audit_events: computeCanonicalTypedRowsSha256('audit_events', rAeRes.rows),
      security_audit_log: computeCanonicalTypedRowsSha256('security_audit_log', rSalRes.rows),
    } as BackupTableChecksums;

    for (const extTable of EXTENDED_STATUTORY_BACKUP_TABLES) {
      const rExt = await client.query<SnapshotGenericJsonRow>(
        `SELECT id, tenant_id, row_data::text AS row_json, row_sha256
           FROM ${tbl(extTable)}
          ORDER BY id ASC`
      );
      for (const row of rExt.rows) {
        if (sha256HexUtf8(row.row_json) !== row.row_sha256) {
          throw new Error(
            `REG05_RESTORED_ROW_SHA256_MISMATCH: table=${extTable} id=${row.id}`
          );
        }
      }
      restoredTableChecksums[extTable] = computeCanonicalGenericRowsSha256(extTable, rExt.rows);
    }

    for (const addTable of additionalTableNames) {
      const rAdd = await client.query<SnapshotGenericJsonRow>(
        `SELECT id, tenant_id, row_data::text AS row_json, row_sha256
           FROM ${tbl('additional_statutory_rows')}
          WHERE table_name = $1
          ORDER BY row_data::text ASC`,
        [addTable]
      );
      for (const row of rAdd.rows) {
        if (sha256HexUtf8(row.row_json) !== row.row_sha256) {
          throw new Error(
            `REG05_RESTORED_ROW_SHA256_MISMATCH: table=${addTable} id=${row.id}`
          );
        }
      }
      restoredTableChecksums[addTable] = computeCanonicalGenericRowsSha256(addTable, rAdd.rows);
    }

    const restoredCanonicalSnapshotSha256Hex =
      computeAggregateSnapshotChecksum(restoredTableChecksums);

    // 6. Verify hash-chain continuity AND fetch restored chain heads from isolated PG tables
    const aeBrokenRes = await client.query<{ broken: number }>(`
      WITH ordered AS (
        SELECT event_seq, prev_hash_hex,
               LAG(event_hash_hex) OVER (ORDER BY event_seq) AS expected_prev
          FROM ${tbl('audit_events')}
      )
      SELECT COUNT(*)::int AS broken
        FROM ordered
       WHERE expected_prev IS NOT NULL AND prev_hash_hex <> expected_prev
    `);
    if (Number(aeBrokenRes.rows[0]?.broken ?? 0) > 0) {
      throw new Error('REG05_RESTORED_AUDIT_EVENTS_CHAIN_BROKEN');
    }

    const salBrokenRes = await client.query<{ broken: number }>(`
      WITH ordered AS (
        SELECT chain_seq, prev_hash_hex,
               LAG(row_hash_hex) OVER (ORDER BY chain_seq) AS expected_prev
          FROM ${tbl('security_audit_log')}
      )
      SELECT COUNT(*)::int AS broken
        FROM ordered
       WHERE expected_prev IS NOT NULL AND prev_hash_hex <> expected_prev
    `);
    if (Number(salBrokenRes.rows[0]?.broken ?? 0) > 0) {
      throw new Error('REG05_RESTORED_SECURITY_AUDIT_CHAIN_BROKEN');
    }

    const aeHeadRes = await client.query<{ event_hash_hex: string }>(
      `SELECT event_hash_hex FROM ${tbl('audit_events')} ORDER BY event_seq DESC LIMIT 1`
    );
    const salHeadRes = await client.query<{ row_hash_hex: string }>(
      `SELECT row_hash_hex FROM ${tbl('security_audit_log')} ORDER BY chain_seq DESC LIMIT 1`
    );

    const restoredAuditEventsHeadHex = aeHeadRes.rows[0]?.event_hash_hex ?? null;
    const restoredSecurityAuditHeadHex = salHeadRes.rows[0]?.row_hash_hex ?? null;
    const { headHashHex: restoredAuditChainHeadHashHex } = deriveAuditChainHeadHash(
      snapshot.tenantId,
      restoredAuditEventsHeadHex,
      restoredSecurityAuditHeadHex
    );

    // 7. Query restored ledger & document summaries directly from the restored DB tables
    const docSumRes = await client.query<{ doc_type: string; cnt: number; total_agorot: string }>(`
      SELECT doc_type, COUNT(*)::int AS cnt, COALESCE(SUM(total_inc_vat_agorot), 0)::text AS total_agorot
        FROM ${tbl('documents')}
       GROUP BY doc_type
       ORDER BY doc_type
    `);
    const glSumRes = await client.query<{ side: string; cnt: number; total_agorot: string }>(`
      SELECT side, COUNT(*)::int AS cnt, COALESCE(SUM(base_amount_agorot), 0)::text AS total_agorot
        FROM ${tbl('journal_lines')}
       GROUP BY side
       ORDER BY side
    `);

    return {
      restoredRowCounts,
      restoredTableChecksums,
      restoredCanonicalSnapshotSha256Hex,
      restoredAuditEventsHeadHex,
      restoredSecurityAuditHeadHex,
      restoredAuditChainHeadHashHex,
      restoredDocSummaryRows: docSumRes.rows,
      restoredGlSideSummaryRows: glSumRes.rows,
      isolationTarget: useDedicatedSchema ? schemaName : `pg_temp.${schemaName}_*`,
    };
  } finally {
    try {
      if (useDedicatedSchema) {
        await client.query(`DROP SCHEMA IF EXISTS ${schemaName} CASCADE`);
      } else {
        for (const base of [...ALL_STATUTORY_BACKUP_TABLES].reverse()) {
          await client.query(`DROP TABLE IF EXISTS ${tbl(base)}`);
        }
      }
    } catch {
      // Never mask original error if enclosing transaction was aborted
    }
  }
}

async function persistQuarterlyVerificationRecord(
  verifierClient: Client,
  params: {
    tenantId: string;
    taxYear: number;
    quarter: 1 | 2 | 3 | 4;
    backupDate: string;
    primaryRegionIl: string;
    offsiteRegionIl: string;
    snapshotUri: string;
    snapshotSha256: Buffer;
    restoredReportVerified: boolean;
    restoredReportSha256: Buffer;
    restoredRowCounts: BackupTableRowCounts;
    auditChainHeadHashBuf: Buffer;
    auditChainHeadHashHex: string;
    immutabilityLevel?: OffsiteImmutabilityLevel;
    wormObjectVersionId?: string | null;
    status: 'RESTORE_VERIFIED' | 'FAILED';
    actorUserId: string;
  }
): Promise<string> {
  // Check whether guarded SQL function ledger.record_quarterly_backup_verification exists
  const fnRes = await verifierClient.query<{ pronargs: number; args: string }>(
    `SELECT p.pronargs::int AS pronargs,
            pg_catalog.pg_get_function_arguments(p.oid) AS args
       FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'ledger'
        AND p.proname = 'record_quarterly_backup_verification'
      ORDER BY p.pronargs DESC
      LIMIT 1`
  );

  if (fnRes.rows.length > 0) {
    const nargs = Number(fnRes.rows[0]!.pronargs);
    if (nargs >= 16) {
      // Hardened 0011 signature (16 params, including persisted worm_object_version_id):
      const callRes = await verifierClient.query<{ id: string }>(
        `SELECT ledger.record_quarterly_backup_verification($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15,$16) AS id`,
        [
          params.tenantId,
          params.taxYear,
          params.quarter,
          params.backupDate,
          params.primaryRegionIl,
          params.offsiteRegionIl,
          params.snapshotUri,
          params.snapshotSha256,
          params.restoredReportVerified,
          params.restoredReportSha256,
          JSON.stringify(params.restoredRowCounts),
          params.auditChainHeadHashHex,
          params.status,
          params.actorUserId,
          params.immutabilityLevel ?? 'CLOUD_OBJECT_LOCK_COMPLIANCE',
          params.wormObjectVersionId ?? null,
        ]
      );
      return callRes.rows[0]!.id;
    }
    if (nargs === 15) {
      // Hardened Round 5 0011 signature (15 params, including honest worm_immutability_level):
      const callRes = await verifierClient.query<{ id: string }>(
        `SELECT ledger.record_quarterly_backup_verification($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15) AS id`,
        [
          params.tenantId,
          params.taxYear,
          params.quarter,
          params.backupDate,
          params.primaryRegionIl,
          params.offsiteRegionIl,
          params.snapshotUri,
          params.snapshotSha256,
          params.restoredReportVerified,
          params.restoredReportSha256,
          JSON.stringify(params.restoredRowCounts),
          params.auditChainHeadHashHex,
          params.status,
          params.actorUserId,
          params.immutabilityLevel ?? 'CLOUD_OBJECT_LOCK_COMPLIANCE',
        ]
      );
      return callRes.rows[0]!.id;
    }
    if (nargs === 14) {
      // Exact hardened 0011 signature (14 params):
      //   (tenant_id, tax_year, quarter, backup_date, primary_region_il, offsite_region_il,
      //    snapshot_uri, snapshot_sha256, restored_report_verified, restored_report_sha256,
      //    restored_row_counts, audit_chain_head_hash, status, actor_id)
      const callRes = await verifierClient.query<{ id: string }>(
        `SELECT ledger.record_quarterly_backup_verification($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14) AS id`,
        [
          params.tenantId,
          params.taxYear,
          params.quarter,
          params.backupDate,
          params.primaryRegionIl,
          params.offsiteRegionIl,
          params.snapshotUri,
          params.snapshotSha256,
          params.restoredReportVerified,
          params.restoredReportSha256,
          JSON.stringify(params.restoredRowCounts),
          params.auditChainHeadHashHex,
          params.status,
          params.actorUserId,
        ]
      );
      return callRes.rows[0]!.id;
    }
    if (nargs === 13) {
      const argSpecs = fnRes.rows[0]!.args.split(',').map((s) => s.trim().toLowerCase());
      const bindValues = argSpecs.map((spec, idx) => {
        if (idx === 0) return params.tenantId;
        if (idx === 1) return params.taxYear;
        if (idx === 2) return params.quarter;
        if (idx === 3) return params.backupDate;
        if (idx === 4) return params.primaryRegionIl;
        if (idx === 5) return params.offsiteRegionIl;
        if (idx === 6) return params.snapshotUri;
        if (idx === 7) return params.snapshotSha256;
        if (spec.includes('jsonb')) return JSON.stringify(params.restoredRowCounts);
        if (spec.includes('boolean')) return params.restoredReportVerified;
        if (spec.includes('bytea')) return params.auditChainHeadHashBuf;
        if (spec.includes('uuid')) return params.actorUserId;
        if (spec.includes('hash')) return params.auditChainHeadHashHex;
        if (spec.includes('status')) return params.status;
        if (idx === 8) return params.restoredReportVerified;
        if (idx === 9) return JSON.stringify(params.restoredRowCounts);
        if (idx === 10) return params.auditChainHeadHashHex;
        if (idx === 11) return params.status;
        return params.actorUserId;
      });
      const callRes = await verifierClient.query<{ id: string }>(
        `SELECT ledger.record_quarterly_backup_verification($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13) AS id`,
        bindValues
      );
      return callRes.rows[0]!.id;
    }
  }

  // Fallback ONLY when running against pre-hardening DB without record_quarterly_backup_verification()
  const res = await verifierClient.query<{ id: string }>(
    `INSERT INTO ledger.quarterly_backup_verifications (
       tenant_id, tax_year, quarter, backup_date,
       primary_region_il, offsite_region_il, snapshot_uri, snapshot_sha256,
       restore_verified_at, restored_report_verified, status, recorded_by
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now(),$9,$10,$11)
     RETURNING id`,
    [
      params.tenantId,
      params.taxYear,
      params.quarter,
      params.backupDate,
      params.primaryRegionIl,
      params.offsiteRegionIl,
      params.snapshotUri,
      params.snapshotSha256,
      params.restoredReportVerified,
      params.status,
      params.actorUserId,
    ]
  );
  return res.rows[0]!.id;
}

// ----------------------------------------------------------------------------
// Core Shared Pipeline: Real Snapshot -> AES-256-GCM -> Isolated PG Restore -> PDF/UA-1 Report
// ----------------------------------------------------------------------------

interface BackupPipelineResult {
  snapshotUri: string;
  snapshotSha256: Buffer;
  snapshotSha256Hex: string;
  rowCounts: BackupTableRowCounts;
  restoredRowCounts: BackupTableRowCounts;
  tableChecksums: BackupTableChecksums;
  restoredTableChecksums: BackupTableChecksums;
  canonicalSnapshotSha256Hex: string;
  restoredTableCount: number;
  restoredRowCount: number;
  auditChainHeadHashBuf: Buffer;
  auditChainHeadHashHex: string;
  isolationTarget: string;
  restoredReportText: string;
  restoredReportPdfBytes: Buffer;
  pdfUaTagged: boolean;
  wormMetadata?: OffsiteBackupWormMetadata;
  immutabilityLevel: OffsiteImmutabilityLevel;
}

export interface QuarterlyBackupVerificationResult {
  verificationId: string;
  snapshotUri: string;
  snapshotSha256Hex: string;
  rowCounts: BackupTableRowCounts;
  restoredRowCounts: BackupTableRowCounts;
  tableChecksums: BackupTableChecksums;
  restoredTableChecksums: BackupTableChecksums;
  canonicalSnapshotSha256Hex: string;
  restoredTableCount: number;
  restoredRowCount: number;
  auditChainHeadHashHex: string;
  restoredReportText: string;
  restoredReportPdfBytes: Buffer;
  pdfUaTagged: boolean;
  wormMetadata?: OffsiteBackupWormMetadata;
  immutabilityLevel: OffsiteImmutabilityLevel;
}

function assertValidOffsiteBackupStore(
  offsiteStore: OffsiteBackupStore | undefined,
  productionMode?: boolean,
  tenantEnv?: 'LIVE' | 'SANDBOX'
): OffsiteBackupStore {
  if (!offsiteStore) {
    throw new Error(
      'REG05_DURABLE_OFFSITE_STORE_REQUIRED: An explicit OffsiteBackupStore (DurableFsWormOffsiteBackupStore or S3ObjectLockOffsiteBackupStore) is required; silent in-memory fallback is forbidden'
    );
  }
  const isProdOrLive =
    productionMode === true || process.env.NODE_ENV === 'production' || tenantEnv === 'LIVE';
  if (isProdOrLive) {
    // REG-05 Production/LIVE Hardening: Strictly require real Cloud Object Lock COMPLIANCE store
    // (rejects InMemoryOffsiteBackupStore, duck-typed objects, AND non-WORM DurableFsWormOffsiteBackupStore!)
    if (!(offsiteStore instanceof S3ObjectLockOffsiteBackupStore)) {
      throw new Error(
        'REG05_CLOUD_OBJECT_LOCK_REQUIRED_FOR_LIVE: Production/LIVE backups require an authentic S3ObjectLockOffsiteBackupStore (COMPLIANCE mode); filesystem-only and in-memory stores are strictly rejected'
      );
    }
  }
  return offsiteStore;
}

async function queryTenantEnvironment(
  client: Client,
  tenantId: string
): Promise<'LIVE' | 'SANDBOX' | undefined> {
  const res = await client.query<{ environment: 'LIVE' | 'SANDBOX' }>(
    `SELECT environment FROM ledger.tenants WHERE id = $1 LIMIT 1`,
    [tenantId]
  );
  return res.rows[0]?.environment;
}

async function runRealEncryptedBackupAndIsolatedRestore(
  client: Client,
  params: {
    tenantId: string;
    taxpayerName: string;
    taxpayerVatId: string;
    backupKind: 'QUARTERLY' | 'ON_DEMAND';
    periodLabel: string;
    backupDate: string;
    uriSuffix: string;
    primaryRegionIl: string;
    offsiteRegionIl: string;
    s130a2ExemptionRef?: string | null;
    offsiteStore?: OffsiteBackupStore;
    productionMode?: boolean;
    tenantEnv?: 'LIVE' | 'SANDBOX';
    kmsBackupKey?: Buffer;
    kmsKeyId?: string;
    restoreClient?: Client;
  }
): Promise<BackupPipelineResult> {
  const store = assertValidOffsiteBackupStore(
    params.offsiteStore,
    params.productionMode,
    params.tenantEnv
  );
  const isProdOrLive =
    params.productionMode === true ||
    process.env.NODE_ENV === 'production' ||
    params.tenantEnv === 'LIVE';

  assertIsraeliResidencyPolicy({
    tenantLegalName: params.taxpayerName,
    tenantVatId: params.taxpayerVatId,
    dbRegion: params.primaryRegionIl,
    objectStorageRegion: params.primaryRegionIl,
    offsiteBackupRegion: params.offsiteRegionIl,
    primaryLanguage: 'he',
    s130a2ExemptionRef: params.s130a2ExemptionRef,
  });

  // 1. Read tenant's REAL statutory rows from PostgreSQL
  const extracted = await extractTenantSnapshotFromPg(client, {
    tenantId: params.tenantId,
    backupKind: params.backupKind,
    periodLabel: params.periodLabel,
    backupDate: params.backupDate,
    primaryRegionIl: params.primaryRegionIl,
    offsiteRegionIl: params.offsiteRegionIl,
  });

  // 2. Serialize deterministic snapshot & encrypt with AES-256-GCM
  const plaintext = Buffer.from(JSON.stringify(extracted.snapshot), 'utf8');
  const kmsKey = params.kmsBackupKey ?? crypto.randomBytes(32);
  const kmsKeyId =
    params.kmsKeyId ?? `arn:aws:kms:${params.offsiteRegionIl}:000000000000:key/il-erp-backup-v1`;
  const snapshotUri = `s3://il-erp-backup-${params.offsiteRegionIl}/${params.tenantId}/${params.uriSuffix}.enc`;
  const aad = `${params.tenantId}|${params.backupKind}|${params.periodLabel}|${params.primaryRegionIl}|${params.offsiteRegionIl}`;
  const createdAtIso = `${params.backupDate}T08:00:00Z`;

  const artifact = encryptBackupSnapshot({
    plaintext,
    kmsKey,
    kmsKeyId,
    uri: snapshotUri,
    offsiteRegionIl: params.offsiteRegionIl,
    aad,
    createdAtIso,
  });

  // 3. Persist encrypted snapshot to explicit offsite Israeli-region store & read it back for restore drill
  await store.putEncryptedSnapshot(artifact);
  const fetched = await store.getEncryptedSnapshot(snapshotUri);
  if (!fetched) {
    throw new Error(`REG05_OFFSITE_BACKUP_READBACK_MISSING: ${snapshotUri}`);
  }
  if (isProdOrLive && !fetched.wormMetadata) {
    throw new Error(
      `REG05_WORM_METADATA_REQUIRED: Offsite backup store read-back for '${snapshotUri}' returned null/missing wormMetadata`
    );
  }

  const decryptedPlaintext = decryptBackupSnapshot(fetched, kmsKey);
  const restoredSnapshot = JSON.parse(decryptedPlaintext.toString('utf8')) as LogicalTenantSnapshot;

  // 4. Restore decrypted snapshot into an isolated temporary PG verification schema/tables
  const restored = await restoreSnapshotIntoIsolatedPgAndVerify(
    params.restoreClient ?? client,
    restoredSnapshot
  );

  // 5. Assert 100% row-count, per-table canonical SHA-256 checksum & audit_chain_head_hash parity across ALL discovered tables!
  const allBackedUpTables = Object.keys(extracted.rowCounts).sort();
  for (const t of allBackedUpTables) {
    if (restored.restoredRowCounts[t] !== extracted.rowCounts[t]) {
      throw new Error(
        `REG05_RESTORE_PARITY_MISMATCH: table=${t} prod=${extracted.rowCounts[t]} restored=${restored.restoredRowCounts[t]}`
      );
    }
    if (restored.restoredTableChecksums[t] !== extracted.tableChecksums[t]) {
      throw new Error(
        `REG05_RESTORE_CHECKSUM_MISMATCH: table=${t} prod=${extracted.tableChecksums[t]} restored=${restored.restoredTableChecksums[t]}`
      );
    }
  }
  if (restored.restoredCanonicalSnapshotSha256Hex !== extracted.canonicalSnapshotSha256Hex) {
    throw new Error(
      `REG05_RESTORE_CHECKSUM_MISMATCH: canonical_snapshot prod=${extracted.canonicalSnapshotSha256Hex} restored=${restored.restoredCanonicalSnapshotSha256Hex}`
    );
  }
  if (
    restored.restoredAuditChainHeadHashHex !== extracted.auditChainHeadHashHex ||
    restored.restoredAuditEventsHeadHex !== extracted.auditEventsHeadHex ||
    restored.restoredSecurityAuditHeadHex !== extracted.securityAuditHeadHex
  ) {
    throw new Error(
      `REG05_RESTORE_PARITY_MISMATCH: audit_chain_head_hash prod=${extracted.auditChainHeadHashHex} restored=${restored.restoredAuditChainHeadHashHex}`
    );
  }

  const restoredTableCount = allBackedUpTables.length;
  const restoredRowCount = allBackedUpTables.reduce(
    (sum, t) => sum + (restored.restoredRowCounts[t] ?? 0),
    0
  );

  // 6. Render REAL tagged PDF/UA-1 statutory verification report from ALL 21 RESTORED database tables!
  const snapshotSha256 = Buffer.from(artifact.ciphertextSha256Hex, 'hex');
  const reportRows: string[][] = [
    ['אזור ייצור', params.primaryRegionIl, 'מאומת'],
    ['אזור גיבוי נפרד', params.offsiteRegionIl, 'מאומת'],
    ['סכמת שחזור מבודדת', restored.isolationTarget, 'שוחזר ונמחק'],
    ['טבלאות סטטוטוריות משוחזרות', `${restoredTableCount} טבלאות / ${restoredRowCount} רשומות`, '100% תאימות'],
    ['SHA-256 צפן גיבוי', artifact.ciphertextSha256Hex, 'תואם'],
    ['SHA-256 קנוני (21 טבלאות)', restored.restoredCanonicalSnapshotSha256Hex, '100% תאימות'],
    ['ראש שרשרת ביקורת', restored.restoredAuditChainHeadHashHex, '100% תאימות'],
    ...ALL_STATUTORY_BACKUP_TABLES.map((t) => [
      t,
      `${restored.restoredRowCounts[t]} (${restored.restoredTableChecksums[t].slice(0, 12)})`,
      '100% תאימות',
    ]),
  ];
  for (const ds of restored.restoredDocSummaryRows) {
    reportRows.push([`מסמכים מסוג ${ds.doc_type}`, `${ds.cnt} מסמכים`, `${(Number(ds.total_agorot) / 100).toFixed(2)} ₪`]);
  }
  for (const gs of restored.restoredGlSideSummaryRows) {
    reportRows.push([`פקודות יומן (${gs.side})`, `${gs.cnt} שורות`, `${(Number(gs.total_agorot) / 100).toFixed(2)} ₪`]);
  }

  const reportNature =
    params.backupKind === 'QUARTERLY'
      ? 'דוח אימות שחזור גיבוי רבעוני (הוראה 25(ו)(2))'
      : 'דוח אימות שחזור גיבוי יזום (הוראה 25(ו)(2))';

  const renderedReport = renderStatutoryReport(
    {
      taxpayerName: params.taxpayerName,
      taxpayerVatId: params.taxpayerVatId,
      periodLabel: params.periodLabel,
      outputNature: reportNature,
      generatedAtIso: createdAtIso,
    },
    ['פרמטר / טבלה משוחזרת', 'ערך משוחזר', 'סטטוס אימות'],
    reportRows
  );

  const pdfCheck = verifyPdfUaStructure(renderedReport.pdfBytes);
  if (
    !renderedReport.pdfUaTagged ||
    !pdfCheck.valid ||
    !renderedReport.plainText.includes(STATUTORY_REPORT_END_MARKER)
  ) {
    throw new Error('REG05_RESTORED_REPORT_FAILED_VERIFY');
  }

  return {
    snapshotUri,
    snapshotSha256,
    snapshotSha256Hex: artifact.ciphertextSha256Hex,
    rowCounts: extracted.rowCounts,
    restoredRowCounts: restored.restoredRowCounts,
    tableChecksums: extracted.tableChecksums,
    restoredTableChecksums: restored.restoredTableChecksums,
    canonicalSnapshotSha256Hex: extracted.canonicalSnapshotSha256Hex,
    restoredTableCount,
    restoredRowCount,
    auditChainHeadHashBuf: extracted.auditChainHeadHashBuf,
    auditChainHeadHashHex: extracted.auditChainHeadHashHex,
    isolationTarget: restored.isolationTarget,
    restoredReportText: renderedReport.plainText,
    restoredReportPdfBytes: renderedReport.pdfBytes,
    pdfUaTagged: renderedReport.pdfUaTagged,
    ...(fetched.wormMetadata ? { wormMetadata: fetched.wormMetadata } : {}),
    immutabilityLevel: fetched.wormMetadata?.immutabilityLevel ?? 'NONE',
  };
}

/**
 * REG-05 Instruction 25(v)(2): Executes a REAL end-to-end first-week quarterly backup:
 *   1. Queries authoritative DB `Asia/Jerusalem` execution date (unless `testClockNow` is explicitly
 *      injected for unit tests) and enforces that BOTH the execution date and `backupDate` fall
 *      inside the quarterly days 1..7 window (Jan/Apr/Jul/Oct).
 *   2. Enforces durable offsite store (`DurableFsWormOffsiteBackupStore` or `S3ObjectLockOffsiteBackupStore`)
 *      and non-null `wormMetadata` read-back in production/LIVE.
 *   3. Extracts live tenant statutory rows from PG16, encrypts with AES-256-GCM, stores offsite in Israel.
 *   4. Restores ciphertext into an isolated temporary PG schema/tables, verifies 100% row-count &
 *      audit_chain_head_hash parity, drops temp schema in `finally`.
 *   5. Renders real tagged PDF/UA-1 statutory verification report from the RESTORED rows.
 *   6. Persists proof via `ledger.record_quarterly_backup_verification(...)`.
 */
export async function executeAndVerifyQuarterlyBackup(
  client: Client,
  params: {
    tenantId: string;
    taxpayerName: string;
    taxpayerVatId: string;
    taxYear: number;
    quarter: 1 | 2 | 3 | 4;
    backupDate: string; // YYYY-MM-DD (must be day 1..7 of Jan/Apr/Jul/Oct in taxYear!)
    primaryRegionIl: string;
    offsiteRegionIl: string;
    actorUserId: string;
    s130a2ExemptionRef?: string | null;
    /** Required explicit offsite backup store (DurableFsWormOffsiteBackupStore or S3ObjectLockOffsiteBackupStore). */
    offsiteStore?: OffsiteBackupStore;
    /** When true (or NODE_ENV === 'production' or tenant is LIVE), requires DurableFsWormOffsiteBackupStore or S3ObjectLockOffsiteBackupStore. */
    productionMode?: boolean;
    /** Optional explicit clock override for unit tests / labeled CI simulation ONLY; omitted in production so DB `now()` is enforced. */
    testClockNow?: Date;
    kmsBackupKey?: Buffer;
    kmsKeyId?: string;
    /** Optional dedicated `il_erp_backup_verifier` client for recording verification row. */
    verifierClient?: Client;
    /** Optional dedicated isolated-restore PG client. */
    restoreClient?: Client;
    /** @deprecated Ignored — real snapshot is always extracted from live PostgreSQL rows. */
    snapshotPayload?: Buffer;
  }
): Promise<QuarterlyBackupVerificationResult> {
  // REG-05 Gap #15: Enforce authoritative DB Asia/Jerusalem execution date falls inside days 1..7 window!
  let authoritativeExecDate: string;
  if (params.testClockNow instanceof Date) {
    authoritativeExecDate = getAsiaJerusalemDateParts(params.testClockNow).isoDate;
  } else {
    const dbDateRes = await client.query<{ d: string }>(
      `SELECT (now() AT TIME ZONE 'Asia/Jerusalem')::date::text AS d`
    );
    authoritativeExecDate = dbDateRes.rows[0]!.d;
  }
  assertQuarterlyBackupWindow(authoritativeExecDate, params.quarter, params.taxYear);
  assertQuarterlyBackupWindow(params.backupDate, params.quarter, params.taxYear);

  // REG-05 Gap #13: Query authoritative tenant environment from PG to enforce durable store for LIVE tenants
  const tenantEnv = await queryTenantEnvironment(client, params.tenantId);
  assertValidOffsiteBackupStore(params.offsiteStore, params.productionMode, tenantEnv);

  const runNonce = crypto.randomBytes(6).toString('hex');
  const result = await runRealEncryptedBackupAndIsolatedRestore(client, {
    tenantId: params.tenantId,
    taxpayerName: params.taxpayerName,
    taxpayerVatId: params.taxpayerVatId,
    backupKind: 'QUARTERLY',
    periodLabel: `Q${params.quarter}/${params.taxYear}`,
    backupDate: params.backupDate,
    uriSuffix: `${params.taxYear}-Q${params.quarter}-${runNonce}`,
    primaryRegionIl: params.primaryRegionIl,
    offsiteRegionIl: params.offsiteRegionIl,
    s130a2ExemptionRef: params.s130a2ExemptionRef,
    offsiteStore: params.offsiteStore,
    productionMode: params.productionMode,
    tenantEnv,
    kmsBackupKey: params.kmsBackupKey,
    kmsKeyId: params.kmsKeyId,
    restoreClient: params.restoreClient,
  });

  const restoredReportSha256 = crypto
    .createHash('sha256')
    .update(result.restoredReportPdfBytes)
    .digest();

  const verificationId = await persistQuarterlyVerificationRecord(
    params.verifierClient ?? client,
    {
      tenantId: params.tenantId,
      taxYear: params.taxYear,
      quarter: params.quarter,
      backupDate: params.backupDate,
      primaryRegionIl: params.primaryRegionIl,
      offsiteRegionIl: params.offsiteRegionIl,
      snapshotUri: result.snapshotUri,
      snapshotSha256: result.snapshotSha256,
      restoredReportVerified: true,
      restoredReportSha256,
      restoredRowCounts: result.restoredRowCounts,
      auditChainHeadHashBuf: result.auditChainHeadHashBuf,
      auditChainHeadHashHex: result.auditChainHeadHashHex,
      immutabilityLevel: result.immutabilityLevel,
      wormObjectVersionId: result.wormMetadata?.versionId ?? null,
      status: 'RESTORE_VERIFIED',
      actorUserId: params.actorUserId,
    }
  );

  return {
    verificationId,
    snapshotUri: result.snapshotUri,
    snapshotSha256Hex: result.snapshotSha256Hex,
    rowCounts: result.rowCounts,
    restoredRowCounts: result.restoredRowCounts,
    tableChecksums: result.tableChecksums,
    restoredTableChecksums: result.restoredTableChecksums,
    canonicalSnapshotSha256Hex: result.canonicalSnapshotSha256Hex,
    restoredTableCount: result.restoredTableCount,
    restoredRowCount: result.restoredRowCount,
    auditChainHeadHashHex: result.auditChainHeadHashHex,
    restoredReportText: result.restoredReportText,
    restoredReportPdfBytes: result.restoredReportPdfBytes,
    pdfUaTagged: result.pdfUaTagged,
    ...(result.wormMetadata ? { wormMetadata: result.wormMetadata } : {}),
    immutabilityLevel: result.immutabilityLevel,
  };
}

/**
 * REG-05 On-Demand Backup Trigger (`POST /v1/backups/trigger` / Audit Console Screen 7 'גיבוי יזום'):
 * Executes the exact same real 21-table PostgreSQL snapshot -> AES-256-GCM offsite encryption ->
 * isolated PostgreSQL restore -> 100% row-count & canonical SHA-256 parity check -> PDF/UA-1 report
 * pipeline on any date, and persists an `ON_DEMAND_BACKUP_VERIFIED` audit record in PostgreSQL via
 * `ledger.record_on_demand_backup_verification(...)`.
 */
export async function triggerOnDemandBackup(
  client: Client,
  params: {
    tenantId: string;
    taxpayerName: string;
    taxpayerVatId: string;
    primaryRegionIl: string;
    offsiteRegionIl: string;
    actorUserId: string;
    backupDate?: string;
    s130a2ExemptionRef?: string | null;
    /** Required explicit offsite backup store (DurableFsWormOffsiteBackupStore or S3ObjectLockOffsiteBackupStore). */
    offsiteStore?: OffsiteBackupStore;
    /** When true (or NODE_ENV === 'production'), rejects InMemoryOffsiteBackupStore fail-closed. */
    productionMode?: boolean;
    kmsBackupKey?: Buffer;
    kmsKeyId?: string;
    verifierClient?: Client;
    restoreClient?: Client;
  }
): Promise<{
  runId: string;
  auditEventId: string;
  backupKind: 'ON_DEMAND';
  backupDateJerusalem: string;
  snapshotUri: string;
  snapshotSha256Hex: string;
  rowCounts: BackupTableRowCounts;
  restoredRowCounts: BackupTableRowCounts;
  tableChecksums: BackupTableChecksums;
  restoredTableChecksums: BackupTableChecksums;
  canonicalSnapshotSha256Hex: string;
  restoredTableCount: number;
  restoredRowCount: number;
  auditChainHeadHashHex: string;
  restoredReportText: string;
  restoredReportPdfBytes: Buffer;
  pdfUaTagged: boolean;
  wormMetadata?: OffsiteBackupWormMetadata;
  immutabilityLevel: OffsiteImmutabilityLevel;
}> {
  const tenantEnv = await queryTenantEnvironment(client, params.tenantId);
  assertValidOffsiteBackupStore(params.offsiteStore, params.productionMode, tenantEnv);
  const backupDateJerusalem = params.backupDate ?? getAsiaJerusalemDateParts().isoDate;
  const runId = crypto.randomUUID();
  const result = await runRealEncryptedBackupAndIsolatedRestore(client, {
    tenantId: params.tenantId,
    taxpayerName: params.taxpayerName,
    taxpayerVatId: params.taxpayerVatId,
    backupKind: 'ON_DEMAND',
    periodLabel: `גיבוי יזום ${backupDateJerusalem}`,
    backupDate: backupDateJerusalem,
    uriSuffix: `on-demand-${backupDateJerusalem}-${runId.slice(0, 8)}`,
    primaryRegionIl: params.primaryRegionIl,
    offsiteRegionIl: params.offsiteRegionIl,
    s130a2ExemptionRef: params.s130a2ExemptionRef,
    offsiteStore: params.offsiteStore,
    productionMode: params.productionMode,
    tenantEnv,
    kmsBackupKey: params.kmsBackupKey,
    kmsKeyId: params.kmsKeyId,
    restoreClient: params.restoreClient,
  });

  const reportPdfSha256Hex = crypto
    .createHash('sha256')
    .update(result.restoredReportPdfBytes)
    .digest('hex');

  const auditClient = params.verifierClient ?? client;
  const auditRes = await auditClient.query<{ audit_event_id: string }>(
    `SELECT ledger.record_on_demand_backup_verification($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) AS audit_event_id`,
    [
      params.tenantId,
      params.actorUserId,
      params.primaryRegionIl,
      params.offsiteRegionIl,
      result.snapshotSha256Hex,
      true,
      result.restoredTableCount,
      result.restoredRowCount,
      true,
      reportPdfSha256Hex,
    ]
  );
  const auditEventId = auditRes.rows[0]!.audit_event_id;

  return {
    runId,
    auditEventId,
    backupKind: 'ON_DEMAND',
    backupDateJerusalem,
    snapshotUri: result.snapshotUri,
    snapshotSha256Hex: result.snapshotSha256Hex,
    rowCounts: result.rowCounts,
    restoredRowCounts: result.restoredRowCounts,
    tableChecksums: result.tableChecksums,
    restoredTableChecksums: result.restoredTableChecksums,
    canonicalSnapshotSha256Hex: result.canonicalSnapshotSha256Hex,
    restoredTableCount: result.restoredTableCount,
    restoredRowCount: result.restoredRowCount,
    auditChainHeadHashHex: result.auditChainHeadHashHex,
    restoredReportText: result.restoredReportText,
    restoredReportPdfBytes: result.restoredReportPdfBytes,
    pdfUaTagged: result.pdfUaTagged,
    ...(result.wormMetadata ? { wormMetadata: result.wormMetadata } : {}),
    immutabilityLevel: result.immutabilityLevel,
  };
}

// ----------------------------------------------------------------------------
// Broadened REG-06 Marketing Copy Validator (Hebrew + English)
// ----------------------------------------------------------------------------

const PROHIBITED_ITA_APPROVAL_HE_RE =
  /(מאושרת?|אושרה?|אושר|באישור|מוסמכת?|הוסמכה?|הוסמך)\s*(ע["״׳']?י|על\s*ידי)?\s*רשות\s*המס(ים)?/i;

const PROHIBITED_ITA_APPROVAL_EN_RE =
  /(approved|certified|endorsed)\s+by\s+(the\s+)?(israel\s+)?tax\s+authority/i;

/**
 * REG-06 Marketing Wording Guard:
 * Rejects ALL Hebrew & English ITA approval/certification/endorsement claims
 * ("מאושרת/מאושר/אושרה/באישור/מוסמכת/הוסמכה ע"י/על ידי רשות המסים",
 * "Approved/Certified/Endorsed by the Israel Tax Authority") and requires
 * the lawful registration statement "רשומה במרשם התוכנות של רשות המסים".
 */
export function validateRegistrationMarketingCopy(text: string): {
  valid: boolean;
  reason?: string;
} {
  if (PROHIBITED_ITA_APPROVAL_HE_RE.test(text) || PROHIBITED_ITA_APPROVAL_EN_RE.test(text)) {
    return {
      valid: false,
      reason:
        'REG06_PROHIBITED_MARKETING_CLAIM: Prohibited ITA approval/certification claim — use ONLY "רשומה במרשם התוכנות של רשות המסים (תעודה מס\' X)"',
    };
  }
  if (!/רשומה\s+במרשם\s+התוכנות\s+של\s+רשות\s+המס/.test(text)) {
    return {
      valid: false,
      reason:
        'REG06_MISSING_STANDARD_REGISTRATION_PHRASE: Must state "רשומה במרשם התוכנות של רשות המסים"',
    };
  }
  return { valid: true };
}
