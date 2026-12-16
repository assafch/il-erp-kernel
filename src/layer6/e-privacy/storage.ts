// Zero Public Attachment URLs (§5.2.3, regulation 14 / PRIV-05). The gateway never returns a storage URL. It returns a
// single-use grant token (ledger.privacy_issue_attachment_download, TTL <= 120 s). The download edge redeems the token
// (ledger.privacy_redeem_download_grant, role il_erp_gateway) and asks an ObjectSigner for a pre-signed URL that expires
// no later than the grant. Production plugs a real signer (S3 / GCS) in here; this file has only a local stub, which
// never calls the network.
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { Pool } from 'pg';
import { guardPoolClient } from '../../layer5/pool-client-guard.js';
import { ProblemError } from '../../layer5/errors.js';

export const MAX_DOWNLOAD_TTL_SECONDS = 120;

export interface SignedUrl {
  url: string;
  expiresAt: Date;
}

export interface ObjectSigner {
  /** A pre-signed GET URL for one object. ttlSeconds is 1..MAX_DOWNLOAD_TTL_SECONDS. */
  presign(objectUri: string, ttlSeconds: number, now?: Date): Promise<SignedUrl>;
}

/** Local stub: HMAC-signed URLs on a host that cannot resolve. Tests verify and expire them offline. */
export class LocalStubSigner implements ObjectSigner {
  constructor(private readonly key: Buffer, private readonly host = 'objects.storage.invalid') {}

  async presign(objectUri: string, ttlSeconds: number, now = new Date()): Promise<SignedUrl> {
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > MAX_DOWNLOAD_TTL_SECONDS) {
      throw new ProblemError(400, 'TTL_OUT_OF_RANGE', `ttl must be 1..${MAX_DOWNLOAD_TTL_SECONDS} seconds`);
    }
    const m = /^(s3|gs|vault):\/\/([a-z0-9][a-z0-9._-]{1,62})\/(.+)$/.exec(objectUri);
    if (!m) throw new ProblemError(422, 'OBJECT_URI_INVALID', 'object uri must be s3://, gs:// or vault://bucket/key');
    const expiresAt = new Date(Math.floor(now.getTime() / 1000) * 1000 + ttlSeconds * 1000);
    const exp = Math.floor(expiresAt.getTime() / 1000);
    const path = `/${m[2]}/${m[3]!.split('/').map(encodeURIComponent).join('/')}`;
    const sig = this.sign(path, exp);
    return { url: `https://${this.host}${path}?X-Expires=${exp}&X-Signature=${sig}`, expiresAt };
  }

  /** What the stub object store does on GET: a URL without a valid, unexpired signature is refused (403). */
  verify(url: string, now = new Date()): boolean {
    const u = new URL(url);
    const exp = Number(u.searchParams.get('X-Expires'));
    const sig = u.searchParams.get('X-Signature') ?? '';
    if (u.host !== this.host || !Number.isInteger(exp) || exp * 1000 <= now.getTime()) return false;
    const want = Buffer.from(this.sign(u.pathname, exp), 'hex');
    const got = Buffer.from(sig, 'hex');
    return got.length === want.length && timingSafeEqual(got, want);
  }

  private sign(path: string, exp: number): string {
    return createHmac('sha256', this.key).update(`GET\n${path}\n${exp}`).digest('hex');
  }
}

/**
 * The download edge: redeem a grant token once and sign the object for the time the grant has left (max 120 s).
 * `pool` connects as il_erp_gateway. An unknown, used or expired token -> 403 DOWNLOAD_FORBIDDEN.
 */
export async function redeemDownload(pool: Pool, token: string, signer: ObjectSigner, now = new Date()): Promise<SignedUrl> {
  if (!/^[0-9a-f]{96}$/.test(token)) throw new ProblemError(403, 'DOWNLOAD_FORBIDDEN', 'invalid token');
  const c = await pool.connect();
  const release = guardPoolClient(c); // BH-71
  try {
    await c.query('BEGIN');
    let row: { object_uri: string | null; expires_at: Date } | undefined;
    try {
      row = (await c.query<{ object_uri: string | null; expires_at: Date }>(
        'SELECT object_uri, expires_at FROM ledger.privacy_redeem_download_grant($1::text)', [token])).rows[0];
    } catch (e) {
      await c.query('ROLLBACK');
      if ((e as { code?: string }).code === 'L5403') throw new ProblemError(403, 'DOWNLOAD_FORBIDDEN', 'unknown, used or expired token');
      throw e;
    }
    await c.query('COMMIT');
    if (!row?.object_uri) throw new ProblemError(404, 'NOT_FOUND', 'no stored object for this grant');
    const left = Math.floor((row.expires_at.getTime() - now.getTime()) / 1000);
    if (left < 1) throw new ProblemError(403, 'DOWNLOAD_FORBIDDEN', 'grant expired');
    return signer.presign(row.object_uri, Math.min(left, MAX_DOWNLOAD_TTL_SECONDS), now);
  } finally {
    release();
  }
}
