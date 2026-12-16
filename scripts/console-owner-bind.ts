/**
 * One-time owner binding, step 1 of 2 (docs/console-login.md). Prepares the binding of a real OIDC identity and a
 * WebAuthn key to the existing OWNER user that was created without OIDC (e.g. by scripts/load-history.ts).
 *
 *   DATABASE_ADMIN_URL=postgres://... npx tsx scripts/console-owner-bind.ts --tenant <uuid> --issuer <https url> --jwks <https url> [--user <uuid>]
 *
 * It:
 *   1. registers the OIDC issuer (ledger.l6a_register_oidc_issuer, as il_erp_vendor_admin) when it is not registered yet;
 *   2. checks that the user is an active OWNER of the tenant with no OIDC identity yet (default: the only such OWNER);
 *   3. prints a random one-time bind code and the environment lines for the console.
 * Step 2 runs in the browser: start the console with those lines, open /bind, enter the code, sign in at the IdP and
 * register a WebAuthn key. ledger.l6a_migrate_legacy_user_to_oidc and ledger.l6a_enroll_complete then commit together.
 * The database refuses a second binding (L6A_ALREADY_BOUND). No network calls: the JWKS URL is stored, not fetched.
 */
import { randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import pg from 'pg';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
}

export async function prepareOwnerBind(adminUrl: string, o: { tenantId: string; issuer: string; jwksUri: string; userId?: string }) {
  if (!UUID.test(o.tenantId)) throw new Error('--tenant must be a UUID');
  if (o.userId && !UUID.test(o.userId)) throw new Error('--user must be a UUID');
  for (const [k, u] of [['--issuer', o.issuer], ['--jwks', o.jwksUri]] as const) {
    if (!/^https:\/\/[^\s/]+/.test(u)) throw new Error(`${k} must be an https URL`);
  }
  const c = new pg.Client({ connectionString: adminUrl });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [o.tenantId]);
    const owners = (await c.query<{ id: string; bound: boolean }>(
      `SELECT id::text, global_identity_id IS NOT NULL AS bound FROM ledger.users
        WHERE tenant_id = $1 AND role = 'OWNER' AND is_active AND NOT is_system AND offboarded_at IS NULL
          AND ($2::uuid IS NULL OR id = $2::uuid)`,
      [o.tenantId, o.userId ?? null])).rows;
    const free = owners.filter((u) => !u.bound);
    if (o.userId && owners.length === 0) throw new Error('that user is not an active OWNER of this tenant');
    if (owners.length > 0 && free.length === 0) throw new Error('L6A_ALREADY_BOUND: the OWNER already has an OIDC identity');
    if (free.length !== 1) throw new Error(`expected exactly one unbound active OWNER, found ${free.length}; pass --user`);
    const known = ((await c.query('SELECT 1 FROM ledger.oidc_issuers WHERE issuer = $1', [o.issuer])).rowCount ?? 0) > 0;
    if (!known) {
      await c.query('SET LOCAL ROLE il_erp_vendor_admin');
      await c.query('SELECT ledger.l6a_register_oidc_issuer($1, $2, $3)', [o.issuer, o.jwksUri, o.tenantId]);
      await c.query('RESET ROLE');
    }
    await c.query('COMMIT');
    return { userId: free[0]!.id, issuerRegistered: !known, code: randomBytes(24).toString('base64url') };
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    await c.end();
  }
}

async function main() {
  const adminUrl = process.env.DATABASE_ADMIN_URL;
  if (!adminUrl) throw new Error('DATABASE_ADMIN_URL is required');
  const tenantId = arg('tenant') ?? '';
  const issuer = arg('issuer') ?? '';
  const jwksUri = arg('jwks') ?? '';
  const r = await prepareOwnerBind(adminUrl, { tenantId, issuer, jwksUri, userId: arg('user') });
  console.log(r.issuerRegistered ? `registered OIDC issuer ${issuer}` : `OIDC issuer ${issuer} was already registered`);
  console.log('\nAdd these lines to the console environment for ONE start, open <origin>/bind, then remove them:\n');
  console.log(`CONSOLE_OWNER_BIND_USER=${r.userId}`);
  console.log(`CONSOLE_OWNER_BIND_CODE=${r.code}`);
  console.log('\nThe code is shown only here. Five wrong codes close /bind until the next start.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e: unknown) => {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  });
}
