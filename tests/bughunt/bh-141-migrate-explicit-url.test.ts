// BH-141: scripts/migrate.ts chose a database for the user.
//   DEFAULT_ADMIN_URL = process.env.DATABASE_ADMIN_URL ?? 'postgresql://postgres@localhost:5439/il_erp_kernel', and
//   runMigrations(adminUrl = DEFAULT_ADMIN_URL). `npm run db:migrate` with no environment variable logged in to the owner
//   development DB as the admin user (twice in the bug hunt: it stopped on a checksum mismatch only by luck).
// Fix: scripts/migrate.ts has no default admin URL. runMigrations takes a required URL and refuses a missing or blank one
// before it opens a connection. The command-line entry reads DATABASE_ADMIN_URL; when it is unset or blank it prints one
// line (what to set, with a placeholder DB name) and exits non-zero before it opens any connection.
// Unchanged: DEFAULT_GATEWAY_URL (imported by four cut-over scripts; report-only in this round).
//
// The command-line runs are spawned with a clean environment (no DATABASE_*, no PG*) and a preload
// (bh-141-no-connect-guard.mjs) that stops the process with exit code 97 at the first socket connect. So no run of this
// file can reach a database by a default, also on the code before the fix. Synthetic data only.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { afterAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import * as migrate from '../../scripts/migrate.js';
import { adminDbUrl, dropTestDatabase, physicalDbName } from '../ring1/db-harness.js';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const MIGRATE = path.join(ROOT, 'scripts', 'migrate.ts');
const GUARD = path.join(import.meta.dirname, 'bh-141-no-connect-guard.mjs');
const GUARD_EXIT = 97;
const GUARD_MARK = 'BH141_GUARD_CONNECT_ATTEMPT';
const DB = 'bh141_migrate_explicit_url';

/** A minimal environment: no DATABASE_*, no PG*, nothing inherited that could name a database. */
function cleanEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: process.env.HOME ?? '/tmp', ...extra };
}

/** Runs the command-line entry of scripts/migrate.ts (as `npm run db:migrate` does) under the no-connect guard. */
function runCli(env: NodeJS.ProcessEnv) {
  return spawnSync(process.execPath, ['--import', 'tsx', '--import', GUARD, MIGRATE], {
    cwd: ROOT, env, encoding: 'utf8', timeout: 60_000,
  });
}

/** Calls runMigrations(arg) in a child process under the no-connect guard; prints REJECTED:<message> or RESOLVED. */
function runApi(argSource: string) {
  const code = `import(${JSON.stringify(MIGRATE)}).then((m) => m.runMigrations(${argSource}))`
    + `.then(() => console.log('RESOLVED'), (e) => console.log('REJECTED:' + e.message));`;
  return spawnSync(process.execPath, ['--import', 'tsx', '--import', GUARD, '--input-type=module', '-e', code], {
    cwd: ROOT, env: cleanEnv(), encoding: 'utf8', timeout: 60_000,
  });
}

function expectRefusedWithoutConnect(r: ReturnType<typeof runCli>): void {
  const out = `${r.stdout}${r.stderr}`;
  expect(out, 'the script must not open a connection').not.toContain(GUARD_MARK);
  expect(r.status, out).not.toBe(GUARD_EXIT);
  expect(r.status, out).not.toBe(0);
  expect(r.status, out).not.toBeNull();
  const lines = r.stderr.trim().split('\n').filter((l) => l.trim() !== '');
  expect(lines, 'exactly one line on stderr').toHaveLength(1);
  expect(lines[0]).toContain('DATABASE_ADMIN_URL');
  expect(lines[0]).toMatch(/postgresql:\/\/\S+\/<[a-z_]+>/);
  expect(out, 'the message must not name the owner DB').not.toContain('il_erp_kernel');
  expect(r.stdout.trim()).toBe('');
}

describe('BH-141 scripts/migrate.ts never chooses a database', () => {
  afterAll(async () => {
    await dropTestDatabase(DB);
  }, 60_000);

  it('the guard itself sees a connect: with DATABASE_ADMIN_URL set the entry uses exactly that URL', () => {
    // Port 1 on loopback: the guard stops the process before the connect, so nothing is reached.
    const r = runCli(cleanEnv({ DATABASE_ADMIN_URL: 'postgresql://postgres@127.0.0.1:1/bh141_placeholder_never' }));
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(GUARD_EXIT);
    expect(r.stderr).toContain(GUARD_MARK);
    expect(r.stderr).toContain('127.0.0.1');
    expect(r.stderr).not.toContain('5439');
  });

  it('DATABASE_ADMIN_URL unset: one line, non-zero exit, no connection attempt', () => {
    expectRefusedWithoutConnect(runCli(cleanEnv()));
  });

  it('DATABASE_ADMIN_URL empty or blank: the same refusal', () => {
    expectRefusedWithoutConnect(runCli(cleanEnv({ DATABASE_ADMIN_URL: '' })));
    expectRefusedWithoutConnect(runCli(cleanEnv({ DATABASE_ADMIN_URL: '   ' })));
  });

  it('runMigrations refuses a missing or blank URL before it opens a connection', () => {
    for (const arg of ['undefined', "''", "'  '"]) {
      const r = runApi(arg);
      const out = `${r.stdout}${r.stderr}`;
      expect(out, `runMigrations(${arg}) must not open a connection`).not.toContain(GUARD_MARK);
      expect(r.status, out).toBe(0);
      expect(r.stdout.trim()).toMatch(/^REJECTED:.*admin URL/);
      expect(out).not.toContain('il_erp_kernel');
    }
  });

  it('the module has no default admin URL; the URL parameter is required; DEFAULT_GATEWAY_URL is kept', () => {
    expect(Object.keys(migrate)).not.toContain('DEFAULT_ADMIN_URL');
    expect(migrate.runMigrations.length).toBe(1);
    expect(typeof migrate.DEFAULT_GATEWAY_URL).toBe('string');
    // Type level: a call with no URL does not compile (npm run typecheck fails on an unused @ts-expect-error).
    // @ts-expect-error BH-141: runMigrations needs an explicit admin URL
    const noUrl = () => migrate.runMigrations();
    expect(typeof noUrl).toBe('function');
  });

  it('runMigrations with an explicit URL of a scratch DB applies every migration, then none', async () => {
    const maint = new Client({ connectionString: adminDbUrl('postgres') });
    await maint.connect();
    try {
      await maint.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
        [physicalDbName(DB)]);
      await maint.query(`DROP DATABASE IF EXISTS ${physicalDbName(DB)}`);
      await maint.query(`CREATE DATABASE ${physicalDbName(DB)}`);
    } finally {
      await maint.end();
    }
    const files = fs.readdirSync(path.join(ROOT, 'db', 'migrations')).filter((f) => f.endsWith('.sql')).sort();
    const applied = await migrate.runMigrations(adminDbUrl(DB));
    expect(applied).toEqual(files);
    expect(await migrate.runMigrations(adminDbUrl(DB))).toEqual([]);

    const c = new Client({ connectionString: adminDbUrl(DB) });
    await c.connect();
    try {
      const n = await c.query<{ n: string; db: string }>(
        `SELECT count(*)::text AS n, current_database() AS db FROM public.schema_migrations`);
      expect(n.rows[0]?.n).toBe(String(files.length));
      expect(n.rows[0]?.db).toBe(physicalDbName(DB));
    } finally {
      await c.end();
    }
  }, 600_000);
});
