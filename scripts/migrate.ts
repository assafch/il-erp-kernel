import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { Client } from 'pg';

// BH-141: there is no default admin URL. A migration run applies DDL as the admin user, so the caller must name the
// database (runMigrations(url); the command line reads DATABASE_ADMIN_URL). A tool never chooses a database for the user.
export const MISSING_ADMIN_URL_MESSAGE =
  'migrate: DATABASE_ADMIN_URL is not set. Set it to the admin URL of the target database, for example ' +
  'DATABASE_ADMIN_URL=postgresql://postgres@localhost:5439/<your_scratch_db> npm run db:migrate. No database was opened.';

export const DEFAULT_GATEWAY_URL =
  process.env.DATABASE_URL ?? 'postgresql://il_erp_gateway:il_erp_gateway_dev@localhost:5439/il_erp_kernel';

export async function runMigrations(adminUrl: string): Promise<string[]> {
  // Also at run time (tsx does not typecheck): an undefined or blank URL would make pg fall back to PG* or its defaults.
  if (typeof adminUrl !== 'string' || adminUrl.trim() === '') {
    throw new Error('runMigrations needs an explicit admin URL (no default database); no connection was opened.');
  }
  const migrationsDir = path.resolve(import.meta.dirname, '..', 'db', 'migrations');
  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const client = new Client({ connectionString: adminUrl });
  await client.connect();
  const applied: string[] = [];

  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS public.schema_migrations (
        filename   TEXT PRIMARY KEY,
        sha256     TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    const existingRes = await client.query<{ filename: string; sha256: string }>(
      'SELECT filename, sha256 FROM public.schema_migrations'
    );
    const existing = new Map(existingRes.rows.map((r) => [r.filename, r.sha256]));

    for (const file of files) {
      const fullPath = path.join(migrationsDir, file);
      const sql = fs.readFileSync(fullPath, 'utf8');
      const sha = crypto.createHash('sha256').update(sql).digest('hex');

      const prevSha = existing.get(file);
      if (prevSha) {
        if (prevSha !== sha) {
          throw new Error(`Migration checksum mismatch for ${file}: expected ${prevSha}, got ${sha}`);
        }
        continue;
      }

      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query(
          'INSERT INTO public.schema_migrations (filename, sha256) VALUES ($1, $2)',
          [file, sha]
        );
        await client.query('COMMIT');
        applied.push(file);
      } catch (err) {
        await client.query('ROLLBACK');
        throw new Error(`Failed applying migration ${file}: ${(err as Error).message}`, { cause: err });
      }
    }
  } finally {
    await client.end();
  }

  return applied;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const adminUrl = (process.env.DATABASE_ADMIN_URL ?? '').trim();
  if (adminUrl === '') {
    console.error(MISSING_ADMIN_URL_MESSAGE);
    process.exit(2);
  }
  runMigrations(adminUrl)
    .then((applied) => {
      console.log(applied.length ? `Applied migrations: ${applied.join(', ')}` : 'All migrations already applied.');
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
