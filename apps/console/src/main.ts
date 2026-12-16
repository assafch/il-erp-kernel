// Starts the console on 127.0.0.1 only. DATABASE_URL = the il_erp_gateway login; DATABASE_ADMIN_URL only for the DEV login.
// CONSOLE_DEV_LOGIN_TENANT=<uuid> (opt-in, needs CONSOLE_DEV_LOGIN=1): the DEV login may also open that one test-copy tenant.
// CONSOLE_OIDC_* / CONSOLE_RP_ID / CONSOLE_PUBLIC_ORIGIN / CONSOLE_TENANT_ID: the real login (docs/console-login.md).
import { createGuardedPool } from '../../../src/layer5/pool-client-guard.js';
import { realLoginFromEnv } from './config.js';
import { createConsoleServer } from './server.js';

const url = process.env.DATABASE_URL;
if (!url) throw new Error('DATABASE_URL (il_erp_gateway) is required');
// BH-90 (C-07): the pool logs an idle connection that the database ends (restart, failover) and keeps the process up
const pool = createGuardedPool({ connectionString: url, max: 8 }, 'console');
const realLogin = realLoginFromEnv();
const server = createConsoleServer({ pool, adminUrl: process.env.DATABASE_ADMIN_URL, realLogin });
const port = Number(process.env.CONSOLE_PORT ?? 8790);
server.listen(port, '127.0.0.1', () => {
  const testTenant = process.env.CONSOLE_DEV_LOGIN_TENANT?.trim();
  console.log(`console: http://localhost:${port}/login${realLogin ? `  [real login: ${realLogin.origin}]` : ''}${realLogin?.ownerBind ? '  [OWNER BINDING OPEN: /bind]' : ''}${process.env.CONSOLE_DEV_LOGIN === '1' ? '  [DEV login ON]' : ''}${testTenant ? `  [DEV login also opens test-copy tenant ${testTenant}]` : ''}`);
});
const stop = () => server.close(() => void pool.end().then(() => process.exit(0)));
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
