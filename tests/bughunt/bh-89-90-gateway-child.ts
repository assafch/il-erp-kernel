// Child process of tests/bughunt/bh-89-90-91-lost-connection-and-length.test.ts (BH-89, BH-90).
// It builds a server exactly as a deployment would: a bare pg.Pool on the il_erp_gateway login, with no error listener
// of its own, and the REST gateway (createRestServer) or the console (createConsoleServer) on top. The test ends
// database connections of this process and checks that the process stays up and keeps serving.
// Env: BH89_DB_URL (the gateway login URL of the test DB), BH89_SERVER = 'rest' | 'console'.
// BH-129: the process prints its own pid next to the port (the test checks that this pid is gone after it stops the
// child), and it ends when its stdin closes: the test holds the other end of that pipe, so a test runner that dies
// (or is stopped) never leaves a server process and its database logins behind.
import type { AddressInfo } from 'node:net';
import pg from 'pg';
import { createConsoleServer } from '../../apps/console/src/server.js';
import { createRestServer } from '../../src/layer5/rest.js';

const url = process.env.BH89_DB_URL;
if (!url) throw new Error('BH89_DB_URL is required');
const pool = new pg.Pool({ connectionString: url, max: 8 });
const server = process.env.BH89_SERVER === 'console'
  ? createConsoleServer({ pool, devLogin: false, trustedProxies: [], realLogin: null })
  : createRestServer({ pool, securityDrainIntervalMs: 0, trustedProxies: [] });
server.listen(0, '127.0.0.1', () => {
  process.stdout.write(`PORT ${(server.address() as AddressInfo).port} PID ${process.pid}\n`);
});
// BH-129: the parent closed the pipe (it stopped this child, or it is gone) -> end now
process.stdin.on('end', () => process.exit(0));
process.stdin.on('close', () => process.exit(0));
process.stdin.on('error', () => process.exit(0));
process.stdin.resume();
