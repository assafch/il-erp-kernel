// BH-141 preload (node --import). Any socket connect in this process (TCP or Unix socket, so any PostgreSQL login)
// writes one marker line to stderr and ends the process with exit code 97 before the connect starts.
// The test that spawns scripts/migrate.ts with this preload can then prove "no connection attempt" without a server,
// and an unfixed script that falls back to a default URL is stopped before it reaches any database.
import fs from 'node:fs';
import net from 'node:net';

net.Socket.prototype.connect = function bh141GuardConnect(...args) {
  const target = args.map((a) => (typeof a === 'function' ? '<fn>' : a));
  fs.writeSync(2, `BH141_GUARD_CONNECT_ATTEMPT ${JSON.stringify(target)}\n`);
  process.exit(97);
};
