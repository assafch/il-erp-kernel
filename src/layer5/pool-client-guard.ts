// BH-71: pg-pool removes its own 'error' listener from a client while the client is checked out. When the database ends
// the connection of a checked-out client (pg_terminate_backend, a failover, a network drop), pg emits 'error' on the
// client; with no listener Node throws an unhandled 'error' event and the whole server process ends.
// guardPoolClient() attaches a listener for the time of the checkout. The pending (or next) query rejects as usual, and
// the request fails through its normal error path. The returned function releases the client: a client whose
// connection was lost is released with the error, so the pool destroys it instead of reusing it.
//
// BH-89: every checkout of the kernel uses the guard, the request path too (withRequest in gateway.ts). The release
// function also takes the request's own error: a query that failed because the connection is gone may reject before
// pg emits 'error', and the client must still be destroyed, never handed to the next request.
// BH-90: pg-pool re-emits on the Pool the 'error' of an IDLE client whose connection the database ended. With no
// listener on the Pool the process ends. guardPool() attaches one listener per Pool (idempotent): it logs the loss and
// the pool drops the dead client by itself, so the next checkout opens a new connection. createRestServer,
// createConsoleServer and withRequest guard the pool they are given; createGuardedPool() builds a guarded pool.
// One-shot clients (new Client(...)) that a server opens for one transaction use guardClient() before connect().
import pg, { type Client, type Pool, type PoolClient, type PoolConfig } from 'pg';

export interface PoolClientWatch {
  /** the connection error pg emitted on the client during this checkout, if any */
  lost(): Error | null;
  /** releases the client once; with an error (or after a lost connection) the pool destroys it */
  release(err?: unknown): void;
}

export function watchPoolClient(c: PoolClient): PoolClientWatch {
  let lost: Error | null = null;
  const onError = (err: Error): void => {
    lost ??= err;
  };
  c.on('error', onError);
  let released = false;
  return {
    lost: () => lost,
    release: (err?: unknown) => {
      if (released) return;
      released = true;
      // a dead connection keeps the listener: pg can emit a second 'error' when the socket closes
      if (lost === null && err === undefined) c.removeListener('error', onError);
      const destroyWith = lost ?? (err === undefined ? undefined : err instanceof Error ? err : new Error(String(err)));
      c.release(destroyWith);
    },
  };
}

export function guardPoolClient(c: PoolClient): (err?: unknown) => void {
  const w = watchPoolClient(c);
  return (err?: unknown) => w.release(err);
}

const guardedPools = new WeakSet<Pool>();

/** Attaches the idle-client 'error' listener to `pool` once (BH-90) and returns `pool`. */
export function guardPool(pool: Pool, label: string): Pool {
  if (guardedPools.has(pool)) return pool;
  guardedPools.add(pool);
  pool.on('error', (err: Error) => {
    process.stderr.write(`[${label}] idle database connection lost: ${err.message}\n`);
  });
  return pool;
}

/** A pg.Pool with the idle-client 'error' listener already attached (BH-90). */
export function createGuardedPool(config: PoolConfig, label: string): Pool {
  return guardPool(new pg.Pool(config), label);
}

/** Attaches an 'error' listener to a one-shot client (call it before connect()) and returns `c` (BH-89). */
export function guardClient<C extends Client>(c: C, label: string): C {
  let reported = false;
  c.on('error', (err: Error) => {
    if (reported) return;
    reported = true;
    process.stderr.write(`[${label}] database connection lost: ${err.message}\n`);
  });
  return c;
}
