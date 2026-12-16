// Leaf module shared by rest.ts, mcp.ts and every route module (src/layer6/<lane>/...). It imports no other gateway
// file at runtime, so a lane module can import it without creating an import cycle through rest.ts.
import { z } from 'zod';
import { ProblemError } from './errors.js';
import type { Operation } from './operations.js';

export const UUID = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';

export interface Route {
  method: 'GET' | 'POST' | 'PUT';
  pattern: RegExp;
  op: Operation;
  status?: number;
  input(params: string[], query: URLSearchParams, body: Record<string, unknown>): Record<string, unknown>;
}

/**
 * One lane's contribution to the gateway. rest.ts serves `routes`; mcp.ts turns every operation with `mcp: true`
 * (not GATEWAY-scoped, not consoleOnly, not on the MCP hard-blocklist) into a tool. A lane lists its module once in
 * src/layer5/route-modules.ts and never edits rest.ts, mcp.ts or operations.ts.
 */
export interface RouteModule {
  /** short unique id, e.g. 'l6-iam' */
  name: string;
  operations: Record<string, Operation>;
  routes: Route[];
}

/** PostgreSQL integer (int4) bounds. */
export const INT32_MIN = -2_147_483_648;
export const INT32_MAX = 2_147_483_647;

/**
 * BH-119: an integer for an int4 argument or column. A JSON number above 2^31-1 (z.int() alone takes any safe integer)
 * reached the database and failed there ('value "..." is out of range for type integer'). Refused here with 400.
 */
export const int32 = () => z.int().min(INT32_MIN).max(INT32_MAX);

/**
 * BH-119: a required text with at least `min` characters that are not white space (the database CHECKs use
 * length(btrim(x)) >= min). A blank value is refused here with 400; a value is never trimmed or changed.
 */
export const nonBlank = (max: number, min = 1) =>
  z.string().max(max).refine((s) => s.trim().length >= min,
    min === 1 ? 'must not be blank' : `must hold at least ${min} characters that are not white space`);

export const fromQuery = (q: URLSearchParams, keys: string[], ints: string[] = []) => {
  const o: Record<string, unknown> = {};
  for (const [k, v] of q) {
    if (!keys.includes(k)) throw new ProblemError(400, 'VALIDATION_FAILED', `unknown query parameter ${k}`);
    o[k] = ints.includes(k) ? (/^-?\d+$/.test(v) ? Number(v) : v) : v;
  }
  return o;
};

export const refuseDryRun = (q: URLSearchParams, body: Record<string, unknown>) => {
  if (q.has('dry_run') || 'dry_run' in body) {
    throw new ProblemError(400, 'DRY_RUN_NOT_SUPPORTED', 'use POST /v1/previews/{action} instead of dry_run');
  }
};
