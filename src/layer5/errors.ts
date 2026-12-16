// RFC 9457 problem details + the database error contract from 0096:
//   SQLSTATE 'L5' || <HTTP status>, message '<STABLE_CODE>: <detail>'.
// Tenant isolation: every 42501 and every P0002 becomes the same 404 so a caller cannot tell
// "exists in another tenant" from "does not exist".

export interface Problem {
  type: string;
  title: string;
  status: number;
  code: string;
  detail?: string;
  instance?: string;
  errors?: unknown;
}

export class ProblemError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    detail?: string,
    readonly extra?: { errors?: unknown },
  ) {
    super(detail ?? code);
  }
  toProblem(instance?: string): Problem {
    return {
      type: `urn:il-erp:problem:${this.code.toLowerCase().replace(/_/g, '-')}`,
      title: this.code,
      status: this.status,
      code: this.code,
      ...(this.message && this.message !== this.code ? { detail: this.message } : {}),
      ...(instance ? { instance } : {}),
      ...(this.extra?.errors ? { errors: this.extra.errors } : {}),
    };
  }
}

const NOT_FOUND = () => new ProblemError(404, 'NOT_FOUND', 'resource not found');

/** BH-119: fixed details for the 422 classes whose raw pg message would name relations, constraints or SQL types. */
const FIXED_422_DETAIL: Readonly<Record<string, string>> = {
  '23514': 'a value breaks a rule of its field',
  '22P02': 'a value does not have the format of its field',
  '22003': 'a number is out of the range of its field',
  '23502': 'a required value is missing',
  '22007': 'a date or time value does not have a valid format',
  '22008': 'a date or time value is out of range',
};

function splitMessage(msg: string): { code: string; detail: string } {
  const m = /^([A-Z][A-Z0-9_]+):\s*(.*)$/s.exec(msg);
  return m ? { code: m[1]!, detail: m[2]! } : { code: 'ERROR', detail: msg };
}

/**
 * True when a pg call failed because the database connection is gone or cannot be opened (BH-89), not because of the
 * statement: SQLSTATE class 08 (connection exception), 57P01..57P05 (admin / crash shutdown, cannot connect now,
 * database dropped, idle session timeout), a socket error code, or pg / pg-pool's own messages for a dead connection.
 */
export function isConnectionLoss(e: unknown): boolean {
  const err = e as { code?: unknown; message?: unknown } | null;
  const code = typeof err?.code === 'string' ? err.code : '';
  if (/^(08[0-9A-Z]{3}|57P0[1-5])$/.test(code)) return true;
  if (/^(ECONNRESET|ECONNREFUSED|EPIPE|ETIMEDOUT|ENOTCONN|EHOSTUNREACH|ENETUNREACH)$/.test(code)) return true;
  const msg = typeof err?.message === 'string' ? err.message : '';
  return /^(Connection terminated|Client has encountered a connection error and is not queryable|Client was closed and is not queryable|timeout exceeded when trying to connect)/.test(msg);
}

/**
 * A lost or refused database connection (BH-89). A fixed detail, never the pg text. Before COMMIT the database rolled
 * the transaction back: the request was not completed. During COMMIT (`inDoubt`) the outcome is unknown: the caller
 * reads the state before a retry (a write with the same Idempotency-Key replays its stored answer).
 */
export const connectionLostProblem = (inDoubt = false) => new ProblemError(503, 'DB_CONNECTION_LOST', inDoubt
  ? 'the database connection was lost during COMMIT; the outcome is unknown. Read the state before you retry (a write with the same Idempotency-Key replays its stored answer)'
  : 'the database connection was lost or refused; the request was not completed. Retry it (a write with the same Idempotency-Key)');

export function toProblemError(e: unknown): ProblemError {
  if (e instanceof ProblemError) return e;
  const err = e as { code?: string; message?: string };
  const sqlstate = err?.code ?? '';
  const message = err?.message ?? String(e);
  if (/^L5\d{3}$/.test(sqlstate)) {
    const status = Number(sqlstate.slice(2));
    const { code, detail } = splitMessage(message);
    if (status === 404) return NOT_FOUND();
    return new ProblemError(status, code, detail);
  }
  if (sqlstate === '42501' || sqlstate === 'P0002' || sqlstate === '42P01') return NOT_FOUND();
  // check_violation / invalid_text_representation / numeric_value_out_of_range / not_null_violation, and (BH-68, BH-69)
  // invalid_datetime_format / datetime_field_overflow: malformed input, not a server fault. BH-119: the detail is the
  // kernel's own text only when the message starts with a kernel code prefix ('STABLE_CODE: detail', as splitMessage
  // finds it; kernel domain refusals use 23514 with such a prefix and clients need that text). Any other message is the
  // raw PostgreSQL text, which names relations, constraints and SQL types: it gets a fixed detail per class, like 22001
  // and 23503. The route schemas and the previews refuse these first; this is the safety net.
  const fixedDetail = Object.hasOwn(FIXED_422_DETAIL, sqlstate) ? FIXED_422_DETAIL[sqlstate] : undefined;
  if (fixedDetail !== undefined) {
    const s = splitMessage(message);
    return new ProblemError(422, 'VALIDATION_FAILED', s.code !== 'ERROR' ? s.detail : fixedDetail);
  }
  // character_not_in_repertoire / untranslatable_character (BH-118): a NUL or another character the database cannot
  // store in text. The gateway strips or refuses these first (src/layer5/sanitize.ts); this is the safety net. A fixed
  // detail only: the pg message quotes the bytes.
  if (sqlstate === '22021' || sqlstate === '22P05') {
    return new ProblemError(422, 'VALIDATION_FAILED', 'a text value holds a character that cannot be stored');
  }
  // string_data_right_truncation (BH-91): a text value longer than its column. Malformed input, not a server fault; the
  // route schemas and the IAM preview refuse these first, this is the safety net for every route. A fixed detail only:
  // the pg message names the column type.
  if (sqlstate === '22001') return new ProblemError(422, 'VALIDATION_FAILED', 'a text value is longer than its field allows');
  // foreign_key_violation (BH-68): a well-formed id that names no row of this tenant (e.g. a scope limit for an unknown
  // warehouse or supplier, checked only at the IAM commit). A fixed detail only: the pg message and detail carry the
  // relation, the constraint name and the key values. Composite tenant FKs: another tenant's id answers the same.
  if (sqlstate === '23503') return new ProblemError(422, 'VALIDATION_FAILED', 'a referenced record does not exist');
  if (sqlstate === '23505') return new ProblemError(409, 'CONFLICT', 'duplicate');
  // exclusion_violation (e.g. an overlapping date range, BH-56): a client conflict like 23505. A fixed detail only: the
  // pg message and detail carry the constraint name and the key values.
  if (sqlstate === '23P01') return new ProblemError(409, 'CONFLICT', 'overlaps an existing row');
  if (sqlstate === '40001' || sqlstate === '40P01' || sqlstate === '55P03') {
    return new ProblemError(503, 'RETRY_LATER', 'concurrent update, retry with the same Idempotency-Key');
  }
  // Domain refusals raised by Ring 1-4 guards (P0001 with a STABLE_CODE prefix) are business 422s; anything else is 500.
  if (sqlstate === 'P0001') {
    const { code, detail } = splitMessage(message);
    return new ProblemError(422, code, detail);
  }
  if (isConnectionLoss(e)) return connectionLostProblem();
  if (process.env.L5_DEBUG) console.error('[layer5] unmapped error', sqlstate, message);
  return new ProblemError(500, 'INTERNAL', 'internal error');
}
