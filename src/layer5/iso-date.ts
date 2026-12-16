// The one date validator of every route schema (BH-69, bug hunt round 4). A shape-only pattern (^\d{4}-\d{2}-\d{2}$)
// let 2026-02-30 and 2026-13-01 reach a ::date cast in the database, and the gateway answered HTTP 500 (SQLSTATE
// 22008). zod's own iso.date / iso.datetime check the calendar but take year 0000, which PostgreSQL refuses too.
// isoDate() and isoDateTime() refuse every value PostgreSQL would refuse, so the gateway answers 400 VALIDATION_FAILED
// with the field path before any database call. Leaf module: imports only zod.
import { z } from 'zod';

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** A real calendar date in YYYY-MM-DD, years 0001-9999 (Gregorian leap years). */
export function isCalendarDate(s: string): boolean {
  const m = DATE_RE.exec(s);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (y < 1 || mo < 1 || mo > 12 || d < 1) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]!;
  return d <= days;
}

/** A calendar date YYYY-MM-DD (a PostgreSQL `date` argument). */
export const isoDate = () =>
  z.string().regex(DATE_RE, 'must be YYYY-MM-DD').refine(isCalendarDate, 'must be a real calendar date (YYYY-MM-DD)');

/** An ISO 8601 date-time with an offset (a PostgreSQL `timestamptz` argument) whose date part is a calendar date. */
export const isoDateTime = () =>
  z.iso.datetime({ offset: true }).refine((s) => isCalendarDate(s.slice(0, 10)), 'must be a real calendar date-time');
