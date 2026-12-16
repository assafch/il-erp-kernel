-- ============================================================================
-- 0751 — BH-71: a SHAAM refresh-token rotation whose holder died is visible on the token row.
--
-- Defect: ShaamOAuthTokenVault (src/ring2/shaam-client.ts) refreshed the token on a side connection with no 'error'
-- listener. When the database ended that connection during the call to the tax authority (pg_terminate_backend, a
-- failover, a network drop), Node threw an unhandled 'error' event and the process ended. The authority had already
-- rotated the single-use refresh token, but the row still held the old one, stayed ACTIVE and had no mark that the
-- rotation was in doubt; the next caller sent the consumed token again.
-- Rules: C-16 (single-use refresh token rotation), C-07 (crash and half-processing protection), CLAUDE.md SHAAM OAuth2
-- safety (per-tenant lock around the refresh).
--
-- Fix (schema part; the vault part is in src/ring2/shaam-client.ts):
--   Three nullable columns on ledger.shaam_oauth_tokens record a refresh in flight. Before the call to the authority the
--   vault writes them and COMMITS (under a per-tenant session advisory lock and the row lock); it clears them in the
--   same transaction that stores the new token, and also on every exit where it is alive and no new token was issued.
--   - refresh_in_flight_at             when the refresh call started
--   - refresh_in_flight_token_sha256   sha256(refresh_token_enc) of the refresh token that was sent; binds the mark to
--                                      that token, so a re-authorization that stores a new refresh token ends the mark
--   - refresh_in_flight_backend_pid    pg_backend_pid() of the holder (for the operator only)
--   A caller that takes the advisory lock and finds a mark bound to the stored refresh token knows the holder is gone
--   (it held the lock until it cleared the mark). It sends nothing to the authority, sets the row to NEEDS_REAUTH and
--   reports SHAAM_OAUTH_REFRESH_IN_DOUBT (re-authorize the tenant).
--
-- New nullable columns only: no existing column, value, constraint or status changes. The existing table-level grants
-- (il_erp_shaam_worker SELECT/INSERT/UPDATE, il_erp_guard, il_erp_backup_verifier SELECT) cover them. RLS is unchanged.
-- ============================================================================

ALTER TABLE ledger.shaam_oauth_tokens
  ADD COLUMN refresh_in_flight_at           TIMESTAMPTZ,
  ADD COLUMN refresh_in_flight_token_sha256 BYTEA,
  ADD COLUMN refresh_in_flight_backend_pid  INTEGER;

ALTER TABLE ledger.shaam_oauth_tokens
  ADD CONSTRAINT shaam_oauth_tokens_refresh_in_flight_chk CHECK (
    (refresh_in_flight_at IS NULL AND refresh_in_flight_token_sha256 IS NULL AND refresh_in_flight_backend_pid IS NULL)
    OR (refresh_in_flight_at IS NOT NULL AND octet_length(refresh_in_flight_token_sha256) = 32)
  );

COMMENT ON COLUMN ledger.shaam_oauth_tokens.refresh_in_flight_at IS
  'BH-71: a refresh-token rotation started at this time and has not finished. Bound to the stored refresh token by '
  'refresh_in_flight_token_sha256. Left set by a holder that died: the rotation is in doubt; re-authorize.';
COMMENT ON COLUMN ledger.shaam_oauth_tokens.refresh_in_flight_token_sha256 IS
  'BH-71: sha256(refresh_token_enc) of the refresh token sent in the rotation that is in flight.';
COMMENT ON COLUMN ledger.shaam_oauth_tokens.refresh_in_flight_backend_pid IS
  'BH-71: pg_backend_pid() of the session that started the rotation (operator information only).';
