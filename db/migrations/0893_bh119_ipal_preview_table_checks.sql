-- ============================================================================
-- 0893 — BH-119 (part 2): the IP allowlist preview refuses an ADD that the table CHECKs refuse at the commit.
--
-- Defect: POST /v1/previews/ip-allowlist-change {op:'ADD', cidr:'127.0.0.1/32', ...} answered 201. The co-owner minted
-- the approval; POST /v1/security/ip-allowlists/commit failed on CHECK tenant_ip_allowlists_cidr_check1 (no private,
-- loopback, link-local or shared range) and answered 422 with the raw pg text (relation and constraint names). The same
-- for a range wider than /16 (IPv4) or /32 (IPv6) (tenant_ip_allowlists_cidr_check) and for an unknown applies_to_role.
-- Class of BH-68 / BH-91: the preview is what the owner approves, so it refuses a change that cannot commit.
-- Fix: ledger._l6d_ipal_change_payload (used by l6d_ipal_preview and l6d_ipal_commit) checks, for op ADD, the same
-- rules as the table CHECKs, in the same words:
--   (family 4 AND masklen >= 16) OR (family 6 AND masklen >= 32)
--   NOT cidr <<= any of 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
--       fc00::/7, fe80::/10, ::1
--   applies_to_role NULL or OWNER | BOOKKEEPER | CPA_AUDITOR | OPERATOR | READONLY
-- L5422 VALIDATION_FAILED with the reason. The table CHECKs stay (the final word).
-- Ownership: _l6d_ipal_change_payload is in no task's list of bug hunt round 6; task 5 replaces it once here. It keeps
-- its signature, owner il_erp_guard, ACL, SECURITY DEFINER, STABLE and search_path: started from pg_get_functiondef on a
-- DB migrated through 0831; only the three checks were added.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger._l6d_ipal_change_payload(t ledger.tenants, p_change jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_op   text := p_change ->> 'op';
  v_ch   text := p_change ->> 'channel';
  v_cidr cidr;
  v_exp  timestamptz;
  a      ledger.tenant_ip_allowlists;
BEGIN
  IF v_op IS NULL OR v_op NOT IN ('ADD','DEACTIVATE','SET_MODE') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: op must be ADD, DEACTIVATE or SET_MODE' USING ERRCODE = 'L5422';
  END IF;
  IF v_op = 'ADD' THEN
    PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','channel','cidr','label','applies_to_role','expires_at']);
    IF v_ch IS NULL OR v_ch NOT IN ('CONSOLE','REST','MCP') THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: channel must be CONSOLE, REST or MCP' USING ERRCODE = 'L5422';
    END IF;
    BEGIN
      v_cidr := (p_change ->> 'cidr')::cidr;
      v_exp  := (p_change ->> 'expires_at')::timestamptz;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cidr must be a CIDR (host bits zero) and expires_at a timestamp' USING ERRCODE = 'L5422';
    END;
    IF v_cidr IS NULL OR length(btrim(COALESCE(p_change ->> 'label', ''))) = 0 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cidr and label are required' USING ERRCODE = 'L5422';
    END IF;
    -- 0893 (BH-119): the CHECKs of tenant_ip_allowlists, so a preview never answers 201 for an ADD the commit refuses
    IF NOT ((family(v_cidr) = 4 AND masklen(v_cidr) >= 16) OR (family(v_cidr) = 6 AND masklen(v_cidr) >= 32)) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cidr % is too wide: an IPv4 range is /16 or narrower, an IPv6 range /32 or narrower', v_cidr
        USING ERRCODE = 'L5422';
    END IF;
    IF v_cidr::inet <<= '10.0.0.0/8'::inet OR v_cidr::inet <<= '172.16.0.0/12'::inet OR v_cidr::inet <<= '192.168.0.0/16'::inet
       OR v_cidr::inet <<= '100.64.0.0/10'::inet OR v_cidr::inet <<= '127.0.0.0/8'::inet OR v_cidr::inet <<= '169.254.0.0/16'::inet
       OR v_cidr::inet <<= 'fc00::/7'::inet OR v_cidr::inet <<= 'fe80::/10'::inet OR v_cidr::inet <<= '::1'::inet THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cidr % is a private, loopback, link-local or shared address range; only public addresses are allowlisted', v_cidr
        USING ERRCODE = 'L5422';
    END IF;
    IF p_change ->> 'applies_to_role' IS NOT NULL
       AND (p_change ->> 'applies_to_role') NOT IN ('OWNER','BOOKKEEPER','CPA_AUDITOR','OPERATOR','READONLY') THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: applies_to_role must be OWNER, BOOKKEEPER, CPA_AUDITOR, OPERATOR or READONLY'
        USING ERRCODE = 'L5422';
    END IF;
    IF v_exp IS NOT NULL AND v_exp <= now() THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: expires_at is in the past' USING ERRCODE = 'L5422';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.tenant_ip_allowlists x
                WHERE x.tenant_id = t.id AND x.environment = t.environment AND x.channel = v_ch AND x.is_active
                  AND COALESCE(x.applies_to_role, '*') = COALESCE(p_change ->> 'applies_to_role', '*') AND x.cidr = v_cidr) THEN
      RAISE EXCEPTION 'IPAL_DUPLICATE: % is already allowed on %', v_cidr, v_ch USING ERRCODE = 'L5409';
    END IF;
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'action', 'MANAGE_IP_ALLOWLIST', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
      'channel', v_ch, 'cidr', v_cidr::text, 'label', btrim(p_change ->> 'label'),
      'applies_to_role', p_change ->> 'applies_to_role',
      'expires_at', to_char(v_exp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
      'channel_mode', ledger._l6d_ipal_mode(t, v_ch)));
  ELSIF v_op = 'DEACTIVATE' THEN
    PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','allowlist_id']);
    BEGIN
      SELECT * INTO a FROM ledger.tenant_ip_allowlists x
       WHERE x.tenant_id = t.id AND x.id = (p_change ->> 'allowlist_id')::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: allowlist_id must be a uuid' USING ERRCODE = 'L5422';
    END;
    IF a.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: allowlist row %', p_change ->> 'allowlist_id' USING ERRCODE = 'P0002';
    END IF;
    IF NOT a.is_active THEN
      RAISE EXCEPTION 'IPAL_ALREADY_INACTIVE: allowlist row % was deactivated at %', a.id, a.deactivated_at USING ERRCODE = 'L5409';
    END IF;
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'action', 'MANAGE_IP_ALLOWLIST', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
      'allowlist_id', a.id::text, 'channel', a.channel, 'cidr', a.cidr::text, 'label', a.label,
      'applies_to_role', a.applies_to_role, 'channel_mode', ledger._l6d_ipal_mode(t, a.channel)));
  END IF;
  -- SET_MODE
  PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','channel','mode']);
  IF v_ch IS NULL OR v_ch NOT IN ('CONSOLE','REST','MCP') OR (p_change ->> 'mode') IS NULL
     OR (p_change ->> 'mode') NOT IN ('OFF','ENFORCE') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: SET_MODE needs channel CONSOLE|REST|MCP and mode OFF|ENFORCE' USING ERRCODE = 'L5422';
  END IF;
  IF ledger._l6d_ipal_mode(t, v_ch) = p_change ->> 'mode' THEN
    RAISE EXCEPTION 'IPAL_MODE_UNCHANGED: % is already %', v_ch, p_change ->> 'mode' USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('action', 'MANAGE_IP_ALLOWLIST', 'tenant_id', t.id::text, 'environment', t.environment,
                            'op', v_op, 'channel', v_ch, 'from_mode', ledger._l6d_ipal_mode(t, v_ch), 'mode', p_change ->> 'mode',
                            'active_rows', (SELECT count(*) FROM ledger.tenant_ip_allowlists x
                                             WHERE x.tenant_id = t.id AND x.environment = t.environment AND x.channel = v_ch
                                               AND x.is_active AND (x.expires_at IS NULL OR x.expires_at > now())));
END;
$function$;
