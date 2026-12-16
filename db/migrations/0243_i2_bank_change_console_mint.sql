-- 0243_i2_bank_change_console_mint.sql — Layer 6 integration lane I2, item 9 (supplier bank change through the console mint)
--
-- 0242 lets ledger.mint_approval_token() mint APPROVE_SUPPLIER_BANK_CHANGE from a supplier_bank_change_approval_preview.
-- The Ring 3 trigger tg_r3_token_mint_by_approver (last replaced in 0176) still demanded a bound Ring 3 API-key actor for
-- that type, so the console mint failed with R3_TOKEN_MINT_NOT_APPROVER (42501).
--
-- Replaced (body = pg_get_functiondef on a fresh full migrate of main, then edited; owner il_erp_guard, ACL, volatility,
-- SECURITY INVOKER and search_path unchanged):
--   ledger.tg_r3_token_mint_by_approver()   APPROVE_SUPPLIER_BANK_CHANGE is also accepted from the approver's OWN console
--                                           session: the insert runs as il_erp_guard (inside the definer mint), the row
--                                           carries approved_via_console_session_id, the current request is that
--                                           CONSOLE_SESSION and its actor is the approver. A raw insert that copies those
--                                           columns is refused here and by trg_l5_approval_token_insert_gate (forgery).
--                                           Every other case keeps the Ring 3 bound-actor rule unchanged.
-- Lane A's hardware-key rule (#17, l6a_tg_approval_token_mint_checks) and the I2 permission check (0240) still apply to
-- both paths.

CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  -- I2 item 9: the console mint of a supplier bank change approval (0242) is the approver's own verified session
  IF NEW.action_type = 'APPROVE_SUPPLIER_BANK_CHANGE' AND NEW.approved_via_console_session_id IS NOT NULL THEN
    c := ledger.l5_current_context();
    IF current_user <> 'il_erp_guard' OR c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION'
       OR c.credential_id IS DISTINCT FROM NEW.approved_via_console_session_id
       OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a supplier bank change approval can only be minted by its approver''s own console session'
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP','APPROVE_MASAV_DEBIT_RUN')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  -- Layer 5 types: a console session (0097 mint_approval_token) is the approver's own verified session; anywhere
  -- else the Ring 3 bound-actor rule applies unchanged.
  IF NEW.action_type IN ('MANAGE_WEBHOOK','MATCH_AR_PAYMENT','POST_LOAN_DRAWDOWN') THEN
    c := ledger.l5_current_context();
    IF c.xid IS NOT NULL AND c.credential_kind = 'CONSOLE_SESSION' THEN
      IF NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
        RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Layer 5 approval token can only be minted by its approver''s own console session'
          USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  -- 0176: registered types (Layer 6+): minted ONLY by ledger.mint_approval_token() inside a console-session request,
  -- by that session's own user. No Ring 3 bound-actor fallback. (Unregistered types are left to the CHECK / the mint:
  -- an unknown value still fails approval_tokens_action_type_check with 23514 as before.)
  IF COALESCE(ledger._approval_action_registered(NEW.action_type), false) THEN
    c := ledger.l5_current_context();
    IF c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION' OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a registry-governed approval token can only be minted by its approver''s own console session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;  -- field immutability after INSERT is Ring 1 tg_approval_tokens_guard
END;
$function$;
