-- ============================================================================
-- 1000 — OQ-60 & OQ-47: Israeli date in the 6 remaining report/utilization views
--        and inclusive end date for privacy officer lookups.
--
-- Owner decisions (2026-12-14):
--   * OQ-60: Replace session CURRENT_DATE with (now() AT TIME ZONE 'Asia/Jerusalem')::date
--     in v_ar_ap_aging, v_bank_unreconciled_gl_lines, v_cpa_customer_obligo,
--     v_cpa_unbilled_deliveries, v_cpa_grni_unbilled_receipts, and v_blanket_order_utilization.
--   * OQ-47: Privacy officer remains active through ended_at (inclusive):
--     ended_at >= (now() AT TIME ZONE 'Asia/Jerusalem')::date in l6e_tenant_privacy_officer
--     and l6e_resolve_privacy_officer (matching _l6e_tg_dpo_scope and privacy_compliance_overview).
-- ============================================================================

-- 1. OQ-47: Privacy officer lookups — inclusive end date
CREATE OR REPLACE FUNCTION ledger.l6e_tenant_privacy_officer(p_tenant_id uuid)
 RETURNS uuid
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT o.id FROM ledger.privacy_officers o
   WHERE o.tenant_id = p_tenant_id
     AND o.appointed_at <= (now() AT TIME ZONE 'Asia/Jerusalem')::date
     AND (o.ended_at IS NULL OR o.ended_at >= (now() AT TIME ZONE 'Asia/Jerusalem')::date)
   ORDER BY o.appointed_at DESC, o.id
   LIMIT 1
$function$;

CREATE OR REPLACE FUNCTION ledger.l6e_resolve_privacy_officer(p_tenant_id uuid)
 RETURNS uuid
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT o.id FROM ledger.privacy_officers o
   WHERE (o.tenant_id = p_tenant_id OR o.tenant_id IS NULL)
     AND o.appointed_at <= (now() AT TIME ZONE 'Asia/Jerusalem')::date
     AND (o.ended_at IS NULL OR o.ended_at >= (now() AT TIME ZONE 'Asia/Jerusalem')::date)
   ORDER BY (o.tenant_id IS NULL), o.appointed_at DESC, o.id
   LIMIT 1
$function$;

-- 2. OQ-60: 6 views switched from session CURRENT_DATE to Israeli date
CREATE OR REPLACE VIEW ledger.v_ar_ap_aging WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT o.tenant_id,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_from,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_to,
                CASE ga.subledger_kind
                    WHEN 'CUSTOMER'::text THEN 'AR'::text
                    ELSE 'AP'::text
                END AS ledger_side,
            (ga.account_no)::text AS account_no,
            (ga.account_name)::text AS account_name,
            (count(*))::integer AS open_items,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE ((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) <= 30)), (0)::numeric))::bigint AS age_0_30_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE (((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) >= 31) AND ((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) <= 60))), (0)::numeric))::bigint AS age_31_60_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE (((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) >= 61) AND ((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) <= 90))), (0)::numeric))::bigint AS age_61_90_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE (((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) >= 91) AND ((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) <= 120))), (0)::numeric))::bigint AS age_91_120_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE ((((now() AT TIME ZONE 'Asia/Jerusalem'::text)::date) - COALESCE(o.value_date, o.posting_date)) > 120)), (0)::numeric))::bigint AS age_over_120_agorot,
            (sum(o.open_signed_agorot))::bigint AS open_total_agorot
           FROM (ledger.v_open_items o
             JOIN ledger.gl_accounts ga ON (((ga.tenant_id = o.tenant_id) AND (ga.id = o.account_id))))
          WHERE ((ga.subledger_kind = ANY (ARRAY['CUSTOMER'::text, 'SUPPLIER'::text])) AND (o.open_signed_agorot <> 0))
          GROUP BY o.tenant_id, ga.id
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.ledger_side,
            b.account_no,
            b.account_name,
            b.open_items,
            b.age_0_30_agorot,
            b.age_31_60_agorot,
            b.age_61_90_agorot,
            b.age_91_120_agorot,
            b.age_over_120_agorot,
            b.open_total_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.ledger_side, b.account_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'AGING'::text AS report_code,
    'גיול חובות לקוחות וספקים'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.ledger_side,
    n.account_no,
    n.account_name,
    n.open_items,
    n.age_0_30_agorot,
    n.age_31_60_agorot,
    n.age_61_90_agorot,
    n.age_91_120_agorot,
    n.age_over_120_agorot,
    n.open_total_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

CREATE OR REPLACE VIEW ledger.v_bank_unreconciled_gl_lines WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT je.tenant_id,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_from,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_to,
            (ga.account_no)::text AS account_no,
            (ga.account_name)::text AS account_name,
            je.entry_no,
            jl.line_no,
            je.posting_date,
            COALESCE(jl.line_value_date, je.value_date) AS value_date,
            (je.ref_1)::text AS ref_1,
            COALESCE(NULLIF((jl.line_memo)::text, ''::text), (je.description)::text) AS details,
                CASE jl.side
                    WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                    ELSE (- jl.base_amount_agorot)
                END AS signed_agorot
           FROM ((ledger.journal_entries je
             JOIN ledger.journal_lines jl ON (((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id))))
             JOIN ledger.gl_accounts ga ON (((ga.tenant_id = jl.tenant_id) AND (ga.id = jl.account_id) AND (ga.subledger_kind = 'BANK'::text))))
          WHERE ((je.status = 'POSTED'::text) AND (NOT (EXISTS ( SELECT 1
                   FROM (ledger.reconciliation_lines rl
                     JOIN ledger.reconciliations r ON (((r.tenant_id = rl.tenant_id) AND (r.id = rl.reconciliation_id))))
                  WHERE ((rl.tenant_id = jl.tenant_id) AND (rl.journal_line_id = jl.id) AND (r.status = 'ACTIVE'::text) AND (r.recon_layer <> 'INTERNAL'::text))))))
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.account_no,
            b.account_name,
            b.entry_no,
            b.line_no,
            b.posting_date,
            b.value_date,
            b.ref_1,
            b.details,
            b.signed_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.account_no, b.posting_date, b.entry_no, b.line_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'BANKREC'::text AS report_code,
    'תנועות בנק בספרים שלא הותאמו לדף הבנק'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.account_no,
    n.account_name,
    n.entry_no,
    n.line_no,
    n.posting_date,
    n.value_date,
    n.ref_1,
    n.details,
    n.signed_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

CREATE OR REPLACE VIEW ledger.v_cpa_customer_obligo WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT o.tenant_id,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_from,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_to,
            (o.billing_customer_no)::text AS customer_no,
            (o.billing_customer_name)::text AS customer_name,
            o.credit_limit_agorot,
            o.credit_hold,
            o.gl_ar_agorot,
            o.open_checks_agorot,
            o.open_orders_agorot,
            o.open_delivery_notes_agorot,
            o.pending_shaam_agorot,
            o.total_obligo_agorot
           FROM ledger.v_customer_obligo o
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.customer_no,
            b.customer_name,
            b.credit_limit_agorot,
            b.credit_hold,
            b.gl_ar_agorot,
            b.open_checks_agorot,
            b.open_orders_agorot,
            b.open_delivery_notes_agorot,
            b.pending_shaam_agorot,
            b.total_obligo_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.customer_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'OBLIGO'::text AS report_code,
    'אובליגו לקוחות'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.customer_no,
    n.customer_name,
    n.credit_limit_agorot,
    n.credit_hold,
    n.gl_ar_agorot,
    n.open_checks_agorot,
    n.open_orders_agorot,
    n.open_delivery_notes_agorot,
    n.pending_shaam_agorot,
    n.total_obligo_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

CREATE OR REPLACE VIEW ledger.v_cpa_unbilled_deliveries WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT u.tenant_id,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_from,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_to,
            (u.doc_no)::text AS doc_no,
            u.doc_date,
            u.line_no,
            u.delivered_qty_scaled4,
            u.billed_qty_scaled4,
            u.unbilled_qty_scaled4,
            u.unbilled_amount_agorot
           FROM ledger.v_unbilled_deliveries u
          WHERE (u.unbilled_qty_scaled4 <> (0)::numeric)
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.doc_no,
            b.doc_date,
            b.line_no,
            b.delivered_qty_scaled4,
            b.billed_qty_scaled4,
            b.unbilled_qty_scaled4,
            b.unbilled_amount_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.doc_date, b.doc_no, b.line_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'UNBILLED'::text AS report_code,
    'תעודות משלוח שטרם חויבו (חיתוך סוף שנה)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.doc_no,
    n.doc_date,
    n.line_no,
    n.delivered_qty_scaled4,
    n.billed_qty_scaled4,
    n.unbilled_qty_scaled4,
    n.unbilled_amount_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

CREATE OR REPLACE VIEW ledger.v_cpa_grni_unbilled_receipts WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT u.tenant_id,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_from,
            (now() AT TIME ZONE 'Asia/Jerusalem'::text)::date AS period_to,
            (u.doc_type)::text AS doc_type,
            (u.doc_no)::text AS doc_no,
            u.doc_date,
            u.line_no,
            u.qty_scaled4,
            u.invoiced_qty_scaled4,
            (((u.qty_scaled4)::numeric - u.invoiced_qty_scaled4))::bigint AS unbilled_qty_scaled4,
            u.unbilled_value_agorot
           FROM ledger.v_grni_unbilled_receipts u
          WHERE (((u.qty_scaled4)::numeric - u.invoiced_qty_scaled4) <> (0)::numeric)
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.doc_type,
            b.doc_no,
            b.doc_date,
            b.line_no,
            b.qty_scaled4,
            b.invoiced_qty_scaled4,
            b.unbilled_qty_scaled4,
            b.unbilled_value_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.doc_date, b.doc_no, b.line_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'GRNI'::text AS report_code,
    'קבלות טובין שטרם התקבלה עליהן חשבונית (חיתוך סוף שנה)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.doc_type,
    n.doc_no,
    n.doc_date,
    n.line_no,
    n.qty_scaled4,
    n.invoiced_qty_scaled4,
    n.unbilled_qty_scaled4,
    n.unbilled_value_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

CREATE OR REPLACE VIEW ledger.v_blanket_order_utilization WITH (security_invoker = true) AS
SELECT bo.tenant_id, bo.id AS blanket_order_id, bo.blanket_no, bo.order_side, bo.customer_id, bo.supplier_id, bo.currency_code,
       bo.valid_from, bo.valid_to, bo.status, bo.max_total_agorot,
       bl.id AS blanket_order_line_id, bl.line_no, bl.item_id, bl.unit_price_ex_vat_micros,
       bl.committed_qty_scaled4, bl.fulfilled_qty_scaled4,
       bl.committed_qty_scaled4 - bl.fulfilled_qty_scaled4 AS remaining_qty_scaled4,
       COALESCE((SELECT sum(r.released_qty_scaled4) FROM ledger.r4a_blanket_releases r
                  WHERE r.tenant_id = bl.tenant_id AND r.blanket_order_line_id = bl.id AND r.status = 'CONSUMED'), 0) AS consumed_qty_scaled4,
       COALESCE((SELECT sum(r.released_value_minor) FROM ledger.r4a_blanket_releases r
                  WHERE r.tenant_id = bl.tenant_id AND r.blanket_order_line_id = bl.id AND r.status = 'CONSUMED'), 0) AS consumed_value_minor,
       COALESCE((SELECT sum(r.released_value_minor) FROM ledger.r4a_blanket_releases r
                  WHERE r.tenant_id = bo.tenant_id AND r.blanket_order_id = bo.id AND r.status = 'CONSUMED'), 0) AS order_consumed_value_minor,
       (SELECT count(*) FROM ledger.r4a_blanket_releases r
         WHERE r.tenant_id = bl.tenant_id AND r.blanket_order_line_id = bl.id AND r.status = 'LINKED') AS pending_releases,
       (bo.valid_to < (now() AT TIME ZONE 'Asia/Jerusalem')::date) AS is_past_valid_to
  FROM ledger.blanket_orders bo
  JOIN ledger.blanket_order_lines bl ON bl.tenant_id = bo.tenant_id AND bl.blanket_order_id = bo.id;
