# Torture map — Ring 4 Pack A gaps (lane `lanes/ring4-gaps-a`)

Migrations: `0150_ring4a_gaps_blanket_rma_serial_guard.sql`, `0151_ring4a_gaps_hook_wiring.sql`.
Tests: `tests/ring4-gaps-a/gaps-a.test.ts` (23 tests). Run with `TEST_DB_SUFFIX=lr4a`.

**Numbering note.** The spec (`research/05-schema/04-ring4-commerce-import-assets-spec.md`) has no numbered
torture tests for these four items. It has only the table definitions #55, #56, #61, #62 and #63 and the pain
points PAIN-51 and PAIN-54. Each test title carries the table number. Where the test also exercises a
cross-cutting torture number from the spec, the title adds it:

| Torture # | Meaning |
|---|---|
| #5 | PENDING_SHAAM, then a refusal revert or an approval |
| #6 | Linked 200 ↔ 305 lines |
| #12 / #44 | Two-session race |
| #39 | Typed approval token |
| #43 | Tenant isolation |

No new torture numbers were invented.

## Totals

| Item | Full | Partial | Deferred |
|---|---|---|---|
| Serial numbers (#55) | 12 | 1 | 3 |
| Blanket orders (#61/#62) | 6 | 1 | 1 |
| RMA (#63) | 4 | 3 | 1 |
| Below-cost guard (#56) | 6 | 1 | 2 |
| Cross-cutting (#43, catalog) | 2 | 0 | 0 |
| **Total (43 cases)** | **30** | **6** | **7** |

## 1. Serial numbers (#55, PAIN-51)

| Case | Status | Test |
|---|---|---|
| Serial assigned on receipt: one unit per line, linked to its in-movement | **full** | `#55 receipt assigns serials…` |
| Missing serial, 2-unit line, duplicate serial in one document, re-receipt refused | **full** | same |
| Consumed on delivery: SHIPPED, with out_movement_id and shipped_document_id | **full** | `#55 #6 delivery consumes a serial…` |
| A serial cannot be delivered twice; unknown serial and wrong warehouse are refused | **full** | same |
| #6: a 305 billing a delivered 200 moves 0 and needs no serial | **full** | same |
| State machine enforced for every writer, il_erp_guard included (no SHIPPED insert, no ship from RETURNED, no rename, no delete) | **full** | `#55 serial state machine…` |
| #5: PENDING_SHAAM reserves the serial, a refusal releases it, an approval ships it | **full** | `#55 #5 PENDING_SHAAM holds the serial…` |
| #12: two sessions deliver the same serial; the second blocks, is refused, and no deadlock occurs | **full** | `#55 #12 two READ COMMITTED sessions…` |
| Trace after an RMA: `trace_serial()` shows receipt → sale → RMA → return → resale | **full** | `#63 RETURN_CREDIT end to end…` |
| 830 transfer moves the serial; 820 scrap → SCRAPPED; 610 return to supplier → SHIPPED, then re-received | **full** | `#55 a serial follows the unit through an 830…` |
| `enforce_serial_on_delivery = false` lets deliveries leave without a serial; receipts still need one | **full** | `#55 #56 enforce_serial_on_delivery = false…` |
| NOWAIT inside the hook: a serial row held by another transaction gives `40001 R4A_LOCK_RETRY` | **full** | same |
| Negative-quantity return lines on outbound documents (e.g. a −1 line on a 305) | partial | Direction comes from the sign, as in `_r4a_plan_document`; no test |
| Serialized goods received on a 700 with `import_case_id` (Pack B) | deferred | Those lines are skipped, so no serial row is created and the unit cannot be delivered with a serial afterwards |
| Serials on kits (PRE_ASSEMBLED_KIT assembly / VIRTUAL_KIT components) | deferred | Assembly is an RPC path that this lane does not touch |
| Serial position on stock counts (840) and assembly (900/910) | deferred | Those documents are RPC-only and do not pass through these hooks |

## 2. Blanket orders (#61 / #62, PAIN-54)

| Case | Status | Test |
|---|---|---|
| Lifecycle: tier 2 drafts; status and fulfilled quantity are server-only; activation freezes the order | **full** | `#61 blanket lifecycle…` |
| Call-offs consume quantity and value at finalize; utilization view; EXHAUSTED; price lock; party, item and quantity checks; value cap re-checked at finalize | **full** | `#62 call-offs consume…` |
| Expiry: valid_to / valid_from enforced; `expire_blanket_orders()`; a linked draft is refused after expiry | **full** | `#62 expiry…` |
| #6: one call-off per delivery chain (200 → 305) | **full** | `#62 #6 one call-off per delivery chain…` |
| #5: a PENDING_SHAAM call-off is given back on refusal and consumed on approval | **full** | `#62 #5 a PENDING_SHAAM call-off…` |
| #44: two sessions race for the last quantity; the second is refused and no deadlock occurs | **full** | `#62 #44 two sessions…` |
| Purchase-side blanket (500/600/700) | partial | The code path exists (side PURCHASE, supplier match, FX price) but has no test |
| A credit note (330) reducing consumed quantity | deferred | Consumption only goes down through cancel-before-issue |

## 3. RMA (#63, PAIN-54)

| Case | Status | Test |
|---|---|---|
| RETURN_CREDIT: authorize → 330 → stock back at source cost → CREDITED → CLOSED | **full** | `#63 RETURN_CREDIT end to end…` |
| Guards: over-return, wrong customer, missing source, serial not shipped by the source, second open RMA, wrong document type or quantity, wrong unit, wrong customer serial | **full** | `#63 RMA guards…` |
| #6: 200 → 305 sale — the RMA names the 305 line (the billed 200 shipped the unit); the 330 credits the 305 and returns the unit | **full** | `#63 #6 a 200 -> 305 sale…` |
| WARRANTY_REPLACE through a 210: IN_DIAGNOSIS → REPAIRED → SHIPPED_BACK → CLOSED; out-of-order transitions refused | **full** | `#63 WARRANTY_REPLACE…` |
| REPAIR_CUSTOMER_OWNED in a CUSTOMER_REWORK warehouse; no stock movement and no return document | partial | Status workflow only; customer-owned goods are not tracked as stock |
| "Authorized" state | partial | The #63 CHECK has no AUTHORIZED value. Authorized = `status RECEIVED AND goods_received_at IS NULL` |
| #5 on the return document (330/210 PENDING_SHAAM → cancel) | partial | `_r4a_rma_on_cancelled` detaches the document. Credit notes do not take SHAAM allocations, so there is no test |
| Pending inbound-return race (two return documents for one RMA in flight) | deferred | One document per RMA is enforced at attach and re-checked at finalize. The two-session case has no test |

## 4. Below-cost sale guard (#56, PAIN-51)

| Case | Status | Test |
|---|---|---|
| Opt-in: no `tenant_inventory_guardrails` row means off; ALLOW means off | **full** | `#56 below-cost guard…` |
| Settings need an UPDATE_PACK_SETTINGS token for the pack; replay and wrong type are refused | **full** | same |
| WARN: finalizes and writes audit `INV_BELOW_COST_SALE_WARNING` | **full** | same |
| BLOCK: `INV_BELOW_COST_SALE`; min_margin_bps raises the floor; unpriced 200 is skipped | **full** | same |
| #39: an OVERRIDE_BELOW_COST token (U3, this document) passes once and is audited; another document's, self-approved, replayed or OVERRIDE_NEGATIVE_STOCK tokens are refused; the token is not consumed when nothing is below cost | **full** | `#56 #39 OVERRIDE_BELOW_COST…` |
| #5: checked once, at DRAFT → PENDING_SHAAM; the approval does not re-check | **full** | `#56 #5 a below-cost sale that waits for SHAAM…` |
| VIRTUAL_KIT lines (cost = sum of components) | deferred | Kit lines are skipped |
| FIFO cost = the next layers to be consumed | partial | Cost is the pool's average open value. Under FIFO it can differ from the exact layers the sale will take |
| Duplicate-SKU-in-order guard (`duplicate_sku_in_order_mode`) | deferred | Out of scope for this lane; the column is stored, nothing reads it |

## 5. Cross-cutting

| Case | Status | Test |
|---|---|---|
| #43: tenant B cannot call A's functions, link to A's blanket, or see A's call-offs or utilization | **full** | `#43 tenant isolation…` |
| #46 catalog: FORCE RLS, TRUNCATE block, no PUBLIC grant, no FK into a pack table, no PUBLIC EXECUTE | **full** | `#46 catalog: …` |

Each table row is one case.
