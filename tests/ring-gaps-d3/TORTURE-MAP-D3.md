# Torture map — lane D3 (Pack D loan drawdown + Ring 3 partial items)

Migrations 0160–0164. Tests: `tests/ring-gaps-d3/` (run with `TEST_DB_SUFFIX=lr3d`).

## Totals

| Group | Full | Partial | Deferred |
|---|---|---|---|
| Pack D loan drawdown (new; no spec number) | 3 | 0 | 0 |
| Ring 3 partial items (#14 #30 #31 #36 #41 #45) | 4 | 2 | 0 |
| Ring 3 deferred by the brief | 0 | 0 | 3 |
| **Total** | **7** | **2** | **3** |

## Pack D — loan drawdown (0160)

The spec (04-ring4) has no torture item named "drawdown". Its tests reuse the numbers of the loan items they extend and are titled `#34 (drawdown)`, `#35 (drawdown)` and `#36 (drawdown)`.

| Item | Status | What is proven | Test |
|---|---|---|---|
| #34 (drawdown) | FULL | The schedule must repay exactly the drawn principal. Maker-checker: the loan card's author cannot draw it. The amount must equal the principal, and the date must fall inside the term and before the first instalment. Fee must be in [0, amount). Posting goes through `post_entry_from_pack`: DR bank net / DR fee / CR principal gross. One drawdown per card. No instalment before the drawdown (new trigger `tg_r4d_04`) or dated before it. Repayment through the existing `post_loan_installment` takes the balance to 0.00 and sets PAID_OFF. EUR loan: principal carried at the value-date rate, and the instalments realise FX_DIFF against that carrying value. Employee 3(ט) loan pays out (DR asset / CR bank). Cutover loans cannot be drawn. Tier 2 is refused. Caveat: `loans.created_by` is set by the client on INSERT, so maker-checker can be bypassed. The real control is the #35 bank match. | `loan-drawdown.test.ts` |
| #35 (drawdown) | FULL | `match_loan_drawdown_bank_line` writes a LOAN_DRAWDOWN claim that must match the bank line exactly: the net amount, INFLOW, the loan's bank account and currency. Wrong amount, direction or bank is refused. A second claim on the same loan is refused (23505). A client cannot insert the claim directly. An employee loan claims an OUTFLOW. | `loan-drawdown.test.ts` |
| #36 (drawdown) | FULL | Two READ COMMITTED sessions draw the same loan: the second blocks on the loan row and is then refused with ALREADY_DRAWN. Exactly one entry exists. The drawn loan's PLANNED instalment is forecast once. | `loan-drawdown.test.ts` |

## Ring 3 — the six partial items

| Item | Status | Migration | What closed it / what is left | Test |
|---|---|---|---|---|
| #45 Zero-PAN, 5 statutory columns | FULL | 0161 | A digits-only value (spaces and hyphens allowed) in the 5 name-skipped columns is refused when the whole value is a card number (IIN + length + Luhn). Any other value in those columns gets the full window scan. 9-digit customs numbers, 14-digit non-IIN customs numbers and an 18-digit allocation number with a PAN-shaped window inside still pass. Residual: a real 13–14-digit customs number that happens to pass IIN + Luhn is refused (from 2030, about 1 in 10 of the 14-digit numbers starting 30–39). | `ring3-partials.test.ts` |
| #41 Masav debits '504' | FULL | 0162 | `read_masav_debit_file_input` is the database builder: tenant codes, the server serial, the approved snapshots, the payer's Israeli id and `masav_ref20`. It is fail-closed on a stale snapshot, a revoked mandate, a code mismatch or a creation date after the value date. The TS generator builds the '504' file from it, and the file validates. The run is dispatched with that file's hash. A bank return parsed from our own bytes is matched and posted. As with credits, dispatch still accepts the hash that the client computes. | `ring3-partials.test.ts` |
| #14 Card cycle, reg. 6d self invoice | FULL | 0163 | A flagged card line blocks `close_vat_period_with_settlement` for its report until `link_card_reg6d_self_invoice` ties it to a POSTED entry with M and C facts. Both facts must have the same base as the card line, C deductible must not exceed M VAT, and both must sit in the card line's VAT period. One link per line and per entry; the link table is guard-written only. The FX purchase with markup was already covered by the `tests/ring3` #14 test. Closing a card billed in a foreign currency is not in the spec item, so `R3_CARD_FX_CYCLE_OPEN` stays fail-closed (0A000). | `ring3-partials.test.ts` |
| #30 FX revaluation, customer AR + 710 | FULL | 0164 | Foreign-currency 305/310/330/331/340/345 (customer account) and 710 (supplier account) open items are revalued at the period-end rate and reversed on day 1. Matching mirrors the existing 700 logic, and that 700 logic is unchanged. | `ring3-partials.test.ts` |
| #31 VAT amendment changing the net | PARTIAL | — | Ring 1 makes a VAT lock one-way (`0003` trigger: LOCKED → OPEN is forbidden), and no fact can be posted into a locked period. A filed period's facts therefore never change, so an AMENDMENT filing can only re-file the same net. Changing the net needs a Ring 1 decision: either a reopen path or corrections carried into the open period. That is not this lane's function. Rounding VAT per fact is still my reading of the spec. | — |
| #36 PII access log on cash-flow reads | PARTIAL | — | `pii_access_logs` is a Layer 6 table (spec 06, row 33). It needs `break_glass_access_logs`, the `il_erp_security_writer` role and a hash chain, and none of these are built. A stub table under that name would take over Layer 6's schema. | — |

## Deferred (by the brief)

| Item | Status | Reason |
|---|---|---|
| Gate B3 | DEFERRED | Needs real bank and card statements. |
| Live PISP provider (#44 live part) | DEFERRED | Needs a real Open Banking provider and consent. |
| Real HSM | DEFERRED | Needs the hardware or cloud HSM. |
