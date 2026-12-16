# Layer 6 lane D — torture map (06-iam spec §4 #1–45, §5.3 #46–51)

Lane D owns tables #28–#32: `tenant_kms_keys`, `kms_key_events`, `tenant_ip_allowlists`, `ip_allowlist_bypass_grants`,
`attachment_scan_jobs`. Test titles carry the `#NN` tag. Status values: IMPLEMENTED, PARTIAL, DEFERRED, OTHER LANE.

## Lane D items

| # | Item | Status | Where | Notes |
|---|------|--------|-------|-------|
| 25 | KMS Israel only + account pinning + EncryptionContext | IMPLEMENTED | `kms.test.ts` | DB CHECK refuses us-east-1, `alias/*`, `mrk-*`, non-me-west1 GCP; trigger refuses an AWS account not in `kernel_vendor_identity.allowed_kms_account_ids`; stub refuses the same refs; the wrap is bound to {t, env, kp, kv} (`envelope.test.ts`). |
| 26 | Dual-cloud restore in GCP me-west1 with zero AWS | IMPLEMENTED | `kms.test.ts` | `BACKUP_ENCRYPT` without an independent secondary wrap fails the CHECK; restore drill with the AWS stub disabled recovers the DEK from the GCP me-west1 wrap and decrypts the synthetic backup (zero AWS calls). Local stubs only. |
| 27 | AAD v1 + HKDF subkey + column-swap block | IMPLEMENTED | `envelope.test.ts` | TS only (`src/layer6/d-kms-network/envelope.ts`). Column, row, tenant, env, table and key-version swaps fail; same plaintext twice gives different salt, nonce and ciphertext. Wiring into Ring 2/3/5 encrypt paths = INTEGRATION. |
| 28 | Monotonic KMS lifecycle + `kms_key_events` + 7-year protection | IMPLEMENTED | `kms.test.ts` | RETIRED→ACTIVE refused; a RETIRED version cannot take new ciphertext and an AP upload without a version gets the ACTIVE one; second ROTATING refused; a rotation without an event refused at COMMIT; shred of `BACKUP_ENCRYPT` refused; shred of `AP_ATTACHMENTS` inside 7 years refused; a RETIRED key still decrypts; SHREDDED never decrypts. Legal-hold branch is in the trigger, not exercised by a test (no legal-hold fixture). |
| 29 | 3-bucket CDR pipeline + §18ב PAdES original | IMPLEMENTED | `attachment-scan.test.ts` | PAdES-signed PDF: byte-exact original in the WORM bucket (`VALID_PADES`), CDR copy without JS / OpenAction for OCR / UI; OCR / serve on QUARANTINED or MALWARE_BLOCKED refused. Stub detects the PAdES dictionary only; real signature verification stays with the signature worker. |
| 30 | Compression bombs, forbidden MIME, TOCTOU, sandbox caps | PARTIAL | `attachment-scan.test.ts` | EICAR → MALWARE_BLOCKED; 101 MB Flate bomb → DECOMPRESSION_LIMIT; 120 M-pixel PNG → RESOURCE_LIMIT; SVG / HTML → MIME_NOT_ALLOWED; object replaced in quarantine → TOCTOU_OBJECT_REPLACED. Not here: cgroup caps and network isolation of the CDR container (PLATFORM_OPS). |
| 31 | X-Forwarded-For spoof + DB IP enforcement + CIDR CHECK | PARTIAL | `ip-allowlist.test.ts` | CHECK refuses 10/8, 0/0, private and loopback ranges; `l6d_assert_client_ip()` returns `IP_BLOCKED` for an outside address. Not here: edge stripping of X-Forwarded-For and the call inside `begin_request()` (lane C adds `request_context.client_ip`). |
| 32 | Self-lockout prevention + bypass grants | IMPLEMENTED | `ip-allowlist.test.ts` | ENFORCE with no row → `IPAL_LAST_ACTIVE_ROW`; ENFORCE / ADD / DEACTIVATE that excludes the actor's own address → `IPAL_SELF_LOCKOUT` (gateway commit); a raw guard UPDATE that would leave ENFORCE with no row → `IPAL_LAST_ACTIVE_ROW` at COMMIT; bypass needs an active OWNER + verified hardware key, server-set 24 h delay + 2 h window, dates cannot be forged. Not tested: the ALLOW decision inside an open bypass window (it needs the 24 h delay to pass). Owner alert on a new grant = INTEGRATION (lane C `security_events`). |

## Shared items touched by lane D

| # | Item | Status | Where | Notes |
|---|------|--------|-------|-------|
| 38 | `created_at` / `granted_at` forgery | PARTIAL | `kms.test.ts`, `ip-allowlist.test.ts` | Lane D tables only: `kms_key_events.created_at`, bypass-grant dates, allowlist `created_at`, scan-job `created_at` are server-set. Other tables = OTHER LANE. |
| 39 | RLS by permission on security tables + composite FKs | PARTIAL | `kms.test.ts`, `ip-allowlist.test.ts`, `attachment-scan.test.ts` | OPERATOR refused (`SECURITY_ROLE_REQUIRED`); tier / CPA roles have no grant on lane D tables; composite KMS FK refuses an unknown key version. READONLY role fixture and the other security tables = OTHER LANE. |
| 40 | MCP block on Layer 6 | PARTIAL | `kms.test.ts`, `ip-allowlist.test.ts`, `console-routes.test.ts` | Every lane D operation is console-only, not an MCP tool, and on the security-domain blocklist; AGENT key → `CONSOLE_ONLY_OPERATION` (gateway) and `CONSOLE_ONLY_ACTION` (DB). Other lanes' operations = OTHER LANE. |
| 51 | Zero public attachment URLs | PARTIAL | `attachment-scan.test.ts` | `l6d_attachment_servable()` is the lane D read path and returns the CDR-clean URI for CLEAN files only; tier roles cannot read scan jobs; the console list has no URI. Open: tier roles still have a direct SELECT on `ap_inbox_files` (incl. `storage_uri`, `quarantine_uri`) = INTEGRATION. Not here: signed URL ≤ 120 s and the `pii_access_logs` row (lane E). |

## Other items

| # | Status |
|---|--------|
| 1–24 | OTHER LANE |
| 33–37 | OTHER LANE |
| 41–45 | OTHER LANE |
| 46–50 | OTHER LANE |

## Totals (lane D rows)

- IMPLEMENTED: 6 (#25, #26, #27, #28, #29, #32)
- PARTIAL: 6 (#30, #31, #38, #39, #40, #51)
- DEFERRED: 0
- OTHER LANE: 39 (#1–24, #33–37, #41–50)
