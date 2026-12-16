// ROUTE MODULES — the ONE file Layer 6 lanes share. Merge conflicts here are trivial: each lane adds exactly one import
// line and one array entry; on a conflict keep every line from both sides (order does not matter).
//
// A lane module lives in src/layer6/<lane>/routes.ts and exports a RouteModule (src/layer5/route-kit.ts):
//   import type { Operation } from '../../layer5/operations.js';          // type-only: no runtime import of operations.ts
//   import { fromQuery, refuseDryRun, type Route, type RouteModule, UUID } from '../../layer5/route-kit.js';
//   export const IAM_MODULE: RouteModule = { name: 'l6-iam', operations: { ... }, routes: [ ... ] };
// Console-only operations set `consoleOnly: true` and `mcp: false`. The gateway refuses them on channel MCP and for
// AGENT keys (403 CONSOLE_ONLY_OPERATION); createMcpServer() refuses to start if one is marked `mcp: true`.
// A console-only commit is `write: false`: `write` only switches on Idempotency-Key handling, which console sessions
// do not have; the single-use approval token is the replay guard (see the recipe in 0175).
import { RBAC_MODULE } from '../layer6/b-rbac/routes.js';
import { SECURITY_MODULE } from '../layer6/c-security/routes.js';
import { KMS_NETWORK_MODULE } from '../layer6/d-kms-network/routes.js';
import type { RouteModule } from './route-kit.js';
import { API_KEYS_MODULE } from './api-keys-routes.js';
import { AP_INBOX_MODULE } from './ap-inbox-routes.js';
import { BANK_RECON_MODULE } from './bank-recon-routes.js';
import { CRM_PACK_MODULE } from './crm-pack-routes.js';
import { DAILY_APPROVAL_MODULE } from './daily-approval-routes.js';
import { DIGITAL_DELIVERY_MODULE } from './digital-delivery-routes.js';
import { DOC_PAYLOAD_MODULE } from './doc-payload-routes.js';
import { DOCUMENT_PRINT_MODULE } from './document-print-routes.js';
import { ERP_UX_PARITY_MODULE } from './erp-ux-parity-routes.js';
import { FX_MODULE } from './fx-routes.js';
import { IMPORT_BONDED_MODULE } from './import-bonded-routes.js';
import { INVENTORY_OPS_MODULE } from './inventory-ops-routes.js';
import { MANAGEMENT_REPORTS_MODULE } from './management-reports-routes.js';
import { MASTER_SETUP_MODULE } from './master-setup-routes.js';
import { OPEN_ITEM_MODULE } from './open-item-routes.js';
import { PAYMENTS_CHEQUES_MODULE } from './payments-cheques-routes.js';
import { PRICING_MODULE } from './pricing-routes.js';
import { QUOTATIONS_MODULE } from './quotations-routes.js';
import { SHAAM_MODULE } from './shaam-routes.js';
import { STAGE2_MODULE } from './stage2-routes.js';
import { STATUTORY_FILES_MODULE } from './statutory-files-routes.js';
import { IDENTITY_MODULE } from '../layer6/a-identity/routes.js';
import { PRIVACY_MODULE } from '../layer6/e-privacy/routes.js';

export const ROUTE_MODULES: readonly RouteModule[] = [
  STAGE2_MODULE,
  API_KEYS_MODULE,
  DOCUMENT_PRINT_MODULE,
  QUOTATIONS_MODULE,
  DOC_PAYLOAD_MODULE,
  DAILY_APPROVAL_MODULE,
  PAYMENTS_CHEQUES_MODULE,
  SHAAM_MODULE,
  DIGITAL_DELIVERY_MODULE,
  OPEN_ITEM_MODULE,
  PRICING_MODULE,
  MASTER_SETUP_MODULE,
  INVENTORY_OPS_MODULE,
  FX_MODULE,
  BANK_RECON_MODULE,
  MANAGEMENT_REPORTS_MODULE,
  AP_INBOX_MODULE,
  CRM_PACK_MODULE,
  IMPORT_BONDED_MODULE,
  STATUTORY_FILES_MODULE,
  ERP_UX_PARITY_MODULE,
  IDENTITY_MODULE,
  // l6 lanes: one line each, e.g.  IAM_MODULE,
  RBAC_MODULE,
  SECURITY_MODULE,
  KMS_NETWORK_MODULE,
  PRIVACY_MODULE,
];
