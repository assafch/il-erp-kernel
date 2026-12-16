# `il-erp-kernel` — Open-Source Headless Israeli ERP & Accounting Kernel

[![Live Interactive Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0f766e?style=for-the-badge)](https://assafch.github.io/il-erp-kernel/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue?style=for-the-badge)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178c6?style=for-the-badge&logo=typescript&logoColor=white)](tsconfig.json)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%2B%20RLS-336791?style=for-the-badge&logo=postgresql&logoColor=white)](db/migrations)
[![MCP Native](https://img.shields.io/badge/Protocol-REST%20%2B%20MCP-7c3aed?style=for-the-badge)](src/layer5/mcp.ts)

**Headless, API + MCP-first double-entry accounting & ERP kernel engineered for Israeli Tax Authority statutory compliance (2026 specs).**

Build custom ERP, invoicing, billing, or AI-agent UIs on top of a strict PostgreSQL + TypeScript accounting kernel — without ever touching double-entry math, gap-free document numbering, VAT rounding, SHAAM Israel Invoices allocation, `Open Format 1.31` (*מבנה אחיד*), `PCN874`, `Form 856`, or `PAdES` electronic signatures.

**[Launch Interactive Simulator & Compliance Explorer →](https://assafch.github.io/il-erp-kernel/)**

---

## עברית — תקציר מהיר

**`il-erp-kernel`** הוא **קרנל הנהלת חשבונות ו-ERP ישראלי בקוד פתוח (Headless, API + MCP-First)** שנכתב מאפס (`clean-room`) על בסיס הוראות ניהול פנקסים ומפרטי רשות המסים לשנת 2026.

המטרה: לאפשר למפתחים, עסקים וסוכני AI (כמו Claude Code / MCP) לבנות ממשקי משתמש מותאמים אישית מעל ליבה חשבונאית קשיחה — בלי לסכן את הציות הרגולטורי, הנהלת החשבונות הכפולה, המספור הרציף, חשבוניות ישראל (שע"מ), `PCN874`, `טופס 856` ו`מבנה אחיד 1.31`.

> **הבהרה חשובה:** התוכנה מסופקת כקוד פתוח תחת רישיון `AGPL-3.0` ואינה רשומה כעת במרשם התוכנות של רשות המסים. ראו [DISCLAIMER.md](DISCLAIMER.md).

---

## Why a Headless ERP Kernel?

Traditional ERPs lock business workflows, UI, and statutory bookkeeping into a single monolith. `il-erp-kernel` enforces a **Zero-Trust UI Boundary**:

- **External UIs & AI Agents** submit JSON intents via **REST API** or **Model Context Protocol (MCP)**.
- **The Kernel exclusively** computes `BIGINT` agorot math, validates 18% VAT, locks gap-free document series (`SELECT ... FOR UPDATE`), runs SHAAM allocation sagas, writes immutable double-entry journal postings, signs PDFs (`מקור` / `העתק` / `טיוטה`), and exports statutory tax files.

```mermaid
flowchart LR
    UI["Custom Web / Mobile UI"] -->|REST JSON Intents| GW["Layer 5: API Gateway & MCP Server"]
    AI["AI Agents (Claude / MCP)"] -->|MCP Tools| GW
    GW --> L6["Layer 6: Identity, WebAuthn, RBAC, KMS"]
    L6 --> CORE["Rings 1–4: PostgreSQL Double-Entry Kernel (280 Migrations, RLS, Triggers)"]
    CORE --> STAT["Statutory Engine: Open Format 1.31 · PCN874 · Form 856 · SHAAM v2 · PAdES PDF"]
```

---

## Statutory & Engineering Capabilities

| Domain | Implemented Capabilities |
| :--- | :--- |
| **Core Double-Entry Ledger (Ring 1)** | Strict `BIGINT` agorot (`10⁻²`) & unit-price micros (`10⁻⁴`) — zero IEEE-754 floats. Physical separation between mutable drafts and append-only permanent ledger tables guarded by PostgreSQL triggers. |
| **Gap-Free Numbering & Immutability** | Per-series row locking (`SELECT ... FOR UPDATE` on `document_series_counters`) paired with mandatory `Idempotency-Key`. Reversals via linked credit notes (`330`) and storno journal entries only. |
| **Israel Tax Authority Exports** | Byte-level serializers for **Open Format 1.31** (`INI.TXT` / `BKMVDATA.TXT`, `ISO-8859-8-i`), **PCN874** monthly VAT reports (with 9-digit allocation numbers), **Form 856 / 857** withholding tax, and **System 1000**. |
| **SHAAM Israel Invoices (API v2)** | OAuth2 single-use refresh-token rotation under `SELECT ... FOR UPDATE`, 2026 threshold enforcement (`5,000 ₪` pre-VAT), allocation retry worker, and refusal handling. |
| **Electronic Documents & PAdES** | One-shot `"מקור"` (Original) tracking, `"העתק"` (Copy) watermarking, PAdES cryptographic signing, and **Section 18ב(ד) Cash Guard** blocking electronic dispatch of cash/negotiable-check receipts under `SECURE_ONLY` mode. |
| **Treasury & Banking (Ring 3)** | Bank statement parsers, MASAV credit/debit builders, statutory FX revaluation, cheque register, and automated reconciliation suggestions. |
| **Operations Packs (Ring 4)** | Inventory costing & stock movements, import landed-cost & bonded warehouse workflows, fixed assets depreciation, finance ops, and CRM/collections pack. |
| **Enterprise Security (Layer 6)** | Multi-tenant PostgreSQL Row-Level Security (RLS), WebAuthn & OIDC identity, fine-grained RBAC, break-glass audit trail, SIEM streaming, KMS envelope encryption, and quarterly off-site backup verification. |

### By the Numbers

- **280** PostgreSQL SQL migrations (`db/migrations/`)
- **82** TypeScript kernel modules (`src/`) + **7** CPA/Operator Console modules (`apps/console/`)
- **143** Vitest automated test suites (`tests/`)

---

## Quickstart

### Prerequisites
- Node.js `>= 20`
- PostgreSQL `16+` (or Docker Compose)

### 1. Start PostgreSQL & Install Dependencies

```bash
git clone https://github.com/assafch/il-erp-kernel.git
cd il-erp-kernel
docker compose up -d
npm ci
```

### 2. Run Migrations & Verify TypeScript

```bash
npm run db:migrate
npm run typecheck
```

### 3. Run the Kernel Services

```bash
# REST API Gateway
npm run start:gateway

# Model Context Protocol (MCP) Server for AI Agents
npm run start:mcp

# Background Worker (SHAAM allocations, AP inbox, webhooks)
npm run start:worker
```

### 4. Generate Synthetic Demo Corpus (2,500+ Records)

```bash
npm run demo-seed
```

For production hardening, roles, and console login setup, see [docs/operator-runbook.md](docs/operator-runbook.md) and [docs/console-login.md](docs/console-login.md).

---

## Project Structure

```text
il-erp-kernel/
├── db/migrations/       # 280 PostgreSQL migrations (Rings 1–4, Layer 5–6, RLS & triggers)
├── src/
│   ├── bin/             # Entrypoints: gateway.ts, mcp.ts, worker.ts
│   ├── ring1/           # Open Format 1.31, PCN874, FX loader, ISO-8859-8-i encoding
│   ├── ring2/           # SHAAM v2 client/worker, Form 856/857, System 1000, AP inbox
│   ├── ring3/           # Bank statement parsers & treasury
│   ├── compliance/      # PAdES signing, digital delivery, MASAV, statutory PDF/report renderer
│   ├── layer5/          # REST API gateway, MCP server, domain routes, webhooks
│   └── layer6/          # WebAuthn/OIDC identity, RBAC, security/SIEM, KMS, privacy
├── apps/console/        # Built-in operator & CPA reporting console
├── tests/               # 143 Vitest compliance, invariant, and integration test suites
└── site/                # Interactive GitHub Pages demo & compliance simulator
```

---

## License & Commercial Use

This project is dual-ready under the **GNU Affero General Public License v3.0 ([AGPL-3.0](LICENSE))**:

- **Open Source (AGPL-3.0):** Free to use, study, modify, and self-host. If you run a modified version as a network service / SaaS, you must disclose your source code under AGPL-3.0.
- **Commercial / Proprietary SaaS License:** Want to embed `il-erp-kernel` inside a closed-source commercial SaaS or enterprise product without AGPL-3.0 copyleft obligations? Open an issue or contact the maintainer for a commercial license.

---

## Disclaimer

This software is provided **"AS IS"** without warranty and is **not** a registered bookkeeping program with the Israel Tax Authority. Read [DISCLAIMER.md](DISCLAIMER.md) before using it in any production or statutory context.
