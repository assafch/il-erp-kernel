# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, accounting invariant bypass, RLS isolation issue, or cryptographic defect in `il-erp-kernel`:

1. **Do not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** (Security Advisories) on this repository.
3. Include reproduction steps, affected migration or source file, and impact assessment.

## Security Architecture Highlights

- **PostgreSQL Row-Level Security (RLS)** enforced across every tenant-scoped table.
- **Append-only statutory tables** guarded by database triggers blocking `DELETE` and unauthorized `UPDATE`.
- **Zero-Trust AI/UI boundary:** External UIs and MCP clients submit intents only; the kernel exclusively calculates totals, VAT, numbering, signatures, and statutory exports.
- **Layer 6 Enterprise Security:** WebAuthn/OIDC identity, RBAC, durable refusals, SIEM event streams, envelope KMS encryption, and PII archive controls.
