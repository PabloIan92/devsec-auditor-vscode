# DevSec Auditor for VS Code, Cursor, Windsurf & Antigravity

Catch exposed Supabase tables, permissive `USING (true)` RLS policies, unsafe `SECURITY DEFINER` RPCs, leaked `service_role` keys, and fragile n8n workflows directly in your editor before they hit production. Built for SaaS founders, backend engineers, and automation agencies who want instant inline red/yellow squiggles, a live status-bar security score, and 1-click Quick Fixes with zero runtime dependencies and zero external network calls.

- **Download Latest `.vsix` (Free, MIT License):** [GitHub Release v1.0.0](https://github.com/PabloIan92/devsec-auditor-vscode/releases/tag/v1.0.0)
- **Upgrade to DevSec Auditor Pro (`$99` one-time):** [Get Pro License Key on Gumroad](https://pablian.gumroad.com/l/dtczmd?utm_source=github&utm_medium=readme&utm_campaign=devsec_vscode)
- **Hosted Apify Standby MCPs (`$0.05/audit`):** [Supabase RLS MCP](https://apify.com/pabloian92/mcp-supabase-rls-auditor?utm_source=github&utm_medium=readme&utm_campaign=devsec_vscode) | [n8n Reliability MCP](https://apify.com/pabloian92/mcp-n8n-reliability-auditor?utm_source=github&utm_medium=readme&utm_campaign=devsec_vscode) | [ISP Network MCP](https://apify.com/pabloian92/mcp-isp-network-auditor?utm_source=github&utm_medium=readme&utm_campaign=devsec_vscode)

## Quickstart: Install in 15 Seconds

Download the pre-built `.vsix` binary from GitHub Releases and install it into VS Code, Cursor, Windsurf, or Antigravity:

```bash
curl -LO https://github.com/PabloIan92/devsec-auditor-vscode/releases/download/v1.0.0/devsec-auditor-vscode-1.0.0.vsix

# VS Code
code --install-extension devsec-auditor-vscode-1.0.0.vsix

# Cursor
cursor --install-extension devsec-auditor-vscode-1.0.0.vsix

# Windsurf
windsurf --install-extension devsec-auditor-vscode-1.0.0.vsix
```

Or build from source locally (Node.js 18+, zero runtime dependencies, 18 tests passing in ~100ms):

```bash
git clone https://github.com/PabloIan92/devsec-auditor-vscode.git
cd devsec-auditor-vscode
npm test
npx --yes @vscode/vsce package --no-dependencies
```

## Inline Diagnostics & Quick Fix Preview

```text
  supabase/migrations/001_orders.sql
  ---------------------------------------------------------------------------
  1 | CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid);
    | ^^^^^^^^^^^^^^^^^^^^^^^^^^
    | [RLS-001] Table public.orders is created without ENABLE ROW LEVEL SECURITY.
    |  💡 Quick Fix: DevSec Fix: Insert ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
  2 |
  3 | CREATE POLICY open_read ON public.orders FOR SELECT TO anon USING (true);
    | ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
    | [RLS-002] Policy open_read on public.orders uses USING (true) without scoped auth.
    |  💡 Quick Fix: DevSec Fix: Scope policy with USING (auth.uid() = user_id)

  Status Bar:  [ $(error) DevSec: 55/100 (2 issues) ]
```

```text
  workflows/stripe-webhook.json (n8n)
  ---------------------------------------------------------------------------
  6 | "name": "Charge API",
    | ^^^^^^^^^^^^^^^^^^^^
    | [N8N-001] Node "Charge API" (n8n-nodes-base.httpRequest) has retryOnFail disabled.
    |  💡 Quick Fix: DevSec Fix: Enable retryOnFail on "Charge API"
 14 | "value": "Bearer live_token_..."
    | ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
    | [N8N-003] Hardcoded credential at "headerParameters.Authorization" (Bearer <redacted>).
    |  💡 Quick Fix: DevSec Fix: Replace hardcoded secret with ={{ $env.HEADERPARAMETERS_AUTHORIZATION }}
```

## 9 Static Security & Reliability Rules

Verified by **18 tests** (`node --test`, ~100ms total runtime) and aligned with our open-source engines (`PabloIan92/supabase-rls-auditor` and `PabloIan92/mcp-n8n-reliability-auditor`).

| Rule ID | Target | Severity | Quick Fix Included | What It Catches |
| :--- | :--- | :---: | :---: | :--- |
| `RLS-001` | Supabase `.sql` | CRITICAL | Yes | `CREATE TABLE public.*` without `ENABLE ROW LEVEL SECURITY` (cross-migration aware in workspace scan) |
| `RLS-002` | Supabase `.sql` | HIGH | Yes | `CREATE POLICY ... USING (true)` or `WITH CHECK (true)` exposed to `anon`/`public` |
| `RPC-001` | Supabase `.sql` | HIGH | Yes | `SECURITY DEFINER` function missing `SET search_path = public, pg_temp` or `auth.uid()` guard |
| `SEC-001` | `.sql`/`.ts`/`.js`/`.env` | CRITICAL | Yes | Leaked `SUPABASE_SERVICE_ROLE_KEY`, `VITE_*SERVICE_ROLE*`, `service_role`, or hardcoded JWTs (auto-redacted) |
| `N8N-001` | n8n `.json` | MEDIUM | Yes | HTTP/external/DB n8n nodes missing `retryOnFail: true` |
| `N8N-002` | n8n `.json` | HIGH | Yes | n8n workflow missing an Error Trigger node and `settings.errorWorkflow` |
| `N8N-003` | n8n `.json` | CRITICAL | Yes | Hardcoded API keys, Bearer tokens, or passwords inside n8n node parameters |
| `N8N-004` | n8n `.json` | HIGH | Yes | n8n Webhook node lacking `responseNode`, DLQ, `idempotencyKey`, or `continueErrorOutput` |
| `N8N-005` | n8n `.json` | CRITICAL | Manual | Self-referencing nodes or multi-node connection cycles creating infinite loop risk |

## Sample Workspace Audit JSON Output

Running `DevSec Auditor: Audit Entire Workspace (Pro)` exports a structured Markdown (`devsec-audit-report.md`) and/or JSON (`devsec-audit-report.json`) report:

```json
{
  "auditedFiles": 2,
  "totalFindings": 1,
  "score": 75,
  "grade": "B",
  "riskLevel": "medium",
  "counts": { "critical": 1, "high": 0, "medium": 0, "low": 0 },
  "findings": [
    {
      "ruleId": "RLS-001",
      "severity": "CRITICAL",
      "filePath": "supabase/migrations/001_init.sql",
      "line": 2,
      "message": "Table public.audit_logs is created without ENABLE ROW LEVEL SECURITY, exposing rows through PostgREST.",
      "fix": "ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;"
    }
  ]
}
```

## Pricing: Free IDE Extension vs. Pro Pack

| Capability | Free (`$0`, MIT License) | DevSec Auditor Pro (`$99` one-time) |
| :--- | :---: | :---: |
| Real-time inline diagnostics (`RLS-001`..`SEC-001`, `N8N-001`..`N8N-005`) | Included | Included |
| Live Status Bar security score (`0-100`) | Included | Included |
| Single-file 1-click Quick Fix CodeActions (`Ctrl+.` / `Cmd+.`) | Included | Included |
| Cross-migration Workspace-Wide Batch Audit Export (Markdown & JSON) | Upgrade | Included |
| Automated Bulk Quick-Fix Patch Runner across entire repo | Upgrade | Included |
| 1-click Apify Standby MCP Config Generator (`mcp.json` for Cursor/Windsurf) | Upgrade | Included |
| Production Webhook DLQ Shield n8n Templates & Playbooks | Upgrade | Included |

- **Pricing anchor:** A single leaked Supabase table or silent Stripe webhook outage easily costs `$500+` in incident response and lost orders. The core IDE linter is **100% free (`$0`, open-source MIT license)** forever. **DevSec Auditor Pro** is a **`$99` one-time** Gumroad license (no recurring seat tax) verified directly via `DevSec Auditor: Activate Pro License Key`.
- **Need agent-callable cloud audits?** Pair with our hosted Pay-Per-Event Apify Standby MCP servers (`$0.05/audit`, `$0` on errors):
  - [Supabase RLS Auditor MCP](https://apify.com/pabloian92/mcp-supabase-rls-auditor?utm_source=github&utm_medium=readme&utm_campaign=devsec_vscode)
  - [n8n Reliability Auditor MCP](https://apify.com/pabloian92/mcp-n8n-reliability-auditor?utm_source=github&utm_medium=readme&utm_campaign=devsec_vscode)
  - [ISP Network Auditor MCP](https://apify.com/pabloian92/mcp-isp-network-auditor?utm_source=github&utm_medium=readme&utm_campaign=devsec_vscode)

## Commands

Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) and run:

1. `DevSec Auditor: Audit Current File` (Free)
2. `DevSec Auditor: Audit Entire Workspace (Pro)`
3. `DevSec Auditor: Apply Bulk Quick-Fix Patches (Pro)`
4. `DevSec Auditor: Activate Pro License Key`
5. `DevSec Auditor: Copy Apify MCP Config`

## Security, Zero-Credentials & Privacy

- **100% local-first & read-only:** All SQL, secret, and n8n JSON static analysis runs locally inside your editor process with zero telemetry and no data stored externally.
- **Zero-credentials required:** Never connects to your Supabase database or n8n instance. Secret values matched by `SEC-001` or `N8N-003` are redacted before rendering snippets.
- **Single optional outbound call:** Network access occurs only if you explicitly invoke `DevSec Auditor: Activate Pro License Key`, which posts your license key over HTTPS to the official Gumroad License API (`https://api.gumroad.com/v2/licenses/verify`).
- **Open-source MIT license:** Full source code is auditable with zero third-party runtime dependencies.

## FAQ & Limitations

### Does this extension send my SQL migrations or n8n workflows to any external server?
No. Analysis is 100% stateless and local-first in pure Node.js. Neither source files nor diagnostics ever leave your machine.

### Will it spam errors on normal JSON files like `package.json` or `tsconfig.json`?
No. The analyzer verifies that a JSON file matches the n8n workflow schema (`nodes` array with `connections` or `n8n-nodes-*` types) before running `N8N-*` rules. Standard JSON files are skipped cleanly.

### How does single-file mode handle RLS enabled in a separate migration file?
Single-file mode inspects the active SQL buffer immediately as you type. Running `DevSec Auditor: Audit Entire Workspace (Pro)` performs a two-pass scan across all migration files so tables enabled in later `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` migrations do not trigger `RLS-001`.

### Does static analysis replace manual PostgreSQL penetration testing?
Static rules catch the highest-impact Supabase and n8n misconfigurations automatically on every keystroke (`RLS-001` through `N8N-005`). Always verify complex multi-tenant row predicates and business authorization logic against your production threat model.
