'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  analyzeDocument,
  analyzeWorkspaceFiles,
  applyQuickFixesToText,
  renderMarkdownReport,
  renderJsonReport,
  splitSqlStatements,
} = require('../src/analyzer');

const {
  verifyGumroadLicense,
  maskLicenseKey,
  buildApifyMcpConfig,
} = require('../src/license');

// ---------------------------------------------------------------------------
// 1. Supabase SQL Rules
// ---------------------------------------------------------------------------

test('RLS-001: flags public table without ENABLE ROW LEVEL SECURITY and Quick Fix resolves it', () => {
  const sql = 'CREATE TABLE public.orders (\n  id uuid PRIMARY KEY,\n  user_id uuid NOT NULL\n);\n';
  const res = analyzeDocument({ filePath: 'migrations/001_orders.sql', content: sql });

  assert.equal(res.fileType, 'sql');
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].ruleId, 'RLS-001');
  assert.equal(res.findings[0].severity, 'CRITICAL');
  assert.equal(res.score, 75);
  assert.ok(res.findings[0].quickFix);

  const { patchedText, changed, appliedFixes } = applyQuickFixesToText(sql, res.findings);
  assert.equal(changed, true);
  assert.equal(appliedFixes.length, 1);
  assert.match(patchedText, /ALTER TABLE public\.orders ENABLE ROW LEVEL SECURITY;/);

  const rescan = analyzeDocument({ filePath: 'migrations/001_orders.sql', content: patchedText });
  assert.equal(rescan.findings.length, 0);
  assert.equal(rescan.score, 100);
});

test('RLS-001: ignores commented-out CREATE TABLE and respects dollar-quoted semicolons', () => {
  const sql = `
-- CREATE TABLE public.commented_out (id int);
/* CREATE TABLE public.block_commented (id int); */
CREATE TABLE public.invoices (id uuid PRIMARY KEY);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE OR REPLACE FUNCTION public.safe_fn()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Unauthorized';
  END IF;
END;
$$;
`;
  const stmts = splitSqlStatements(sql);
  assert.equal(stmts.length, 3);
  const res = analyzeDocument({ filePath: '002_safe.sql', content: sql });
  assert.equal(res.findings.length, 0);
  assert.equal(res.score, 100);
});

test('RLS-002: flags overly permissive USING (true) policy and Quick Fix scopes it', () => {
  const sql = `
CREATE TABLE public.profiles (id uuid PRIMARY KEY, user_id uuid);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY open_read ON public.profiles FOR SELECT TO anon USING (true);
`;
  const res = analyzeDocument({ filePath: '003_policy.sql', content: sql });
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].ruleId, 'RLS-002');
  assert.equal(res.findings[0].severity, 'HIGH');
  assert.ok(res.findings[0].quickFix);

  const { patchedText, changed } = applyQuickFixesToText(sql, res.findings);
  assert.equal(changed, true);
  assert.match(patchedText, /USING \(auth\.uid\(\) = user_id\)/);

  const rescan = analyzeDocument({ filePath: '003_policy.sql', content: patchedText });
  assert.equal(rescan.findings.length, 0);
});

test('RPC-001: flags SECURITY DEFINER without SET search_path and Quick Fix injects search_path', () => {
  const sql = `
CREATE OR REPLACE FUNCTION public.delete_account()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Unauthorized';
  END IF;
END;
$$;
`;
  const res = analyzeDocument({ filePath: '004_rpc.sql', content: sql });
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].ruleId, 'RPC-001');
  assert.ok(res.findings[0].quickFix);

  const { patchedText, changed } = applyQuickFixesToText(sql, res.findings);
  assert.equal(changed, true);
  assert.match(patchedText, /SET search_path = public, pg_temp/);

  const rescan = analyzeDocument({ filePath: '004_rpc.sql', content: patchedText });
  assert.equal(rescan.findings.length, 0);
});

test('RPC-001: flags SECURITY DEFINER with search_path but missing auth guard', () => {
  const sql = `
CREATE FUNCTION public.admin_wipe()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  DELETE FROM public.logs;
END;
$$;
`;
  const res = analyzeDocument({ filePath: '005_rpc_noguard.sql', content: sql });
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].ruleId, 'RPC-001');
  assert.match(res.findings[0].message, /auth\.uid\(\)/);
});

// ---------------------------------------------------------------------------
// 2. Secret Leak Detection (SEC-001)
// ---------------------------------------------------------------------------

test('SEC-001: detects leaked JWT and service_role in TS/JS/SQL and redacts snippet', () => {
  const fakeJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signature1234567890';
  const ts = `const key = "${fakeJwt}";\nexport const cfg = { role: "service_role" };\n`;
  const res = analyzeDocument({ filePath: 'src/client.ts', content: ts });

  assert.equal(res.fileType, 'code');
  assert.equal(res.findings.length, 2);
  assert.equal(res.findings[0].ruleId, 'SEC-001');
  assert.ok(!res.findings[0].snippet.includes(fakeJwt), 'JWT must be redacted from diagnostic snippet');
  assert.match(res.findings[0].snippet, /<redacted-jwt>/);

  const { patchedText, changed } = applyQuickFixesToText(ts, [res.findings[0]]);
  assert.equal(changed, true);
  assert.match(patchedText, /process\.env\.SUPABASE_SERVICE_ROLE_KEY/);
});

test('SEC-001: allows placeholder in .env.example but flags concrete service_role secret', () => {
  const safeEnv = 'SUPABASE_SERVICE_ROLE_KEY=<YOUR_SERVICE_ROLE_KEY>\n';
  const safeRes = analyzeDocument({ filePath: '.env.example', content: safeEnv });
  assert.equal(safeRes.findings.length, 0);

  const badEnv = 'SUPABASE_SERVICE_ROLE_KEY=super_secret_live_value_99887766\n';
  const badRes = analyzeDocument({ filePath: '.env.example', content: badEnv });
  assert.equal(badRes.findings.length, 1);
  assert.equal(badRes.findings[0].ruleId, 'SEC-001');
  assert.ok(!badRes.findings[0].snippet.includes('super_secret_live_value_99887766'));

  const { patchedText } = applyQuickFixesToText(badEnv, badRes.findings);
  assert.match(patchedText, /SUPABASE_SERVICE_ROLE_KEY=<YOUR_SERVICE_ROLE_KEY>/);
});

// ---------------------------------------------------------------------------
// 3. n8n Workflow JSON Rules
// ---------------------------------------------------------------------------

test('n8n: ignores standard non-n8n JSON files such as package.json', () => {
  const pkgJson = JSON.stringify({ name: 'my-app', version: '1.0.0', dependencies: {} }, null, 2);
  const res = analyzeDocument({ filePath: 'package.json', content: pkgJson });
  assert.equal(res.fileType, 'json-other');
  assert.equal(res.findings.length, 0);
  assert.equal(res.score, 100);
});

test('n8n: detects missing retry, missing error trigger, hardcoded Bearer/API key, and webhook without DLQ', () => {
  const workflow = {
    name: 'Stripe Order Sync',
    nodes: [
      {
        id: '1',
        name: 'Stripe Webhook',
        type: 'n8n-nodes-base.webhook',
        parameters: { path: 'stripe-events' },
      },
      {
        id: '2',
        name: 'Charge API',
        type: 'n8n-nodes-base.httpRequest',
        parameters: {
          url: 'https://api.example.com/v1/orders',
          headerParameters: {
            parameters: [
              { name: 'Authorization', value: 'Bearer live_token_abc1234567890xyz' },
            ],
          },
          apiKey: 'abcd1234efgh5678ijkl9012',
        },
      },
    ],
    connections: {
      'Stripe Webhook': {
        main: [[{ node: 'Charge API', type: 'main', index: 0 }]],
      },
    },
  };

  const jsonText = JSON.stringify(workflow, null, 2);
  const res = analyzeDocument({ filePath: 'workflows/stripe.json', content: jsonText });

  assert.equal(res.fileType, 'n8n');
  const ruleIds = res.findings.map((f) => f.ruleId);
  assert.ok(ruleIds.includes('N8N-001'), 'Expected N8N-001 missing retryOnFail');
  assert.ok(ruleIds.includes('N8N-002'), 'Expected N8N-002 missing Error Trigger');
  assert.ok(ruleIds.includes('N8N-003'), 'Expected N8N-003 hardcoded secret');
  assert.ok(ruleIds.includes('N8N-004'), 'Expected N8N-004 webhook missing DLQ/response');

  // Verify raw secrets are not leaked in snippets
  for (const f of res.findings.filter((x) => x.ruleId === 'N8N-003')) {
    assert.ok(!f.message.includes('live_token_abc1234567890xyz'));
    assert.ok(!f.message.includes('abcd1234efgh5678ijkl9012'));
  }

  // Apply bulk quick fixes and ensure resulting JSON is syntactically valid and resolves all fixable issues
  const { patchedText, changed, appliedFixes } = applyQuickFixesToText(jsonText, res.findings);
  assert.equal(changed, true);
  assert.ok(appliedFixes.length >= 4);

  const parsedPatched = JSON.parse(patchedText);
  assert.equal(parsedPatched.settings.errorWorkflow, 'error-handler-workflow');

  const rescan = analyzeDocument({ filePath: 'workflows/stripe.json', content: patchedText });
  assert.equal(rescan.findings.length, 0);
  assert.equal(rescan.score, 100);
});

test('n8n: detects self-loop and multi-node cycles (N8N-005)', () => {
  const cyclicWorkflow = {
    name: 'Cyclic Loop',
    settings: { errorWorkflow: 'err-wf' },
    nodes: [
      { id: '1', name: 'Step A', type: 'n8n-nodes-base.httpRequest', retryOnFail: true, parameters: {} },
      { id: '2', name: 'Step B', type: 'n8n-nodes-base.httpRequest', retryOnFail: true, parameters: {} },
    ],
    connections: {
      'Step A': { main: [[{ node: 'Step B', type: 'main', index: 0 }]] },
      'Step B': { main: [[{ node: 'Step A', type: 'main', index: 0 }]] },
    },
  };

  const res = analyzeDocument({
    filePath: 'workflows/cyclic.json',
    content: JSON.stringify(cyclicWorkflow, null, 2),
  });
  const loops = res.findings.filter((f) => f.ruleId === 'N8N-005');
  assert.equal(loops.length, 1);
  assert.equal(loops[0].severity, 'CRITICAL');
  assert.match(loops[0].message, /Cycle detected/i);
});

test('n8n: clean hardened workflow with n8n env expressions scores 100/100', () => {
  const cleanWorkflow = {
    name: 'Hardened Billing Flow',
    nodes: [
      {
        id: '1',
        name: 'Order Webhook',
        type: 'n8n-nodes-base.webhook',
        retryOnFail: true,
        onError: 'continueErrorOutput',
        parameters: { path: 'orders', idempotencyKey: '={{ $json.eventId }}' },
      },
      {
        id: '2',
        name: 'Call ERP',
        type: 'n8n-nodes-base.httpRequest',
        settings: { retryOnFail: true, maxRetries: 3 },
        parameters: {
          url: 'https://erp.example.com/sync',
          apiKey: '={{ $env.ERP_API_KEY }}',
        },
      },
      {
        id: '3',
        name: 'Error Trigger',
        type: 'n8n-nodes-base.errorTrigger',
        parameters: {},
      },
    ],
    connections: {
      'Order Webhook': { main: [[{ node: 'Call ERP', type: 'main', index: 0 }]] },
    },
  };

  const res = analyzeDocument({
    filePath: 'workflows/clean.json',
    content: JSON.stringify(cleanWorkflow, null, 2),
  });
  assert.equal(res.findings.length, 0);
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A');
});

// ---------------------------------------------------------------------------
// 4. Workspace Batch Audit & Report Renderers
// ---------------------------------------------------------------------------

test('Workspace batch audit tracks cross-migration RLS enablement and renders Markdown/JSON reports', () => {
  const audit = analyzeWorkspaceFiles([
    {
      filePath: 'supabase/migrations/001_init.sql',
      content: 'CREATE TABLE public.accounts (id uuid PRIMARY KEY);\nCREATE TABLE public.audit_logs (id uuid PRIMARY KEY);\n',
    },
    {
      filePath: 'supabase/migrations/002_rls.sql',
      content: 'ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;\n',
    },
    {
      filePath: 'package.json',
      content: '{"name": "demo"}',
    },
  ]);

  assert.equal(audit.auditedFiles, 2);
  // public.accounts was enabled in 002_rls.sql, so only public.audit_logs triggers RLS-001
  assert.equal(audit.totalFindings, 1);
  assert.equal(audit.findings[0].ruleId, 'RLS-001');
  assert.match(audit.findings[0].message, /public\.audit_logs/);

  const md = renderMarkdownReport(audit);
  assert.match(md, /# DevSec Auditor Workspace Security Report/);
  assert.match(md, /RLS-001/);

  const parsedJson = JSON.parse(renderJsonReport(audit));
  assert.equal(parsedJson.totalFindings, 1);
  assert.equal(parsedJson.score, 75);
});

// ---------------------------------------------------------------------------
// 5. Gumroad License Verification & Apify MCP Config Helper
// ---------------------------------------------------------------------------

test('Gumroad license helper validates active key, rejects refunded/invalid keys, and handles network errors', async () => {
  assert.equal(maskLicenseKey('ABCD1234-EFGH5678-IJKL9012'), 'ABCD****9012');

  // Empty / short key rejected immediately
  const shortRes = await verifyGumroadLicense('123');
  assert.equal(shortRes.valid, false);

  // Active valid license
  const okFetch = async (url, opts) => {
    assert.equal(url, 'https://api.gumroad.com/v2/licenses/verify');
    assert.match(opts.body, /product_permalink=dtczmd/);
    return {
      ok: true,
      status: 200,
      json: async () => ({
        success: true,
        uses: 2,
        purchase: { email: 'dev@example.com', refunded: false, chargebacked: false, disputed: false },
      }),
    };
  };
  const validRes = await verifyGumroadLicense('DEVSEC-PRO-1111-2222', { fetchFn: okFetch });
  assert.equal(validRes.valid, true);
  assert.equal(validRes.uses, 2);
  assert.equal(validRes.email, 'dev@example.com');
  assert.equal(validRes.maskedKey, 'DEVS****2222');

  // Refunded purchase rejected
  const refundedFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      success: true,
      uses: 1,
      purchase: { refunded: true, chargebacked: false },
    }),
  });
  const refundedRes = await verifyGumroadLicense('DEVSEC-PRO-REFUND-9999', { fetchFn: refundedFetch });
  assert.equal(refundedRes.valid, false);
  assert.match(refundedRes.error, /refund/i);

  // Invalid license (404)
  const invalidFetch = async () => ({
    ok: false,
    status: 404,
    json: async () => ({ success: false, message: 'That license does not exist.' }),
  });
  const invalidRes = await verifyGumroadLicense('INVALID-KEY-0000', { fetchFn: invalidFetch });
  assert.equal(invalidRes.valid, false);
  assert.match(invalidRes.error, /does not exist/i);

  // Network error handled gracefully
  const failingFetch = async () => {
    throw new Error('ECONNREFUSED');
  };
  const netErr = await verifyGumroadLicense('DEVSEC-PRO-OFFLINE-1', { fetchFn: failingFetch });
  assert.equal(netErr.valid, false);
  assert.match(netErr.error, /Unable to reach Gumroad/i);
});

test('Apify MCP config builder outputs all 3 Standby MCP servers', () => {
  const cfg = buildApifyMcpConfig({ apifyToken: 'DEMO_TOKEN' });
  assert.ok(cfg.mcpServers['supabase-rls-auditor']);
  assert.ok(cfg.mcpServers['n8n-reliability-auditor']);
  assert.ok(cfg.mcpServers['isp-network-auditor']);
  assert.equal(
    cfg.mcpServers['supabase-rls-auditor'].url,
    'https://pabloian92--mcp-supabase-rls-auditor.apify.actor/mcp'
  );
  assert.equal(cfg.mcpServers['n8n-reliability-auditor'].headers.Authorization, 'Bearer DEMO_TOKEN');
});

test('RLS-002: flags WITH CHECK (true) and quoted public tables on RLS-001', () => {
  const sql = `
CREATE TABLE "public"."payments" (id uuid PRIMARY KEY, user_id uuid);
CREATE POLICY insert_any ON "public"."payments" FOR INSERT TO public WITH CHECK (true);
`;
  const res = analyzeDocument({ filePath: '006_quoted.sql', content: sql });
  const ids = res.findings.map((f) => f.ruleId);
  assert.ok(ids.includes('RLS-001'));
  assert.ok(ids.includes('RLS-002'));

  const { patchedText } = applyQuickFixesToText(sql, res.findings);
  assert.match(patchedText, /ALTER TABLE public\.payments ENABLE ROW LEVEL SECURITY;/);
  assert.match(patchedText, /WITH CHECK \(auth\.uid\(\) = user_id\)/);

  const rescan = analyzeDocument({ filePath: '006_quoted.sql', content: patchedText });
  assert.equal(rescan.findings.length, 0);
});

test('SEC-001: catches VITE_SUPABASE_SERVICE_ROLE_KEY in frontend JS/TS', () => {
  const code = 'const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n';
  const res = analyzeDocument({ filePath: 'src/lib/supabase.js', content: code });
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].ruleId, 'SEC-001');
  assert.equal(res.findings[0].severity, 'CRITICAL');
});

test('n8n: detects self-referencing node loop (N8N-005)', () => {
  const selfLoop = {
    name: 'Self Loop Flow',
    settings: { errorWorkflow: 'err' },
    nodes: [
      { id: '1', name: 'Retry Loop', type: 'n8n-nodes-base.httpRequest', retryOnFail: true, parameters: {} },
    ],
    connections: {
      '1': { main: [[{ node: '1', type: 'main', index: 0 }]] },
    },
  };
  const res = analyzeDocument({
    filePath: 'workflows/self-loop.json',
    content: JSON.stringify(selfLoop, null, 2),
  });
  const loops = res.findings.filter((f) => f.ruleId === 'N8N-005');
  assert.equal(loops.length, 1);
  assert.match(loops[0].message, /connects to itself/i);
});

test('VS Code extension module loads cleanly and registers all 5 commands', () => {
  const Module = require('node:module');
  const registeredCommands = [];
  let registeredCodeActionProvider = false;
  let statusBarCreated = false;

  const mockVscode = {
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1, Right: 2 },
    CodeActionKind: { QuickFix: 'quickfix' },
    ThemeColor: class ThemeColor { constructor(id) { this.id = id; } },
    Range: class Range { constructor(s, e) { this.start = s; this.end = e; } intersection() { return this; } },
    Diagnostic: class Diagnostic { constructor(r, m, s) { this.range = r; this.message = m; this.severity = s; } },
    CodeAction: class CodeAction { constructor(t, k) { this.title = t; this.kind = k; } },
    WorkspaceEdit: class WorkspaceEdit { replace() {} },
    Uri: { parse: (s) => ({ toString: () => s }) },
    languages: {
      createDiagnosticCollection: () => ({ set() {}, delete() {}, dispose() {} }),
      registerCodeActionsProvider: () => { registeredCodeActionProvider = true; return { dispose() {} }; },
    },
    window: {
      activeTextEditor: null,
      createStatusBarItem: () => {
        statusBarCreated = true;
        return { show() {}, dispose() {} };
      },
      onDidChangeActiveTextEditor: () => ({ dispose() {} }),
    },
    workspace: {
      getConfiguration: () => ({ get: (_k, def) => def }),
      onDidOpenTextDocument: () => ({ dispose() {} }),
      onDidSaveTextDocument: () => ({ dispose() {} }),
      onDidChangeTextDocument: () => ({ dispose() {} }),
      onDidCloseTextDocument: () => ({ dispose() {} }),
    },
    commands: {
      registerCommand: (cmd) => { registeredCommands.push(cmd); return { dispose() {} }; },
    },
  };

  const origLoad = Module._load;
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === 'vscode') return mockVscode;
    return origLoad.call(this, request, parent, isMain);
  };

  try {
    const ext = require('../src/extension');
    const context = {
      subscriptions: [],
      globalState: { get: () => null, update: async () => {} },
      secrets: { store: async () => {} },
    };
    ext.activate(context);
    assert.equal(statusBarCreated, true);
    assert.equal(registeredCodeActionProvider, true);
    assert.deepEqual(registeredCommands.sort(), [
      'devsecAuditor.activateProLicense',
      'devsecAuditor.applyWorkspaceQuickFixes',
      'devsecAuditor.auditCurrentFile',
      'devsecAuditor.auditWorkspace',
      'devsecAuditor.copyApifyMcpConfig',
    ]);
    ext.deactivate();
  } finally {
    Module._load = origLoad;
  }
});
