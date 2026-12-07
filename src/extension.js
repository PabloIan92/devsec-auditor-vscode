'use strict';

const fs = require('fs');
const path = require('path');
const vscode = require('vscode');
const {
  analyzeDocument,
  analyzeWorkspaceFiles,
  applyQuickFixesToText,
  renderMarkdownReport,
  renderJsonReport,
  detectFileType,
} = require('./analyzer');
const {
  PRO_CHECKOUT_URL,
  verifyGumroadLicense,
  buildApifyMcpConfig,
} = require('./license');

const DIAGNOSTIC_SOURCE = 'DevSec Auditor';
const SECRET_LICENSE_KEY = 'devsecAuditor.proLicenseKey';
const STATE_LICENSE_META = 'devsecAuditor.proLicenseMeta';
const WORKSPACE_GLOB = '**/*.{sql,json,ts,tsx,js,jsx,mjs,cjs,env,example}';
const WORKSPACE_EXCLUDE = '**/{node_modules,.git,dist,build,.next,.venv,__pycache__}/**';

const findingsCache = new Map();
const debounceTimers = new Map();

function mapSeverity(severity) {
  switch (String(severity || '').toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return vscode.DiagnosticSeverity.Error;
    case 'MEDIUM':
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function getConfig() {
  return vscode.workspace.getConfiguration('devsecAuditor');
}

function isProActive(context) {
  const meta = context.globalState.get(STATE_LICENSE_META);
  return Boolean(meta && meta.valid);
}

function updateStatusBar(statusBarItem, context, result) {
  const proBadge = isProActive(context) ? ' PRO' : '';

  if (!result || result.fileType === 'unsupported' || result.fileType === 'json-other') {
    statusBarItem.text = `$(shield) DevSec${proBadge}: Ready`;
    statusBarItem.backgroundColor = undefined;
    statusBarItem.tooltip = 'DevSec Auditor: Open a Supabase .sql migration, .env/.ts/.js file, or n8n workflow .json to inspect.';
    statusBarItem.show();
    return;
  }

  const issueCount = result.findings.length;
  const icon = issueCount === 0 ? '$(shield)' : result.counts.critical > 0 ? '$(error)' : '$(warning)';
  const issueLabel = issueCount === 0 ? 'Clean' : `${issueCount} ${issueCount === 1 ? 'issue' : 'issues'}`;

  statusBarItem.text = `${icon} DevSec${proBadge}: ${result.score}/100 (${issueLabel})`;
  if (result.counts.critical > 0) {
    statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
  } else if (issueCount > 0) {
    statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
  } else {
    statusBarItem.backgroundColor = undefined;
  }

  const tooltipLines = [
    `DevSec Auditor${proBadge} - Score: ${result.score}/100 (Grade ${result.grade})`,
    `File Type: ${result.fileType.toUpperCase()}`,
    `Critical: ${result.counts.critical} | High: ${result.counts.high} | Medium: ${result.counts.medium}`,
    'Click to re-audit current file.',
  ];
  statusBarItem.tooltip = tooltipLines.join('\n');
  statusBarItem.show();
}

function auditTextDocument(document, diagnosticCollection, statusBarItem, context) {
  if (!document || document.uri.scheme === 'output' || document.uri.scheme === 'vscode') {
    return null;
  }

  const fileType = detectFileType(document.fileName, document.languageId);
  if (fileType === 'unsupported') {
    diagnosticCollection.delete(document.uri);
    findingsCache.delete(document.uri.toString());
    if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document === document) {
      updateStatusBar(statusBarItem, context, null);
    }
    return null;
  }

  const maxKb = Number(getConfig().get('maxFileSizeKb', 512));
  const content = document.getText();
  if (Buffer.byteLength(content, 'utf8') > maxKb * 1024) {
    return null;
  }

  const result = analyzeDocument({
    filePath: document.fileName,
    content,
    languageId: document.languageId,
  });

  const diagnostics = result.findings.map((finding) => {
    const startPos = document.positionAt(finding.startOffset);
    const endPos = document.positionAt(finding.endOffset);
    const range = new vscode.Range(startPos, endPos);
    const diag = new vscode.Diagnostic(
      range,
      `[${finding.ruleId}] ${finding.message}`,
      mapSeverity(finding.severity)
    );
    diag.code = finding.ruleId;
    diag.source = DIAGNOSTIC_SOURCE;
    return diag;
  });

  diagnosticCollection.set(document.uri, diagnostics);
  findingsCache.set(document.uri.toString(), result);

  if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document === document) {
    updateStatusBar(statusBarItem, context, result);
  }

  return result;
}

class DevSecCodeActionProvider {
  provideCodeActions(document, range, actionContext) {
    const cached = findingsCache.get(document.uri.toString());
    if (!cached || cached.findings.length === 0) {
      return [];
    }

    const actions = [];
    const relevantCodes = new Set(
      (actionContext.diagnostics || [])
        .filter((d) => d.source === DIAGNOSTIC_SOURCE)
        .map((d) => String(d.code || ''))
    );

    for (const finding of cached.findings) {
      const fStart = document.positionAt(finding.startOffset);
      const fEnd = document.positionAt(finding.endOffset);
      const fRange = new vscode.Range(fStart, fEnd);

      const intersects = fRange.intersection(range) !== undefined || fRange.start.line === range.start.line;
      if (!intersects && !relevantCodes.has(finding.ruleId)) {
        continue;
      }

      if (finding.quickFix) {
        const action = new vscode.CodeAction(finding.quickFix.title, vscode.CodeActionKind.QuickFix);
        const edit = new vscode.WorkspaceEdit();
        const editRange = new vscode.Range(
          document.positionAt(finding.quickFix.startOffset),
          document.positionAt(finding.quickFix.endOffset)
        );
        edit.replace(document.uri, editRange, finding.quickFix.replacement);
        action.edit = edit;
        action.isPreferred = true;
        actions.push(action);
      }
    }

    return actions;
  }
}

async function ensureProLicense(context, featureName) {
  if (isProActive(context)) {
    return true;
  }

  const choice = await vscode.window.showInformationMessage(
    `${featureName} requires DevSec Auditor Pro ($99 one-time on Gumroad). Real-time single-file IDE diagnostics are always free.`,
    'Activate License Key',
    'Get Pro ($99)'
  );

  if (choice === 'Activate License Key') {
    await vscode.commands.executeCommand('devsecAuditor.activateProLicense');
    return isProActive(context);
  }
  if (choice === 'Get Pro ($99)') {
    await vscode.env.openExternal(vscode.Uri.parse(PRO_CHECKOUT_URL));
  }
  return false;
}

async function collectWorkspaceTargetFiles() {
  const uris = await vscode.workspace.findFiles(WORKSPACE_GLOB, WORKSPACE_EXCLUDE, 500);
  const envUris = await vscode.workspace.findFiles('**/.env*', WORKSPACE_EXCLUDE, 100);

  const uniqueMap = new Map();
  for (const uri of [...uris, ...envUris]) {
    uniqueMap.set(uri.fsPath, uri);
  }

  const maxKb = Number(getConfig().get('maxFileSizeKb', 512));
  const files = [];

  for (const uri of uniqueMap.values()) {
    try {
      const stat = fs.statSync(uri.fsPath);
      if (stat.size > maxKb * 1024) continue;
      const content = fs.readFileSync(uri.fsPath, 'utf8');
      const relPath = vscode.workspace.asRelativePath(uri, false);
      files.push({
        uri,
        filePath: relPath,
        absolutePath: uri.fsPath,
        content,
      });
    } catch {
      // Skip unreadable files
    }
  }

  return files;
}

function activate(context) {
  const diagnosticCollection = vscode.languages.createDiagnosticCollection(DIAGNOSTIC_SOURCE);
  const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'devsecAuditor.auditCurrentFile';
  updateStatusBar(statusBarItem, context, null);

  context.subscriptions.push(diagnosticCollection, statusBarItem);

  const selector = [
    { language: 'sql' },
    { language: 'postgres' },
    { language: 'json' },
    { language: 'jsonc' },
    { language: 'typescript' },
    { language: 'typescriptreact' },
    { language: 'javascript' },
    { language: 'javascriptreact' },
    { language: 'dotenv' },
    { pattern: '**/.env*' },
  ];

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(selector, new DevSecCodeActionProvider(), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    })
  );

  // Real-time event hooks
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (getConfig().get('enableRealTime', true)) {
        auditTextDocument(doc, diagnosticCollection, statusBarItem, context);
      }
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (getConfig().get('auditOnSave', true)) {
        auditTextDocument(doc, diagnosticCollection, statusBarItem, context);
      }
    }),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (!getConfig().get('enableRealTime', true)) return;
      const key = event.document.uri.toString();
      if (debounceTimers.has(key)) {
        clearTimeout(debounceTimers.get(key));
      }
      debounceTimers.set(
        key,
        setTimeout(() => {
          debounceTimers.delete(key);
          auditTextDocument(event.document, diagnosticCollection, statusBarItem, context);
        }, 250)
      );
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      diagnosticCollection.delete(doc.uri);
      findingsCache.delete(doc.uri.toString());
    }),
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (!editor) {
        updateStatusBar(statusBarItem, context, null);
        return;
      }
      const cached = findingsCache.get(editor.document.uri.toString());
      if (cached) {
        updateStatusBar(statusBarItem, context, cached);
      } else {
        auditTextDocument(editor.document, diagnosticCollection, statusBarItem, context);
      }
    })
  );

  // Command 1: Audit Current File (Free)
  context.subscriptions.push(
    vscode.commands.registerCommand('devsecAuditor.auditCurrentFile', () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage('DevSec Auditor: Open a SQL, n8n JSON, JS/TS, or .env file first.');
        return;
      }
      const result = auditTextDocument(editor.document, diagnosticCollection, statusBarItem, context);
      if (!result || result.fileType === 'json-other') {
        vscode.window.showInformationMessage('DevSec Auditor: Current file is not a Supabase SQL, secret-bearing source, or n8n workflow JSON.');
        return;
      }
      if (result.findings.length === 0) {
        vscode.window.showInformationMessage(`DevSec Auditor: ${path.basename(editor.document.fileName)} passed with 100/100 (0 issues).`);
      } else {
        vscode.window.showWarningMessage(
          `DevSec Auditor: Score ${result.score}/100 - found ${result.findings.length} issue(s) (${result.counts.critical} Critical, ${result.counts.high} High, ${result.counts.medium} Medium). Use Quick Fix (Ctrl+./Cmd+.) on highlighted lines.`
        );
      }
    })
  );

  // Command 2: Activate Pro License Key
  context.subscriptions.push(
    vscode.commands.registerCommand('devsecAuditor.activateProLicense', async () => {
      const key = await vscode.window.showInputBox({
        title: 'Activate DevSec Auditor Pro License Key',
        prompt: 'Enter your Gumroad license key (from https://pablian.gumroad.com/l/dtczmd)',
        placeHolder: 'XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX',
        ignoreFocusOut: true,
        password: true,
      });
      if (!key) return;

      const productPermalink = getConfig().get('gumroadProductPermalink', 'dtczmd');
      await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: 'Verifying DevSec Auditor Pro license with Gumroad...',
          cancellable: false,
        },
        async () => {
          const res = await verifyGumroadLicense(key, { productPermalink, incrementUses: true });
          if (!res.valid) {
            vscode.window.showErrorMessage(`DevSec Auditor Pro activation failed: ${res.error}`);
            return;
          }
          await context.secrets.store(SECRET_LICENSE_KEY, key.trim());
          await context.globalState.update(STATE_LICENSE_META, res);
          const activeDoc = vscode.window.activeTextEditor ? vscode.window.activeTextEditor.document : null;
          const cached = activeDoc ? findingsCache.get(activeDoc.uri.toString()) : null;
          updateStatusBar(statusBarItem, context, cached || null);
          vscode.window.showInformationMessage(
            `DevSec Auditor Pro activated (${res.maskedKey}). Workspace Batch Audit, Bulk Quick-Fix Patches, and Apify MCP Generator unlocked.`
          );
        }
      );
    })
  );

  // Command 3: Audit Entire Workspace (Pro)
  context.subscriptions.push(
    vscode.commands.registerCommand('devsecAuditor.auditWorkspace', async () => {
      const ok = await ensureProLicense(context, 'Workspace-Wide Batch Audit Export');
      if (!ok) return;

      const folders = vscode.workspace.workspaceFolders;
      if (!folders || folders.length === 0) {
        vscode.window.showWarningMessage('DevSec Auditor: Open a workspace folder first.');
        return;
      }

      const formatPick = await vscode.window.showQuickPick(
        [
          { label: 'Markdown Report (.md)', format: 'md' },
          { label: 'JSON Report (.json)', format: 'json' },
          { label: 'Both Markdown and JSON', format: 'both' },
        ],
        { placeHolder: 'Select export format for Workspace Security Report' }
      );
      if (!formatPick) return;

      await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: 'DevSec Auditor Pro: Scanning workspace...',
          cancellable: false,
        },
        async () => {
          const files = await collectWorkspaceTargetFiles();
          const audit = analyzeWorkspaceFiles(files);
          const rootDir = folders[0].uri.fsPath;
          const written = [];

          if (formatPick.format === 'md' || formatPick.format === 'both') {
            const mdPath = path.join(rootDir, 'devsec-audit-report.md');
            fs.writeFileSync(mdPath, renderMarkdownReport(audit), 'utf8');
            written.push(mdPath);
          }
          if (formatPick.format === 'json' || formatPick.format === 'both') {
            const jsonPath = path.join(rootDir, 'devsec-audit-report.json');
            fs.writeFileSync(jsonPath, renderJsonReport(audit), 'utf8');
            written.push(jsonPath);
          }

          if (written.length > 0) {
            const doc = await vscode.workspace.openTextDocument(written[0]);
            await vscode.window.showTextDocument(doc);
          }

          const next = await vscode.window.showInformationMessage(
            `Workspace Audit Complete: ${audit.score}/100 (${audit.totalFindings} findings across ${audit.auditedFiles} files).`,
            audit.totalFindings > 0 ? 'Apply Bulk Quick Fixes' : 'Done'
          );
          if (next === 'Apply Bulk Quick Fixes') {
            await vscode.commands.executeCommand('devsecAuditor.applyWorkspaceQuickFixes');
          }
        }
      );
    })
  );

  // Command 4: Apply Bulk Quick-Fix Patches (Pro)
  context.subscriptions.push(
    vscode.commands.registerCommand('devsecAuditor.applyWorkspaceQuickFixes', async () => {
      const ok = await ensureProLicense(context, 'Automated Bulk Quick-Fix Patches');
      if (!ok) return;

      const files = await collectWorkspaceTargetFiles();
      const audit = analyzeWorkspaceFiles(files);
      const fileLookup = new Map(files.map((f) => [f.filePath, f]));

      let patchedFiles = 0;
      let totalFixes = 0;

      for (const fileRes of audit.files) {
        const entry = fileLookup.get(fileRes.filePath);
        if (!entry || fileRes.findings.length === 0) continue;
        const { patchedText, changed, appliedFixes } = applyQuickFixesToText(entry.content, fileRes.findings);
        if (changed) {
          fs.writeFileSync(entry.absolutePath, patchedText, 'utf8');
          patchedFiles += 1;
          totalFixes += appliedFixes.length;
        }
      }

      if (patchedFiles === 0) {
        vscode.window.showInformationMessage('DevSec Auditor Pro: No automated quick-fix patches were needed.');
      } else {
        vscode.window.showInformationMessage(
          `DevSec Auditor Pro: Applied ${totalFixes} automated quick-fix patch(es) across ${patchedFiles} file(s).`
        );
      }
    })
  );

  // Command 5: Copy Apify MCP Config (Pro)
  context.subscriptions.push(
    vscode.commands.registerCommand('devsecAuditor.copyApifyMcpConfig', async () => {
      const ok = await ensureProLicense(context, 'Apify Standby MCP Config Generator');
      if (!ok) return;

      const configJson = JSON.stringify(buildApifyMcpConfig(), null, 2);
      await vscode.env.clipboard.writeText(configJson);

      const action = await vscode.window.showInformationMessage(
        'Apify Standby MCP config copied to clipboard (Supabase RLS + n8n Reliability + ISP Network Auditors). Paste into Cursor, Windsurf, or Claude Desktop mcp.json.',
        'Open Preview'
      );
      if (action === 'Open Preview') {
        const doc = await vscode.workspace.openTextDocument({
          language: 'json',
          content: configJson,
        });
        await vscode.window.showTextDocument(doc);
      }
    })
  );

  // Initial scan for already-open editor
  if (vscode.window.activeTextEditor && getConfig().get('enableRealTime', true)) {
    auditTextDocument(vscode.window.activeTextEditor.document, diagnosticCollection, statusBarItem, context);
  }
}

function deactivate() {
  for (const timer of debounceTimers.values()) {
    clearTimeout(timer);
  }
  debounceTimers.clear();
  findingsCache.clear();
}

module.exports = {
  activate,
  deactivate,
};
