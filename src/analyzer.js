'use strict';

const path = require('path');

const RULES = {
  'RLS-001': {
    id: 'RLS-001',
    category: 'missing_rls',
    severity: 'CRITICAL',
    deduction: 25,
    title: 'Public table has Row Level Security (RLS) disabled',
  },
  'RLS-002': {
    id: 'RLS-002',
    category: 'permissive_policy',
    severity: 'HIGH',
    deduction: 20,
    title: 'Policy grants unrestricted access via USING (true) / WITH CHECK (true)',
  },
  'RPC-001': {
    id: 'RPC-001',
    category: 'unsafe_security_definer',
    severity: 'HIGH',
    deduction: 20,
    title: 'SECURITY DEFINER function lacks fixed search_path or authorization guard',
  },
  'SEC-001': {
    id: 'SEC-001',
    category: 'leaked_secret',
    severity: 'CRITICAL',
    deduction: 30,
    title: 'Potential Supabase service_role key or secret exposed in source',
  },
  'N8N-001': {
    id: 'N8N-001',
    category: 'missing_retry',
    severity: 'MEDIUM',
    deduction: 15,
    title: 'External/HTTP n8n node lacks retryOnFail configuration',
  },
  'N8N-002': {
    id: 'N8N-002',
    category: 'missing_error_trigger',
    severity: 'HIGH',
    deduction: 15,
    title: 'n8n workflow lacks an Error Trigger or errorWorkflow handler',
  },
  'N8N-003': {
    id: 'N8N-003',
    category: 'hardcoded_secret',
    severity: 'CRITICAL',
    deduction: 25,
    title: 'Hardcoded API key or Bearer token detected in n8n node',
  },
  'N8N-004': {
    id: 'N8N-004',
    category: 'webhook_no_dlq',
    severity: 'HIGH',
    deduction: 20,
    title: 'n8n Webhook node lacks response handling, DLQ, or error output',
  },
  'N8N-005': {
    id: 'N8N-005',
    category: 'infinite_loop_risk',
    severity: 'CRITICAL',
    deduction: 30,
    title: 'Infinite loop or cycle detected in n8n workflow connections',
  },
};

const IDENT = '(?:(?:"[^"]+"|[A-Za-z_][\\w$]*)\\.)?(?:"[^"]+"|[A-Za-z_][\\w$]*)';
const TABLE_CREATE_RE = /\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:"public"|public)\.(?:"[^"]+"|[\w]+))(?=\s|\()/gi;
const TABLE_ENABLE_RE = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?((?:"public"|public)\.(?:"[^"]+"|[\w]+))\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi;
const POLICY_CREATE_RE = new RegExp(`\\bCREATE\\s+POLICY\\s+("[^"]+"|[\\w]+)\\s+ON\\s+(${IDENT})(?=\\s|;|$)`, 'i');
const TRUE_CLAUSE_RE = /\b(USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i;
const FUNCTION_CREATE_RE = new RegExp(`\\bCREATE\\s+(?:OR\\s+REPLACE\\s+)?FUNCTION\\s+(${IDENT})\\s*\\(`, 'i');
const SECURITY_DEFINER_RE = /\bSECURITY\s+DEFINER\b/i;
const SEARCH_PATH_RE = /\bSET\s+search_path\s*(?:=|TO)\s*[^;\n]+/i;
const AUTH_GUARD_RE = /auth\.uid\s*\(|current_user_role\b|auth\.role\s*\(|current_setting\s*\(\s*['"]request\.jwt/i;

const SECRET_NAME_RE = /\b(?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\b/i;
const JWT_RE = /eyJhbGciOi[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,2}/g;
const SERVICE_ROLE_RE = /\bservice_role\b/i;
const PLACEHOLDER_RE = /^(?:[<{\[]|(?:your|example|sample|placeholder|changeme|xxx|replace|dummy|redacted)\b)/i;

const N8N_BEARER_RE = /\bBearer\s+([A-Za-z0-9._-]{16,})/i;
const N8N_KEY_PREFIX_RE = /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[opusr]_[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9_-]{16,})\b/;
const N8N_SECRET_KEY_NAMES = ['apikey', 'api_key', 'accesstoken', 'access_token', 'secret', 'password', 'token', 'authorization'];

function normalizeIdent(value) {
  return String(value || '').replace(/"/g, '').toLowerCase();
}

function baseName(value) {
  const norm = normalizeIdent(value);
  const parts = norm.split('.');
  return parts[parts.length - 1];
}

function buildLineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToPosition(lineStarts, offset) {
  const clamped = Math.max(0, offset);
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= clamped) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIdx = Math.max(0, hi);
  return {
    line: lineIdx + 1,
    column: clamped - lineStarts[lineIdx],
  };
}

function redactSnippet(lineText) {
  let out = String(lineText || '').trim();
  out = out.replace(JWT_RE, '<redacted-jwt>');
  out = out.replace(
    /((?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\s*[:=]\s*)([^\s,;]+)/gi,
    '$1<redacted>'
  );
  out = out.replace(N8N_BEARER_RE, 'Bearer <redacted>');
  out = out.replace(N8N_KEY_PREFIX_RE, '<redacted-key>');
  return out.slice(0, 220);
}

function getLineText(text, lineNumber) {
  const lines = text.split(/\r?\n/);
  return lines[Math.max(0, lineNumber - 1)] || '';
}

function createFinding({
  ruleId,
  filePath,
  text,
  lineStarts,
  startOffset,
  endOffset,
  message,
  fix,
  quickFix = null,
}) {
  const rule = RULES[ruleId];
  const safeStart = Math.max(0, Math.min(startOffset, text.length));
  const safeEnd = Math.max(safeStart, Math.min(endOffset, text.length));
  const startPos = offsetToPosition(lineStarts, safeStart);
  const endPos = offsetToPosition(lineStarts, safeEnd);
  return {
    ruleId: rule.id,
    category: rule.category,
    severity: rule.severity,
    deduction: rule.deduction,
    title: rule.title,
    message: message || rule.title,
    fix,
    filePath: filePath || '<untitled>',
    line: startPos.line,
    column: startPos.column,
    endLine: endPos.line,
    endColumn: endPos.column,
    startOffset: safeStart,
    endOffset: safeEnd,
    snippet: redactSnippet(getLineText(text, startPos.line)),
    quickFix,
  };
}

/**
 * Splits SQL into statements while ignoring semicolons inside comments, quotes,
 * and PostgreSQL dollar-quoted function bodies. Comments are masked with spaces
 * so character offsets and line numbers remain identical to the raw input.
 */
function splitSqlStatements(text) {
  const chars = text.split('');
  const starts = [0];
  let i = 0;
  let state = 'normal';
  let dollarTag = '';

  while (i < text.length) {
    const ch = text[i];
    const pair = text.slice(i, i + 2);

    if (state === 'line') {
      if (ch === '\n') {
        state = 'normal';
      } else {
        chars[i] = ' ';
      }
      i += 1;
      continue;
    }

    if (state === 'block') {
      if (pair === '*/') {
        chars[i] = ' ';
        chars[i + 1] = ' ';
        i += 2;
        state = 'normal';
        continue;
      }
      if (ch !== '\n') {
        chars[i] = ' ';
      }
      i += 1;
      continue;
    }

    if (state === 'single') {
      if (ch === "'") {
        if (pair === "''") {
          i += 2;
          continue;
        }
        state = 'normal';
      }
      i += 1;
      continue;
    }

    if (state === 'double') {
      if (ch === '"') {
        if (pair === '""') {
          i += 2;
          continue;
        }
        state = 'normal';
      }
      i += 1;
      continue;
    }

    if (state === 'dollar') {
      if (text.startsWith(dollarTag, i)) {
        i += dollarTag.length;
        state = 'normal';
        continue;
      }
      i += 1;
      continue;
    }

    if (pair === '--') {
      chars[i] = ' ';
      chars[i + 1] = ' ';
      i += 2;
      state = 'line';
      continue;
    }

    if (pair === '/*') {
      chars[i] = ' ';
      chars[i + 1] = ' ';
      i += 2;
      state = 'block';
      continue;
    }

    if (ch === "'") {
      state = 'single';
      i += 1;
      continue;
    }

    if (ch === '"') {
      state = 'double';
      i += 1;
      continue;
    }

    if (ch === '$') {
      const tagMatch = /^\$[A-Za-z_][\w]*\$|^\$\$/.exec(text.slice(i));
      if (tagMatch) {
        dollarTag = tagMatch[0];
        i += dollarTag.length;
        state = 'dollar';
        continue;
      }
    }

    if (ch === ';') {
      starts.push(i + 1);
    }

    i += 1;
  }

  const clean = chars.join('');
  const statements = [];
  for (let idx = 0; idx < starts.length; idx += 1) {
    const start = starts[idx];
    const end = idx + 1 < starts.length ? starts[idx + 1] : clean.length;
    const raw = clean.slice(start, end);
    if (raw.trim().length > 0) {
      statements.push({ start, end, text: raw });
    }
  }
  return statements;
}

function collectEnabledRlsTables(text) {
  const enabled = new Set();
  for (const stmt of splitSqlStatements(text)) {
    TABLE_ENABLE_RE.lastIndex = 0;
    let m;
    while ((m = TABLE_ENABLE_RE.exec(stmt.text)) !== null) {
      enabled.add(normalizeIdent(m[1]));
    }
  }
  return enabled;
}

function scanSecretsInText({ filePath, text, lineStarts, isEnvExample = false, isCodeFile = false }) {
  const findings = [];
  const lineRe = /[^\n]*/g;
  let match;

  while ((match = lineRe.exec(text)) !== null) {
    if (match.index === text.length && match[0] === '') break;
    const line = match[0];
    if (lineRe.lastIndex === match.index) {
      lineRe.lastIndex += 1;
    }
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*') || trimmed.startsWith('--')) {
      continue;
    }

    JWT_RE.lastIndex = 0;
    const jwtMatch = JWT_RE.exec(line);
    if (jwtMatch) {
      const startOffset = match.index + jwtMatch.index;
      const endOffset = startOffset + jwtMatch[0].length;
      const replacement = isCodeFile ? 'process.env.SUPABASE_SERVICE_ROLE_KEY' : '<SET_IN_SERVER_ENV>';
      findings.push(
        createFinding({
          ruleId: 'SEC-001',
          filePath,
          text,
          lineStarts,
          startOffset,
          endOffset,
          message: 'Hardcoded JWT token detected. Move credentials to server-side environment variables and rotate this key.',
          fix: 'Remove the hardcoded JWT and load credentials from a server-only environment variable.',
          quickFix: {
            title: isCodeFile
              ? 'DevSec Fix: Replace leaked JWT with process.env.SUPABASE_SERVICE_ROLE_KEY'
              : 'DevSec Fix: Redact leaked JWT placeholder',
            startOffset: isCodeFile && (text[startOffset - 1] === '"' || text[startOffset - 1] === "'") ? startOffset - 1 : startOffset,
            endOffset: isCodeFile && (text[endOffset] === '"' || text[endOffset] === "'") ? endOffset + 1 : endOffset,
            replacement,
          },
        })
      );
      continue;
    }

    const secretMatch = SECRET_NAME_RE.exec(line);
    const roleMatch = SERVICE_ROLE_RE.exec(line);

    if (isEnvExample) {
      if (secretMatch) {
        const assignMatch = /=\s*['"]?([^'"\s#]+)/.exec(line.slice(secretMatch.index + secretMatch[0].length));
        if (assignMatch && !PLACEHOLDER_RE.test(assignMatch[1])) {
          const valStart = match.index + secretMatch.index + secretMatch[0].length + assignMatch.index + assignMatch[0].indexOf(assignMatch[1]);
          const valEnd = valStart + assignMatch[1].length;
          findings.push(
            createFinding({
              ruleId: 'SEC-001',
              filePath,
              text,
              lineStarts,
              startOffset: match.index + secretMatch.index,
              endOffset: valEnd,
              message: `Non-placeholder value assigned to ${secretMatch[0]} in ${path.basename(filePath)}.`,
              fix: 'Replace the literal value with a placeholder like <YOUR_SERVICE_ROLE_KEY> and rotate the credential.',
              quickFix: {
                title: 'DevSec Fix: Replace secret value with safe placeholder',
                startOffset: valStart,
                endOffset: valEnd,
                replacement: '<YOUR_SERVICE_ROLE_KEY>',
              },
            })
          );
        }
      }
      continue;
    }

    if (secretMatch || roleMatch) {
      const hit = secretMatch || roleMatch;
      const startOffset = match.index + hit.index;
      const endOffset = startOffset + hit[0].length;
      const assignMatch = /[:=]\s*(['"]?)([^'"\s,;]+)\1/.exec(line.slice(hit.index + hit[0].length));
      let quickFix = null;
      if (assignMatch && !PLACEHOLDER_RE.test(assignMatch[2]) && !assignMatch[2].startsWith('process.env')) {
        const rawValStart = match.index + hit.index + hit[0].length + assignMatch.index + assignMatch[0].indexOf(assignMatch[1] + assignMatch[2]);
        const rawValEnd = rawValStart + assignMatch[1].length + assignMatch[2].length + assignMatch[1].length;
        quickFix = {
          title: isCodeFile
            ? 'DevSec Fix: Replace hardcoded secret with process.env.SUPABASE_SERVICE_ROLE_KEY'
            : 'DevSec Fix: Replace hardcoded secret with placeholder',
          startOffset: rawValStart,
          endOffset: rawValEnd,
          replacement: isCodeFile ? 'process.env.SUPABASE_SERVICE_ROLE_KEY' : '<SET_IN_SERVER_ENV>',
        };
      }
      findings.push(
        createFinding({
          ruleId: 'SEC-001',
          filePath,
          text,
          lineStarts,
          startOffset,
          endOffset,
          message: `Sensitive service_role reference ("${hit[0]}") detected. Never expose Supabase service_role keys in client code, SQL, or committed files.`,
          fix: 'Keep SUPABASE_SERVICE_ROLE_KEY strictly in server-side runtime secrets, never VITE_ or client bundles.',
          quickFix,
        })
      );
    }
  }

  return findings;
}

function analyzeSql(filePath, text, workspaceContext = {}) {
  const lineStarts = buildLineIndex(text);
  const statements = splitSqlStatements(text);
  const findings = [];
  const createdTables = [];
  const enabledTables = new Set(workspaceContext.enabledRlsTables || []);

  for (const stmt of statements) {
    TABLE_ENABLE_RE.lastIndex = 0;
    let en;
    while ((en = TABLE_ENABLE_RE.exec(stmt.text)) !== null) {
      enabledTables.add(normalizeIdent(en[1]));
    }
  }

  for (const stmt of statements) {
    TABLE_CREATE_RE.lastIndex = 0;
    let tbl;
    while ((tbl = TABLE_CREATE_RE.exec(stmt.text)) !== null) {
      createdTables.push({
        rawName: tbl[1],
        normName: normalizeIdent(tbl[1]),
        startOffset: stmt.start + tbl.index,
        endOffset: stmt.start + tbl.index + tbl[0].length,
        stmtEndOffset: stmt.end,
      });
    }

    const policyMatch = POLICY_CREATE_RE.exec(stmt.text);
    if (policyMatch) {
      const trueClauseMatch = TRUE_CLAUSE_RE.exec(stmt.text);
      if (trueClauseMatch) {
        const toRolesMatch = /\bTO\s+([^\n]+?)(?=\bUSING\b|\bWITH\s+CHECK\b|;|$)/is.exec(stmt.text);
        const roles = new Set(
          toRolesMatch
            ? toRolesMatch[1]
                .split(/[\s,]+/)
                .map((r) => r.trim().toLowerCase())
                .filter(Boolean)
            : []
        );
        if (!roles.has('authenticated') || roles.has('anon') || roles.has('public')) {
          const clauseStart = stmt.start + trueClauseMatch.index;
          const clauseEnd = clauseStart + trueClauseMatch[0].length;
          const keyword = trueClauseMatch[1].toUpperCase();
          findings.push(
            createFinding({
              ruleId: 'RLS-002',
              filePath,
              text,
              lineStarts,
              startOffset: stmt.start + policyMatch.index,
              endOffset: clauseEnd,
              message: `Policy ${policyMatch[1]} on ${policyMatch[2]} uses ${trueClauseMatch[0]} without restricting access to scoped authenticated rows.`,
              fix: `Replace ${trueClauseMatch[0]} with a tenant/user predicate such as ${keyword} (auth.uid() = user_id) scoped TO authenticated.`,
              quickFix: {
                title: `DevSec Fix: Scope policy with ${keyword} (auth.uid() = user_id)`,
                startOffset: clauseStart,
                endOffset: clauseEnd,
                replacement: `${keyword} (auth.uid() = user_id)`,
              },
            })
          );
        }
      }
    }

    const fnMatch = FUNCTION_CREATE_RE.exec(stmt.text);
    if (fnMatch) {
      const secDefMatch = SECURITY_DEFINER_RE.exec(stmt.text);
      if (secDefMatch) {
        const hasSearchPath = SEARCH_PATH_RE.test(stmt.text);
        const hasAuthGuard = AUTH_GUARD_RE.test(stmt.text);
        if (!hasSearchPath || !hasAuthGuard) {
          const missingParts = [];
          if (!hasSearchPath) missingParts.push('SET search_path = public, pg_temp');
          if (!hasAuthGuard) missingParts.push('an explicit auth.uid()/role guard');
          const secDefEnd = stmt.start + secDefMatch.index + secDefMatch[0].length;
          findings.push(
            createFinding({
              ruleId: 'RPC-001',
              filePath,
              text,
              lineStarts,
              startOffset: stmt.start + fnMatch.index,
              endOffset: secDefEnd,
              message: `SECURITY DEFINER function ${fnMatch[1]} is missing ${missingParts.join(' and ')}.`,
              fix: 'Add SET search_path = public, pg_temp to the function header and validate auth.uid() inside the body.',
              quickFix: !hasSearchPath
                ? {
                    title: 'DevSec Fix: Insert SET search_path = public, pg_temp',
                    startOffset: secDefEnd,
                    endOffset: secDefEnd,
                    replacement: '\nSET search_path = public, pg_temp',
                  }
                : null,
            })
          );
        }
      }
    }
  }

  for (const tbl of createdTables) {
    if (!enabledTables.has(tbl.normName)) {
      const cleanTable = `public.${baseName(tbl.rawName)}`;
      const insertText = `\nALTER TABLE ${cleanTable} ENABLE ROW LEVEL SECURITY;\n`;
      findings.push(
        createFinding({
          ruleId: 'RLS-001',
          filePath,
          text,
          lineStarts,
          startOffset: tbl.startOffset,
          endOffset: tbl.endOffset,
          message: `Table ${cleanTable} is created without ENABLE ROW LEVEL SECURITY, exposing rows through PostgREST.`,
          fix: `ALTER TABLE ${cleanTable} ENABLE ROW LEVEL SECURITY;`,
          quickFix: {
            title: `DevSec Fix: Insert ALTER TABLE ${cleanTable} ENABLE ROW LEVEL SECURITY;`,
            startOffset: tbl.stmtEndOffset,
            endOffset: tbl.stmtEndOffset,
            replacement: insertText,
          },
        })
      );
    }
  }

  findings.push(
    ...scanSecretsInText({
      filePath,
      text,
      lineStarts,
      isEnvExample: false,
      isCodeFile: false,
    })
  );

  return findings;
}

function isN8nWorkflow(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
  if (!Array.isArray(parsed.nodes)) return false;
  if (parsed.connections && typeof parsed.connections === 'object') return true;
  return parsed.nodes.some(
    (n) => n && typeof n.type === 'string' && (n.type.startsWith('n8n-nodes-') || n.type.startsWith('@n8n/'))
  );
}

function getN8nNodeCategory(node) {
  const type = String(node.type || '');
  const lower = type.toLowerCase();
  if (lower.includes('httprequest') || lower.includes('webhook')) return 'external_call';
  if (lower.includes('database') || lower.includes('sql') || lower.includes('postgres') || lower.includes('mysql') || lower.includes('supabase')) {
    return 'database';
  }
  if (lower.includes('function') || lower.includes('code')) return 'custom_code';
  if (lower.includes('.if') || lower.includes('switch') || lower.includes('merge') || lower.includes('.set') || lower.includes('noop') || lower.includes('stickynote')) {
    return 'logic';
  }
  if (lower.includes('start') || lower.includes('errortrigger') || (lower.includes('trigger') && !lower.includes('webhook'))) {
    return 'trigger';
  }
  return 'other';
}

function isWebhookNode(node) {
  const type = String(node.type || '').toLowerCase();
  return type === 'n8n-nodes-base.webhook' || type === 'n8n-nodes-base.webhooktrigger' || type.includes('webhook');
}

function hasRetryOnFail(node) {
  const settings = node.settings || {};
  return (
    node.retryOnFail === true ||
    node.retryOnFail === 'true' ||
    settings.retryOnFail === true ||
    settings.retryOnFail === 'true'
  );
}

function hasWebhookProtection(node) {
  const settings = node.settings || {};
  const parameters = node.parameters || {};
  return (
    settings.enableDlq === true ||
    parameters.idempotencyKey !== undefined ||
    parameters.dlqQueue !== undefined ||
    parameters.responseMode === 'responseNode' ||
    node.onError === 'continueErrorOutput' ||
    node.continueOnFail === true
  );
}

function hasErrorHandling(workflow) {
  const nodes = workflow.nodes || [];
  const hasTrigger = nodes.some((node) => {
    const type = String(node.type || '').toLowerCase();
    return type === 'n8n-nodes-base.errortrigger' || type === 'n8n-nodes-base.errortriggernode';
  });
  const hasErrorWorkflow = Boolean(workflow.settings && workflow.settings.errorWorkflow);
  return hasTrigger || hasErrorWorkflow;
}

function findHardcodedN8nSecrets(node) {
  const secrets = [];
  const combined = {
    ...(node.credentials || {}),
    ...(node.parameters || {}),
  };

  function checkValue(keyPath, value) {
    if (typeof value !== 'string' || value.trim().length === 0) return;
    const trimmed = value.trim();
    // Ignore n8n dynamic expressions like ={{ $env.API_KEY }} or {{ $credentials.x }}
    if (trimmed.startsWith('={{') || trimmed.startsWith('{{')) return;
    if (PLACEHOLDER_RE.test(trimmed)) return;

    const leafKey = (keyPath.split('.').pop() || '').toLowerCase();
    const bearerMatch = N8N_BEARER_RE.exec(trimmed);
    if (bearerMatch) {
      secrets.push({ path: keyPath, rawValue: value, redacted: 'Bearer <redacted>' });
      return;
    }

    if (N8N_KEY_PREFIX_RE.test(trimmed) || JWT_RE.test(trimmed)) {
      JWT_RE.lastIndex = 0;
      secrets.push({ path: keyPath, rawValue: value, redacted: `${trimmed.slice(0, 4)}****` });
      return;
    }

    const looksSensitiveKey = N8N_SECRET_KEY_NAMES.some((k) => leafKey.includes(k));
    if (looksSensitiveKey && /^[A-Za-z0-9._-]{16,}$/.test(trimmed)) {
      secrets.push({ path: keyPath, rawValue: value, redacted: `${trimmed.slice(0, 4)}****` });
    }
  }

  function traverse(obj, prefix = '') {
    if (Array.isArray(obj)) {
      obj.forEach((item, idx) => {
        const nextPath = `${prefix}[${idx}]`;
        if (item && typeof item === 'object') {
          if (typeof item.name === 'string' && typeof item.value === 'string') {
            checkValue(`${prefix}.${item.name}`, item.value);
          } else {
            traverse(item, nextPath);
          }
        } else {
          checkValue(nextPath, item);
        }
      });
      return;
    }
    for (const [key, value] of Object.entries(obj || {})) {
      const nextPath = prefix ? `${prefix}.${key}` : key;
      if (value && typeof value === 'object') {
        traverse(value, nextPath);
      } else {
        checkValue(nextPath, value);
      }
    }
  }

  traverse(combined);
  return secrets;
}

function detectN8nInfiniteLoops(workflow) {
  const nodes = workflow.nodes || [];
  const connections = workflow.connections || {};
  const risks = [];
  const seen = new Set();

  const byId = new Map();
  const byName = new Map();
  for (const node of nodes) {
    if (node.id !== undefined && node.id !== null) byId.set(String(node.id), node);
    if (node.name) byName.set(String(node.name), node);
  }

  const resolveNode = (ref) => {
    if (ref === undefined || ref === null) return null;
    const key = String(ref);
    return byId.get(key) || byName.get(key) || null;
  };

  const canonicalKey = (nodeOrRef) => {
    if (nodeOrRef && typeof nodeOrRef === 'object') {
      return String(nodeOrRef.id ?? nodeOrRef.name);
    }
    const resolved = resolveNode(nodeOrRef);
    return resolved ? String(resolved.id ?? resolved.name) : String(nodeOrRef);
  };

  const getEdges = (node) => {
    const keys = new Set();
    if (node.id !== undefined && node.id !== null) keys.add(String(node.id));
    if (node.name) keys.add(String(node.name));
    const conns = [];
    for (const key of keys) {
      const group = connections[key];
      if (!group || typeof group !== 'object') continue;
      for (const outputs of Object.values(group)) {
        for (const list of outputs || []) {
          for (const conn of list || []) {
            if (conn && conn.node !== undefined && conn.node !== null) {
              conns.push(conn);
            }
          }
        }
      }
    }
    return conns;
  };

  const addRisk = (risk, dedupKey) => {
    if (!seen.has(dedupKey)) {
      seen.add(dedupKey);
      risks.push(risk);
    }
  };

  for (const node of nodes) {
    const selfKey = canonicalKey(node);
    for (const conn of getEdges(node)) {
      if (canonicalKey(conn.node) === selfKey) {
        addRisk(
          {
            nodeId: node.id,
            nodeName: node.name,
            type: 'self_reference',
            description: `Node "${node.name || node.id}" connects to itself, creating an infinite loop risk.`,
          },
          `self:${selfKey}`
        );
      }
    }
  }

  function dfs(node, pathLabels = [], visited = new Set()) {
    const curKey = canonicalKey(node);
    if (visited.has(curKey)) return;
    visited.add(curKey);
    const label = node.name || String(node.id);
    const nextPath = [...pathLabels, label];

    for (const conn of getEdges(node)) {
      const target = resolveNode(conn.node);
      const targetKey = target ? canonicalKey(target) : String(conn.node);
      const targetLabel = (target && target.name) || String(conn.node);
      if (targetKey === curKey) continue;
      if (visited.has(targetKey)) {
        addRisk(
          {
            nodeId: target ? target.id : conn.node,
            nodeName: targetLabel,
            type: 'cycle_detected',
            description: `Cycle detected: ${nextPath.join(' -> ')} -> ${targetLabel}`,
          },
          `cycle:${[...new Set([...nextPath, targetLabel])].sort().join('|')}`
        );
      } else if (target) {
        dfs(target, nextPath, new Set(visited));
      }
    }
  }

  for (const node of nodes) {
    dfs(node);
  }

  return risks;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function locateJsonNodeSpan(text, node) {
  if (node && node.name) {
    const nameRe = new RegExp(`"name"\\s*:\\s*"${escapeRegExp(node.name)}"`);
    const m = nameRe.exec(text);
    if (m) {
      return { start: m.index, end: m.index + m[0].length };
    }
  }
  if (node && node.id !== undefined) {
    const idRe = new RegExp(`"id"\\s*:\\s*"?${escapeRegExp(String(node.id))}"?`);
    const m = idRe.exec(text);
    if (m) {
      return { start: m.index, end: m.index + m[0].length };
    }
  }
  return { start: 0, end: Math.min(text.length, 1) };
}

function detectIndentAtOffset(text, offset) {
  const lineStart = text.lastIndexOf('\n', offset) + 1;
  const linePrefix = text.slice(lineStart, offset);
  const indentMatch = /^(\s*)/.exec(linePrefix);
  return indentMatch ? indentMatch[1] : '  ';
}

function buildJsonInsertAfterProperty(text, propSpan, fieldsSnippet) {
  const lineEnd = text.indexOf('\n', propSpan.end);
  const insertAt = propSpan.end;
  const indent = detectIndentAtOffset(text, propSpan.start);
  const afterProp = text.slice(propSpan.end, lineEnd === -1 ? text.length : lineEnd);
  const hasTrailingComma = afterProp.trimStart().startsWith(',');
  if (hasTrailingComma) {
    const commaIdx = text.indexOf(',', propSpan.end);
    return {
      startOffset: commaIdx + 1,
      endOffset: commaIdx + 1,
      replacement: `\n${indent}${fieldsSnippet},`,
    };
  }
  return {
    startOffset: insertAt,
    endOffset: insertAt,
    replacement: `,\n${indent}${fieldsSnippet}`,
  };
}

function analyzeN8nJson(filePath, text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { isN8n: false, findings: [] };
  }

  if (!isN8nWorkflow(parsed)) {
    return { isN8n: false, findings: [] };
  }

  const lineStarts = buildLineIndex(text);
  const findings = [];
  const nodes = parsed.nodes || [];

  for (const node of nodes) {
    const nodeSpan = locateJsonNodeSpan(text, node);
    const category = getN8nNodeCategory(node);

    if (!hasRetryOnFail(node) && category !== 'logic' && category !== 'trigger') {
      const patch = buildJsonInsertAfterProperty(
        text,
        nodeSpan,
        `"retryOnFail": true,\n${detectIndentAtOffset(text, nodeSpan.start)}"maxTries": 3,\n${detectIndentAtOffset(text, nodeSpan.start)}"waitBetweenTries": 1000`
      );
      findings.push(
        createFinding({
          ruleId: 'N8N-001',
          filePath,
          text,
          lineStarts,
          startOffset: nodeSpan.start,
          endOffset: nodeSpan.end,
          message: `Node "${node.name || node.id}" (${node.type}) has retryOnFail disabled, risking silent drops on transient errors.`,
          fix: 'Enable "retryOnFail": true with bounded retries (maxTries: 3, waitBetweenTries: 1000).',
          quickFix: {
            title: `DevSec Fix: Enable retryOnFail on "${node.name || node.id}"`,
            ...patch,
          },
        })
      );
    }

    if (isWebhookNode(node) && !hasWebhookProtection(node)) {
      const patch = buildJsonInsertAfterProperty(text, nodeSpan, '"onError": "continueErrorOutput"');
      findings.push(
        createFinding({
          ruleId: 'N8N-004',
          filePath,
          text,
          lineStarts,
          startOffset: nodeSpan.start,
          endOffset: nodeSpan.end,
          message: `Webhook node "${node.name || node.id}" lacks responseNode mode, DLQ, idempotency key, or continueErrorOutput.`,
          fix: 'Configure onError: "continueErrorOutput" or a Dead-Letter Queue with idempotencyKey so failed webhooks are never dropped.',
          quickFix: {
            title: `DevSec Fix: Add onError: "continueErrorOutput" to webhook "${node.name || node.id}"`,
            ...patch,
          },
        })
      );
    }

    const secrets = findHardcodedN8nSecrets(node);
    for (const secret of secrets) {
      const quotedRaw = JSON.stringify(secret.rawValue);
      const rawIdx = text.indexOf(quotedRaw, Math.max(0, nodeSpan.start - 50));
      const secStart = rawIdx !== -1 ? rawIdx : nodeSpan.start;
      const secEnd = rawIdx !== -1 ? rawIdx + quotedRaw.length : nodeSpan.end;
      const envName = secret.path
        .replace(/[^A-Za-z0-9]+/g, '_')
        .replace(/^_|_$/g, '')
        .toUpperCase() || 'API_SECRET';

      findings.push(
        createFinding({
          ruleId: 'N8N-003',
          filePath,
          text,
          lineStarts,
          startOffset: secStart,
          endOffset: secEnd,
          message: `Hardcoded credential at "${secret.path}" (${secret.redacted}) inside node "${node.name || node.id}".`,
          fix: `Move secret to n8n Credentials or environment variables (={{ $env.${envName} }}).`,
          quickFix:
            rawIdx !== -1
              ? {
                  title: `DevSec Fix: Replace hardcoded secret with ={{ $env.${envName} }}`,
                  startOffset: rawIdx,
                  endOffset: rawIdx + quotedRaw.length,
                  replacement: JSON.stringify(`={{ $env.${envName} }}`),
                }
              : null,
        })
      );
    }
  }

  const loopRisks = detectN8nInfiniteLoops(parsed);
  for (const risk of loopRisks) {
    const targetNode = nodes.find((n) => n.name === risk.nodeName || n.id === risk.nodeId) || nodes[0];
    const span = targetNode ? locateJsonNodeSpan(text, targetNode) : { start: 0, end: 1 };
    findings.push(
      createFinding({
        ruleId: 'N8N-005',
        filePath,
        text,
        lineStarts,
        startOffset: span.start,
        endOffset: span.end,
        message: risk.description,
        fix: 'Break the cycle with an IF/Switch termination guard and set a workflow execution timeout.',
        quickFix: null,
      })
    );
  }

  if (!hasErrorHandling(parsed)) {
    const namePropMatch = /"name"\s*:\s*"[^"]*"/.exec(text);
    const span = namePropMatch
      ? { start: namePropMatch.index, end: namePropMatch.index + namePropMatch[0].length }
      : { start: 0, end: Math.min(text.length, 1) };

    let quickFix = null;
    if (namePropMatch && !parsed.settings) {
      const patch = buildJsonInsertAfterProperty(text, span, '"settings": { "errorWorkflow": "error-handler-workflow" }');
      quickFix = {
        title: 'DevSec Fix: Add settings.errorWorkflow handler',
        ...patch,
      };
    }

    findings.push(
      createFinding({
        ruleId: 'N8N-002',
        filePath,
        text,
        lineStarts,
        startOffset: span.start,
        endOffset: span.end,
        message: 'Workflow has no Error Trigger node and no settings.errorWorkflow configured.',
        fix: 'Add an Error Trigger node or set settings.errorWorkflow to route failures to alerting/DLQ.',
        quickFix,
      })
    );
  }

  return { isN8n: true, findings };
}

function calculateScore(findings) {
  let score = 100;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };

  for (const f of findings) {
    score -= Number(f.deduction || 10);
    const sev = String(f.severity || 'LOW').toLowerCase();
    if (counts[sev] !== undefined) counts[sev] += 1;
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  const riskLevel = score >= 80 ? 'low' : score >= 50 ? 'medium' : 'high';
  return { score, grade, riskLevel, counts };
}

function detectFileType(filePath, languageId = '') {
  const base = path.basename(filePath || '').toLowerCase();
  const ext = path.extname(filePath || '').toLowerCase();
  const lang = String(languageId || '').toLowerCase();

  if (ext === '.sql' || lang === 'sql' || lang === 'postgres') return 'sql';
  if (ext === '.json' || lang === 'json' || lang === 'jsonc') return 'json';
  if (base === '.env' || base.startsWith('.env.') || lang === 'dotenv') return 'env';
  if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(ext) || ['typescript', 'typescriptreact', 'javascript', 'javascriptreact'].includes(lang)) {
    return 'code';
  }
  return 'unsupported';
}

function analyzeDocument({ filePath = '', content = '', languageId = '', workspaceContext = {} }) {
  const fileType = detectFileType(filePath, languageId);
  let findings = [];
  let effectiveType = fileType;

  if (fileType === 'sql') {
    findings = analyzeSql(filePath, content, workspaceContext);
  } else if (fileType === 'json') {
    const res = analyzeN8nJson(filePath, content);
    effectiveType = res.isN8n ? 'n8n' : 'json-other';
    findings = res.findings;
  } else if (fileType === 'env') {
    const base = path.basename(filePath || '').toLowerCase();
    const isEnvExample = base.includes('example') || base.includes('sample') || base.includes('template');
    findings = scanSecretsInText({
      filePath,
      text: content,
      lineStarts: buildLineIndex(content),
      isEnvExample,
      isCodeFile: false,
    });
  } else if (fileType === 'code') {
    findings = scanSecretsInText({
      filePath,
      text: content,
      lineStarts: buildLineIndex(content),
      isEnvExample: false,
      isCodeFile: true,
    });
  }

  findings.sort((a, b) => a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId));
  const summary = calculateScore(findings);

  return {
    filePath,
    fileType: effectiveType,
    findings,
    ...summary,
  };
}

/**
 * Applies all non-overlapping Quick Fix edits in a single pass (from end to start
 * so offsets remain valid) and returns the patched document plus applied count.
 */
function applyQuickFixesToText(text, findings) {
  const fixable = findings
    .filter((f) => f.quickFix && typeof f.quickFix.startOffset === 'number')
    .sort((a, b) => b.quickFix.startOffset - a.quickFix.startOffset || b.quickFix.endOffset - a.quickFix.endOffset);

  let patched = text;
  let lastStart = Infinity;
  const applied = [];

  for (const f of fixable) {
    const { startOffset, endOffset, replacement, title } = f.quickFix;
    if (endOffset > lastStart) {
      continue;
    }
    patched = patched.slice(0, startOffset) + replacement + patched.slice(endOffset);
    lastStart = startOffset;
    applied.push({ ruleId: f.ruleId, line: f.line, title });
  }

  return {
    patchedText: patched,
    changed: applied.length > 0 && patched !== text,
    appliedFixes: applied.reverse(),
  };
}

function analyzeWorkspaceFiles(files) {
  const enabledRlsTables = new Set();
  for (const file of files) {
    if (detectFileType(file.filePath, file.languageId) === 'sql') {
      for (const tbl of collectEnabledRlsTables(file.content || '')) {
        enabledRlsTables.add(tbl);
      }
    }
  }

  const fileResults = [];
  const allFindings = [];
  let auditedFiles = 0;

  for (const file of files) {
    const res = analyzeDocument({
      filePath: file.filePath,
      content: file.content || '',
      languageId: file.languageId,
      workspaceContext: { enabledRlsTables },
    });
    if (res.fileType !== 'unsupported' && res.fileType !== 'json-other') {
      auditedFiles += 1;
      fileResults.push(res);
      allFindings.push(...res.findings);
    }
  }

  const summary = calculateScore(allFindings);
  return {
    generatedAt: new Date().toISOString(),
    auditedFiles,
    totalFindings: allFindings.length,
    ...summary,
    files: fileResults,
    findings: allFindings,
  };
}

function renderMarkdownReport(audit) {
  const lines = [
    '# DevSec Auditor Workspace Security Report',
    '',
    `- **Generated:** ${audit.generatedAt}`,
    `- **Files Audited:** ${audit.auditedFiles}`,
    `- **Workspace Score:** **${audit.score}/100** (Grade ${audit.grade}, Risk: ${audit.riskLevel.toUpperCase()})`,
    `- **Findings:** ${audit.totalFindings} total (${audit.counts.critical} Critical, ${audit.counts.high} High, ${audit.counts.medium} Medium, ${audit.counts.low} Low)`,
    '',
  ];

  if (audit.findings.length === 0) {
    lines.push('No Supabase RLS, secret leak, or n8n reliability issues were detected.');
    return lines.join('\n');
  }

  lines.push('## Findings Summary', '');
  lines.push('| Rule | Severity | File | Line | Message | Fix |');
  lines.push('| :--- | :---: | :--- | :---: | :--- | :--- |');
  for (const f of audit.findings) {
    const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
    lines.push(`| \`${f.ruleId}\` | **${f.severity}** | \`${esc(f.filePath)}\` | ${f.line} | ${esc(f.message)} | ${esc(f.fix)} |`);
  }

  lines.push('', '---', 'Generated by **DevSec Auditor Pro** (`PabloIan92/devsec-auditor-vscode`).');
  return lines.join('\n');
}

function renderJsonReport(audit) {
  return JSON.stringify(audit, null, 2);
}

module.exports = {
  RULES,
  splitSqlStatements,
  collectEnabledRlsTables,
  isN8nWorkflow,
  detectN8nInfiniteLoops,
  calculateScore,
  detectFileType,
  analyzeDocument,
  applyQuickFixesToText,
  analyzeWorkspaceFiles,
  renderMarkdownReport,
  renderJsonReport,
};
