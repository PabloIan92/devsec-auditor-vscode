'use strict';

const GUMROAD_VERIFY_URL = 'https://api.gumroad.com/v2/licenses/verify';
const DEFAULT_PRODUCT_PERMALINK = 'dtczmd';
const PRO_CHECKOUT_URL =
  'https://pablian.gumroad.com/l/dtczmd?utm_source=vscode_ext&utm_medium=ide&utm_campaign=devsec_pro';

function maskLicenseKey(key) {
  const clean = String(key || '').trim();
  if (clean.length <= 8) return '****';
  return `${clean.slice(0, 4)}****${clean.slice(-4)}`;
}

/**
 * Verifies a DevSec Auditor Pro license key against the Gumroad License API.
 * Uses Node's built-in fetch (or an injected fetchFn for deterministic testing).
 */
async function verifyGumroadLicense(licenseKey, options = {}) {
  const key = String(licenseKey || '').trim();
  if (!key || key.length < 8) {
    return {
      valid: false,
      error: 'Please enter a valid Gumroad license key (at least 8 characters).',
    };
  }

  const productPermalink = String(options.productPermalink || DEFAULT_PRODUCT_PERMALINK).trim();
  const incrementUses = options.incrementUses !== undefined ? Boolean(options.incrementUses) : true;
  const fetchFn = options.fetchFn || globalThis.fetch;

  if (typeof fetchFn !== 'function') {
    return {
      valid: false,
      error: 'HTTP fetch API is unavailable in this runtime.',
    };
  }

  const body = new URLSearchParams({
    product_permalink: productPermalink,
    license_key: key,
    increment_uses_count: incrementUses ? 'true' : 'false',
  });

  try {
    const response = await fetchFn(GUMROAD_VERIFY_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.success) {
      return {
        valid: false,
        error: data.message || `License verification failed (HTTP ${response.status}).`,
      };
    }

    const purchase = data.purchase || {};
    if (purchase.refunded || purchase.chargebacked || purchase.disputed) {
      return {
        valid: false,
        error: 'This license key is inactive due to a refund, dispute, or chargeback.',
      };
    }

    return {
      valid: true,
      maskedKey: maskLicenseKey(key),
      uses: Number(data.uses || 1),
      productPermalink,
      email: purchase.email || null,
      verifiedAt: new Date().toISOString(),
    };
  } catch (err) {
    return {
      valid: false,
      error: `Unable to reach Gumroad license server: ${err && err.message ? err.message : String(err)}`,
    };
  }
}

/**
 * Generates a ready-to-paste MCP configuration for Cursor, Windsurf,
 * Antigravity, or Claude Desktop backed by Apify Standby MCP Actors.
 */
function buildApifyMcpConfig(options = {}) {
  const tokenPlaceholder = options.apifyToken || 'YOUR_APIFY_API_TOKEN';
  return {
    mcpServers: {
      'supabase-rls-auditor': {
        url: 'https://pabloian92--mcp-supabase-rls-auditor.apify.actor/mcp',
        headers: {
          Authorization: `Bearer ${tokenPlaceholder}`,
        },
      },
      'n8n-reliability-auditor': {
        url: 'https://pabloian92--mcp-n8n-reliability-auditor.apify.actor/mcp',
        headers: {
          Authorization: `Bearer ${tokenPlaceholder}`,
        },
      },
      'isp-network-auditor': {
        url: 'https://pabloian92--mcp-isp-network-auditor.apify.actor/mcp',
        headers: {
          Authorization: `Bearer ${tokenPlaceholder}`,
        },
      },
    },
  };
}

module.exports = {
  GUMROAD_VERIFY_URL,
  DEFAULT_PRODUCT_PERMALINK,
  PRO_CHECKOUT_URL,
  maskLicenseKey,
  verifyGumroadLicense,
  buildApifyMcpConfig,
};
