import 'dotenv/config';
import express from 'express';
import { createHash, randomBytes } from 'crypto';
import { execSync } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const MCP_URL        = process.env.MCP_SERVER_URL;
const SF_CLIENT_ID   = process.env.SF_CLIENT_ID;
const SF_LOGIN_URL   = process.env.SF_LOGIN_URL   || 'https://login.salesforce.com';
// Token exchange always goes to login.salesforce.com for a platform-compatible token
const SF_TOKEN_URL   = process.env.SF_TOKEN_URL   || 'https://login.salesforce.com';
const CALLBACK_URL   = process.env.CALLBACK_URL   || 'http://localhost:3333/oauth/callback';
const ANTHROPIC_KEY = process.env.ANTHROPIC_API_KEY || '';
const OPENAI_KEY    = process.env.OPENAI_API_KEY || '';
const PORT          = parseInt(process.env.PORT || '3333', 10);
const USE_DIRECT_API = process.env.USE_DIRECT_API === 'true';

// ── OAuth PKCE token store (single-user, in-memory) ────────────────────────

const auth = {
  accessToken:   null,
  refreshToken:  null,
  expiresAt:     0,
  codeVerifier:  null,   // ephemeral during auth flow
  instanceUrl:   null,   // stored from OAuth response for direct REST calls
  orgId:         null,   // org ID extracted from OAuth id field
};

function isAuthenticated() {
  return !!(auth.accessToken || auth.refreshToken);
}

async function getAccessToken() {
  if (auth.accessToken && Date.now() < auth.expiresAt) return auth.accessToken;
  if (auth.refreshToken) return refreshToken();
  const err = new Error('NOT_AUTHENTICATED');
  err.code = 'NOT_AUTHENTICATED';
  throw err;
}

async function refreshToken() {
  const body = new URLSearchParams({
    grant_type:    'refresh_token',
    refresh_token: auth.refreshToken,
    client_id:     SF_CLIENT_ID,
  });
  const res = await fetch(`${SF_TOKEN_URL}/services/oauth2/token`, {
    method:  'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body:    body.toString(),
  });
  if (!res.ok) {
    auth.accessToken = auth.refreshToken = null;
    const err = new Error('Token refresh failed — please re-authenticate');
    err.code = 'NOT_AUTHENTICATED';
    throw err;
  }
  const data = await res.json();
  auth.accessToken = data.access_token;
  auth.expiresAt   = Date.now() + Math.max((data.expires_in ?? 7200) - 120, 0) * 1000;
  return auth.accessToken;
}

// ── PKCE helpers ───────────────────────────────────────────────────────────

function pkceVerifier()  { return randomBytes(32).toString('base64url'); }
function pkceChallenge(v){ return createHash('sha256').update(v).digest('base64url'); }

// ── OAuth routes ───────────────────────────────────────────────────────────

app.get('/oauth/login', (req, res) => {
  auth.codeVerifier = pkceVerifier();
  const params = new URLSearchParams({
    response_type:         'code',
    client_id:             SF_CLIENT_ID,
    redirect_uri:          CALLBACK_URL,
    code_challenge:        pkceChallenge(auth.codeVerifier),
    code_challenge_method: 'S256',
    scope:                 'mcp_api api refresh_token',
  });
  res.redirect(`${SF_LOGIN_URL}/services/oauth2/authorize?${params}`);
});

app.get('/oauth/callback', async (req, res) => {
  const { code, error } = req.query;
  if (error) return res.redirect(`/?auth_error=${encodeURIComponent(error)}`);
  if (!code)  return res.redirect('/?auth_error=no_code');

  try {
    const body = new URLSearchParams({
      grant_type:    'authorization_code',
      code,
      client_id:     SF_CLIENT_ID,
      redirect_uri:  CALLBACK_URL,
      code_verifier: auth.codeVerifier,
    });
    const tokenRes = await fetch(`${SF_TOKEN_URL}/services/oauth2/token`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body:    body.toString(),
    });
    const data = await tokenRes.json();
    if (!tokenRes.ok) throw new Error(data.error_description || data.error || 'Token exchange failed');

    auth.accessToken  = data.access_token;
    auth.refreshToken = data.refresh_token;
    auth.expiresAt    = Date.now() + Math.max((data.expires_in ?? 7200) - 120, 0) * 1000;
    auth.instanceUrl  = data.instance_url || SF_LOGIN_URL;
    // Extract org ID from id URL: https://login.salesforce.com/id/{orgId}/{userId}
    auth.orgId        = data.id ? data.id.split('/').slice(-2, -1)[0] : null;
    auth.codeVerifier = null;
    tokenMode         = 'eca';
    console.log('  OAuth complete. Token exchange response keys:', Object.keys(data).join(', '));
    console.log('  scope:', data.scope);
    console.log('  token_type:', data.token_type);
    console.log('  issued_token_type:', data.issued_token_type);
    console.log('  token prefix:', data.access_token?.substring(0, 20));
    res.redirect('/');
  } catch (err) {
    console.error('OAuth callback error:', err.message, err.cause || '');
    res.redirect(`/?auth_error=${encodeURIComponent(err.message)}`);
  }
});

app.get('/api/auth/status', (req, res) => {
  res.json({ authenticated: isAuthenticated(), loginUrl: '/oauth/login' });
});

// Token mode — 'cli' when injected from sf CLI, 'eca' when via OAuth ECA JWT
let tokenMode = 'eca';

// Token injection — accepts a pre-obtained token (e.g. from sf CLI) without OAuth
app.post('/api/auth/inject', express.json(), (req, res) => {
  const { accessToken, instanceUrl, organizationId } = req.body;
  if (!accessToken || !instanceUrl) return res.status(400).json({ error: 'accessToken and instanceUrl required' });
  auth.accessToken  = accessToken;
  auth.refreshToken = null;
  auth.expiresAt    = Date.now() + 6 * 60 * 60 * 1000; // 6 hours
  auth.instanceUrl  = instanceUrl;
  auth.orgId        = organizationId || null;
  tokenMode         = 'cli';
  console.log(`  [inject] Token injected for ${instanceUrl}`);
  res.json({ ok: true });
});

// Toggle: switch to CLI session token (visible in Shield)
app.post('/api/auth/use-cli', async (req, res) => {
  try {
    const SF_ORG = process.env.SF_TARGET_ORG || 'new-shield-test';
    const json   = execSync(`/usr/local/bin/sf org display --target-org "${SF_ORG}" --json 2>/dev/null`, { encoding: 'utf8' });
    const data   = JSON.parse(json).result;
    auth.accessToken  = data.accessToken;
    auth.refreshToken = null;
    auth.expiresAt    = Date.now() + 6 * 60 * 60 * 1000;
    auth.instanceUrl  = data.instanceUrl;
    tokenMode         = 'cli';
    console.log(`  [toggle] Switched to CLI session token (00D…) — Shield visible ✅`);
    res.json({ ok: true, mode: 'cli' });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Toggle: clear injected token and force fresh OAuth (back to ECA JWT)
app.post('/api/auth/use-eca', (req, res) => {
  auth.accessToken  = null;
  auth.refreshToken = null;
  auth.expiresAt    = 0;
  auth.codeVerifier = null;
  tokenMode         = 'eca';
  console.log(`  [toggle] Cleared token — next request will use ECA JWT OAuth ❌`);
  res.json({ ok: true, mode: 'eca' });
});

// Token mode status
app.get('/api/auth/mode', (req, res) => {
  const current = auth.accessToken;
  const detected = current?.startsWith('eyJ') ? 'eca' : current ? 'cli' : 'unauthenticated';
  res.json({ mode: detected, tokenMode });
});

// Credentials for streaming monitor (same user, avoids sf CLI dependency)
app.get('/api/sf-credentials', requireAuth, async (req, res) => {
  try {
    const token = await getAccessToken();
    res.json({
      accessToken:    token,
      instanceUrl:    auth.instanceUrl || SF_LOGIN_URL,
      organizationId: auth.orgId,
    });
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
});

app.get('/api/auth/token', (req, res) => {
  // Temporary: expose full token for direct curl testing — remove before production
  res.json({ token: auth.accessToken });
});

app.get('/api/auth/debug', async (req, res) => {
  if (!auth.accessToken) return res.json({ authenticated: false });
  try {
    // Introspect via userinfo to see granted scopes
    const uiRes = await fetch(`${SF_TOKEN_URL}/services/oauth2/userinfo`, {
      headers: { Authorization: `Bearer ${auth.accessToken}` }
    });
    const ui = await uiRes.json();

    // Try the token introspect endpoint
    const intBody = new URLSearchParams({ token: auth.accessToken, client_id: SF_CLIENT_ID });
    const intRes = await fetch(`${SF_TOKEN_URL}/services/oauth2/introspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: intBody.toString()
    });
    const introspect = await intRes.json();

    res.json({
      tokenPrefix:  auth.accessToken.substring(0, 40) + '...',
      expiresAt:    new Date(auth.expiresAt).toISOString(),
      userinfo:     ui,
      introspect:   introspect
    });
  } catch (e) {
    res.json({ error: e.message, tokenPrefix: auth.accessToken?.substring(0, 40) });
  }
});

app.post('/api/auth/logout', (req, res) => {
  auth.accessToken = auth.refreshToken = null;
  auth.expiresAt = 0;
  res.json({ ok: true });
});

// ── MCP client factory ─────────────────────────────────────────────────────

app.get('/api/mcp/tools', async (req, res) => {
  try {
    const tools = await withMcpClient(async (client) => client.listTools());
    res.json(tools);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

async function withMcpClient(fn) {
  const token = await getAccessToken();
  const transport = new StreamableHTTPClientTransport(
    new URL(MCP_URL),
    { requestInit: { headers: { Authorization: `Bearer ${token}` } } }
  );
  const client = new Client({ name: 'sf-dashboard', version: '1.0.0' }, { capabilities: {} });
  await client.connect(transport);
  try {
    return await fn(client);
  } finally {
    try { await client.close(); } catch { /* ignore */ }
  }
}

async function mcpQuery(soql) {
  return withMcpClient(async (client) => {
    const result = await client.callTool({ name: 'soqlQuery', arguments: { q: soql } });
    const text = result?.content?.find(c => c.type === 'text')?.text;
    if (!text) throw new Error('MCP returned no content');
    return JSON.parse(text);
  });
}

// ── Direct REST API query (generates ApiEvent in streaming monitor) ────────

async function directQuery(soql) {
  const token    = await getAccessToken();
  const base     = auth.instanceUrl || SF_LOGIN_URL;
  const url      = `${base}/services/data/v66.0/query?q=${encodeURIComponent(soql.trim().replace(/\s+/g, ' '))}`;
  const tokenType = token?.startsWith('eyJ') ? 'ECA JWT ❌' : '00D session ✅';
  console.log(`  [direct] GET ${base}/services/data/v66.0/query  [token: ${tokenType}]`);
  const res      = await fetch(url, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const msg  = body[0]?.message || body.message || `HTTP ${res.status}`;
    console.error(`  [direct] FAILED ${res.status}: ${msg}`);
    throw new Error(msg);
  }
  const data = await res.json();
  console.log(`  [direct] OK — ${data.totalSize ?? '?'} records`);
  return data;
}

// Route all dashboard queries through direct REST or MCP based on env flag
async function runQuery(soql) {
  return USE_DIRECT_API ? directQuery(soql) : mcpQuery(soql);
}

// ── Dashboard queries ─────────────────────────────────────────────────────

const QUERIES = {
  topAccounts: `
    SELECT Id, Name, Type, Industry, AnnualRevenue, BillingCity, BillingState
    FROM Account WHERE AnnualRevenue != null
    ORDER BY AnnualRevenue DESC LIMIT 8`,

  opportunitiesThisMonth: `
    SELECT Id, Name, Amount, StageName, CloseDate, Account.Name, Probability
    FROM Opportunity
    WHERE CloseDate = THIS_MONTH AND IsClosed = false
    ORDER BY Amount DESC NULLS LAST LIMIT 10`,

  pipeline: `
    SELECT StageName, COUNT(Id) cnt, SUM(Amount) total
    FROM Opportunity WHERE IsClosed = false
    GROUP BY StageName ORDER BY COUNT(Id) DESC`,

  recentLeads: `
    SELECT Id, Name, Status, LeadSource, Company, Phone, Email, CreatedDate
    FROM Lead WHERE IsConverted = false
    ORDER BY CreatedDate DESC LIMIT 10`,

  leadsByStatus: `
    SELECT Status, COUNT(Id) cnt FROM Lead WHERE IsConverted = false
    GROUP BY Status ORDER BY COUNT(Id) DESC`,

  openOppsSummary: `
    SELECT COUNT(Id) total, SUM(Amount) totalAmount
    FROM Opportunity WHERE IsClosed = false`,
};

// ── Natural language → SOQL via Anthropic ─────────────────────────────────

const SOQL_SYSTEM = `You are a Salesforce SOQL expert. Convert natural language to a single SOQL query.
Return ONLY the raw SOQL query — no markdown fences, no explanation, no semicolons, no extra text.
Objects available: Account, Opportunity, Lead, Contact, Case.
Use LIMIT 20 unless the user specifies a different number.`;

// Extract a numeric LIMIT from the question (e.g. "top 5", "show 50")
function extractLimit(q, def = 20) {
  const m = q.match(/\b(top|show|list|get|first|last)?\s*(\d+)\b/i);
  return m ? parseInt(m[2]) : def;
}

// Keyword-based SOQL builder — no AI required
function keywordToSoql(q) {
  const lq = q.toLowerCase();
  const lim = extractLimit(q);

  // Accounts
  if (/account/.test(lq)) {
    if (/revenue|top|largest|biggest/.test(lq))
      return `SELECT Id, Name, Type, Industry, AnnualRevenue, BillingCity FROM Account WHERE AnnualRevenue != null ORDER BY AnnualRevenue DESC LIMIT ${lim}`;
    if (/recent|new|latest/.test(lq))
      return `SELECT Id, Name, Type, Industry, Phone, CreatedDate FROM Account ORDER BY CreatedDate DESC LIMIT ${lim}`;
    if (/technolog/.test(lq))
      return `SELECT Id, Name, AnnualRevenue, BillingCity FROM Account WHERE Industry = 'Technology' ORDER BY AnnualRevenue DESC NULLS LAST LIMIT ${lim}`;
    return `SELECT Id, Name, Type, Industry, AnnualRevenue, BillingCity FROM Account ORDER BY Name LIMIT ${lim}`;
  }

  // Opportunities
  if (/opportunit|deal|pipeline/.test(lq)) {
    if (/clos|this month|month/.test(lq))
      return `SELECT Id, Name, Amount, StageName, CloseDate, Account.Name FROM Opportunity WHERE CloseDate = THIS_MONTH AND IsClosed = false ORDER BY Amount DESC NULLS LAST LIMIT ${lim}`;
    if (/won|closed won/.test(lq))
      return `SELECT Id, Name, Amount, CloseDate, Account.Name FROM Opportunity WHERE StageName = 'Closed Won' ORDER BY CloseDate DESC LIMIT ${lim}`;
    if (/lost|closed lost/.test(lq))
      return `SELECT Id, Name, Amount, CloseDate, Account.Name FROM Opportunity WHERE StageName = 'Closed Lost' ORDER BY CloseDate DESC LIMIT ${lim}`;
    if (/open|active/.test(lq))
      return `SELECT Id, Name, Amount, StageName, CloseDate, Account.Name FROM Opportunity WHERE IsClosed = false ORDER BY Amount DESC NULLS LAST LIMIT ${lim}`;
    if (/top|largest|biggest|highest/.test(lq))
      return `SELECT Id, Name, Amount, StageName, CloseDate, Account.Name FROM Opportunity WHERE Amount != null ORDER BY Amount DESC LIMIT ${lim}`;
    if (/quarter|this quarter/.test(lq))
      return `SELECT Id, Name, Amount, StageName, CloseDate, Account.Name FROM Opportunity WHERE CloseDate = THIS_QUARTER AND IsClosed = false ORDER BY Amount DESC NULLS LAST LIMIT ${lim}`;
    return `SELECT Id, Name, Amount, StageName, CloseDate, Account.Name FROM Opportunity WHERE IsClosed = false ORDER BY CloseDate ASC LIMIT ${lim}`;
  }

  // Leads
  if (/lead/.test(lq)) {
    if (/recent|new|latest/.test(lq))
      return `SELECT Id, Name, Status, LeadSource, Company, Email, CreatedDate FROM Lead WHERE IsConverted = false ORDER BY CreatedDate DESC LIMIT ${lim}`;
    if (/convert/.test(lq))
      return `SELECT Id, Name, LeadSource, Company, ConvertedDate FROM Lead WHERE IsConverted = true ORDER BY ConvertedDate DESC LIMIT ${lim}`;
    if (/status/.test(lq))
      return `SELECT Status, COUNT(Id) cnt FROM Lead WHERE IsConverted = false GROUP BY Status ORDER BY COUNT(Id) DESC`;
    return `SELECT Id, Name, Status, LeadSource, Company, Phone, Email FROM Lead WHERE IsConverted = false ORDER BY CreatedDate DESC LIMIT ${lim}`;
  }

  // Contacts
  if (/contact/.test(lq)) {
    if (/recent|new/.test(lq))
      return `SELECT Id, Name, Email, Phone, Account.Name, CreatedDate FROM Contact ORDER BY CreatedDate DESC LIMIT ${lim}`;
    return `SELECT Id, Name, Email, Phone, Title, Account.Name FROM Contact ORDER BY Name LIMIT ${lim}`;
  }

  // Cases
  if (/case/.test(lq)) {
    if (/open/.test(lq))
      return `SELECT Id, CaseNumber, Subject, Status, Priority, Account.Name, CreatedDate FROM Case WHERE IsClosed = false ORDER BY CreatedDate DESC LIMIT ${lim}`;
    if (/high|urgent|critical/.test(lq))
      return `SELECT Id, CaseNumber, Subject, Status, Priority, Account.Name FROM Case WHERE Priority = 'High' AND IsClosed = false ORDER BY CreatedDate DESC LIMIT ${lim}`;
    return `SELECT Id, CaseNumber, Subject, Status, Priority, Account.Name, CreatedDate FROM Case ORDER BY CreatedDate DESC LIMIT ${lim}`;
  }

  return null;
}

async function nlToSoql(question) {
  // Try AI providers first if keys are available
  if (OPENAI_KEY) {
    const body = {
      model: 'gpt-4o-mini',
      max_tokens: 512,
      messages: [
        { role: 'system', content: SOQL_SYSTEM },
        { role: 'user',   content: question },
      ],
    };
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method:  'POST',
      headers: { Authorization: `Bearer ${OPENAI_KEY}`, 'Content-Type': 'application/json' },
      body:    JSON.stringify(body),
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      throw new Error(`OpenAI error ${res.status}: ${errBody?.error?.message || JSON.stringify(errBody)}`);
    }
    return (await res.json()).choices?.[0]?.message?.content?.trim() || null;
  }

  if (ANTHROPIC_KEY) {
    const body = {
      model: 'claude-3-5-haiku-20241022',
      max_tokens: 512,
      system: SOQL_SYSTEM,
      messages: [{ role: 'user', content: question }],
    };
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method:  'POST',
      headers: { 'x-api-key': ANTHROPIC_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      body:    JSON.stringify(body),
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      throw new Error(`Anthropic error ${res.status}: ${errBody?.error?.message || JSON.stringify(errBody)}`);
    }
    return (await res.json()).content?.[0]?.text?.trim() || null;
  }

  // Fallback: keyword-based SOQL builder (no API needed)
  return keywordToSoql(question);
}

// ── Auth middleware for API routes ─────────────────────────────────────────

function requireAuth(req, res, next) {
  if (!isAuthenticated()) {
    return res.status(401).json({ error: 'NOT_AUTHENTICATED', loginUrl: '/oauth/login' });
  }
  next();
}

// ── API routes ────────────────────────────────────────────────────────────

app.get('/api/mcp/tools', requireAuth, async (req, res) => {
  try {
    const tools = await withMcpClient(async (client) => {
      const list = await client.listTools();
      return list.tools?.map(t => ({ name: t.name, description: t.description })) ?? [];
    });
    res.json({ tools });
  } catch (err) {
    console.error('MCP tools error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/dashboard', requireAuth, async (req, res) => {
  try {
    const run = (soql) => runQuery(soql.trim().replace(/\s+/g, ' '));
    const [topAccounts, oppThisMonth, pipeline, recentLeads, leadsByStatus, openOppsSummary] =
      await Promise.allSettled(Object.values(QUERIES).map(q => run(q)));
    const unwrap = (r) => r.status === 'fulfilled' ? r.value : { error: r.reason?.message };
    res.json({
      topAccounts:     unwrap(topAccounts),
      oppThisMonth:    unwrap(oppThisMonth),
      pipeline:        unwrap(pipeline),
      recentLeads:     unwrap(recentLeads),
      leadsByStatus:   unwrap(leadsByStatus),
      openOppsSummary: unwrap(openOppsSummary),
      aiEnabled:       true,
    });
  } catch (err) {
    console.error('Dashboard error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/query', requireAuth, async (req, res) => {
  const { question } = req.body;
  if (!question?.trim()) return res.status(400).json({ error: 'question is required' });
  try {
    let soql = question.trim(), usedAI = false;
    if (!/^\s*SELECT\s/i.test(soql)) {
      const generated = await nlToSoql(question);
      if (generated) { soql = generated; usedAI = true; }
      else throw new Error("Sorry, I didn't understand that query. Try phrases like 'top accounts by revenue', 'open opportunities', or 'new leads'.");
    }
    const result = await runQuery(soql);
    res.json({ soql, usedAI, result });
  } catch (err) {
    console.error('Query error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`\n  SF Dashboard  →  http://localhost:${PORT}`);
  console.log(`  MCP Server   →  ${MCP_URL}`);
  console.log(`  Auth flow    →  OAuth 2.0 PKCE  (scope: sfap_api refresh_token)`);
  const aiProvider = OPENAI_KEY ? '✓ OpenAI' : ANTHROPIC_KEY ? '✓ Anthropic' : '✓ keyword matching';
  console.log(`  AI queries   →  ${aiProvider}`);
  console.log(`  Query mode   →  ${USE_DIRECT_API ? 'Direct REST API (ApiEvents visible)' : 'MCP gateway'}\n`);
  console.log(`  Open http://localhost:${PORT} and click "Connect to Salesforce"\n`);
});
