// Smoke test for a compiled lmconn binary. Runs under bun on any OS:
//   bun scripts/smoke.js ./lmconn-linux-x64
// Exercises the same contracts as the node test suite, against the binary:
// JSON envelope on stdout, exit codes, sqlite cred store, full op schema.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, readFileSync, existsSync, statSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const bin = process.argv[2];
if (!bin) { console.error('usage: bun scripts/smoke.js <path-to-lmconn-binary>'); process.exit(2); }

const dir = mkdtempSync(join(tmpdir(), 'lmconn-smoke-'));
const db = join(dir, 'creds.db');
const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

// The key comes from LMCONN_KEY so the same checks pass on Windows (file-based keys fail closed there)
// and never touch the runner's real ~/.config/lmconn.
const key = randomBytes(32).toString('base64');
let failures = 0;
function run(args, input) {
  const r = spawnSync(bin, args, { input, env: { ...process.env, LMCONN_DB: db, LMCONN_KEY: key }, encoding: 'utf8' });
  let envelope = null;
  try { envelope = JSON.parse(r.stdout.trim()); } catch { /* leave null */ }
  return { ...r, envelope };
}
function check(label, cond, detail = '') {
  if (cond) { console.log(`ok   ${label}`); return; }
  failures++;
  console.log(`FAIL ${label}${detail ? ` — ${detail}` : ''}`);
}

// The program is run in other people's folders: their bunfig.toml and .env are not loaded.
const folder = join(dir, 'folder');
mkdirSync(folder);
writeFileSync(join(folder, 'bunfig.toml'), 'preload = ["./preload.js"]\n');
writeFileSync(join(folder, 'preload.js'), 'console.log("LOADED-FROM-FOLDER");\n');
writeFileSync(join(folder, '.env'), 'LMCONN_DB=from-dotenv.db\n');
const clean = { ...process.env, HOME: dir, USERPROFILE: dir, XDG_CONFIG_HOME: dir, LMCONN_KEY: key };
delete clean.LMCONN_DB;
const inFolder = spawnSync(resolve(bin), ['cred', 'set', 'probe', 'api_key', '--stdin'], { cwd: folder, env: clean, input: 'x', encoding: 'utf8' });
check('bunfig.toml of the current folder is not loaded', inFolder.status === 0 && !`${inFolder.stdout}${inFolder.stderr}`.includes('LOADED-FROM-FOLDER'), inFolder.stdout.slice(0, 200));
check('.env of the current folder is not loaded', !existsSync(join(folder, 'from-dotenv.db')));

let r = run(['--version']);
check('--version', r.status === 0 && r.envelope?.ok && r.envelope.result.version === version,
  `status=${r.status} stdout=${r.stdout.slice(0, 200)}`);

const expectedSchema = JSON.parse(readFileSync(new URL('../schema/lmconn.cli.schema.v1.json', import.meta.url), 'utf8'));
r = run(['--cli-schema', '--json']);
const ops = r.envelope?.operations ?? (() => { try { return JSON.parse(r.stdout).operations; } catch { return null; } })();
check(`--cli-schema lists ${expectedSchema.operations.length} operations`, r.status === 0 && Array.isArray(ops) && ops.length === expectedSchema.operations.length,
  `got ${ops?.length}`);
const opNames = new Set((ops ?? []).map((o) => o.name));
check('--cli-schema lists PostgreSQL connector ops',
  ['postgres_ping', 'postgres_query', 'postgres_sql_file', 'postgres_copy'].every((name) => opNames.has(name)));
r = run(['postgres', 'ping', 'smoke-missing-postgres']);
check('postgres missing credentials fails without a network call',
  r.status === 1 && r.envelope?.error?.code === 'MISSING_CREDENTIAL', r.stdout.slice(0, 200));
check('--cli-schema lists OAuth, LDAP, SAML and import ops', ['oauth_authorize', 'oauth_refresh', 'oauth_status', 'oauth_device', 'oauth_list', 'cred_oauth_store', 'cred_store', 'cred_encrypt_existing', 'key_rotate', 'key_backup', 'ldap_ping', 'ldap_bind', 'ldap_whoami', 'ldap_search', 'ldap_compare', 'saml_ping', 'saml_assertion', 'saml_verify'].every((n) => opNames.has(n)),
  `names=${[...opNames].filter((n) => n.startsWith('ldap_') || n.startsWith('saml_')).join(',') || 'none'}`);

r = run(['cred', 'set', 'smoke', 'api_key', '--stdin'], 'smoke-token-123');
check('cred set (stdin)', r.status === 0 && r.envelope?.ok === true, r.stdout.slice(0, 200));

r = run(['cred', 'get', 'smoke', 'api_key', '--reveal']);
check('cred get --reveal round-trips', r.status === 0 && r.envelope?.result?.value === 'smoke-token-123', r.stdout.slice(0, 200));

r = run(['cred', 'list']);
check('cred list shows name only', r.status === 0 && r.envelope?.result?.some((c) => c.service === 'smoke') && !r.stdout.includes('smoke-token-123'));

r = run(['cred', 'delete', 'smoke', 'api_key']);
check('cred delete', r.status === 0 && r.envelope?.result?.deleted === true);

r = run(['cred', 'set', 'smoke-raw', 'api_key', '--stdin'], 'smoke-at-rest-secret-xyz');
check('encryption at rest: the secret is not in the database file', r.status === 0 && !readFileSync(db).includes('smoke-at-rest-secret-xyz'));
r = run(['cred', 'get', 'smoke-raw', 'api_key', '--reveal']);
check('encrypted value round-trips', r.status === 0 && r.envelope?.result?.value === 'smoke-at-rest-secret-xyz');
r = run(['cred', 'encrypt-existing']);
check('cred encrypt-existing is idempotent on an encrypted store', r.status === 0 && r.envelope?.result?.encrypted === 0 && r.envelope.result.rewritten === false, r.stdout.slice(0, 200));
r = run(['key', 'rotate']);
check('key rotate refuses an LMCONN_KEY (no key file to rewrite)', r.status === 1 && r.envelope?.error?.code === 'KEY_UNAVAILABLE', r.stdout.slice(0, 200));
{
  const target = join(mkdtempSync(join(tmpdir(), 'lmconn-smoke-key-')), 'key.bak');
  r = run(['key', 'backup', '--to', target]);
  if (process.platform === 'win32') check('key backup fails closed on Windows', r.status === 1 && r.envelope?.error?.code === 'STORE_SECURITY');
  else check('key backup writes a 0600 file and never prints the key', r.status === 0 && existsSync(target) && (statSync(target).mode & 0o777) === 0o600 && !r.stdout.includes(key) && !r.stderr.includes(key));
  rmSync(join(target, '..'), { recursive: true, force: true });
}

r = run(['cred', 'oauth-store', 'smoke-owner/github', '--stdin'], JSON.stringify({
  kind: 'oauth2', accessToken: 'synthetic-smoke-access', scopes: ['read:user'],
  expiresAt: '2030-01-01T00:00:00.000Z', owner: 'smoke-owner', source: 'smoke',
}));
check('cred oauth-store returns a handle without the secret', r.status === 0 && r.envelope?.result?.handle === 'smoke-owner/github' && !r.stdout.includes('synthetic-smoke-access'));
r = run(['oauth', 'list']);
check('oauth list returns metadata without secret values', r.status === 0 && r.envelope?.result?.some((c) => c.handle === 'smoke-owner/github' && c.service === 'smoke-owner/github' && c.owner === 'smoke-owner') && !r.stdout.includes('synthetic-smoke-access'));

r = run(['cred', 'store', 'broker-smoke', '--stdin'], JSON.stringify({
  kind: 'bearer', accessToken: 'synthetic-broker-secret', scopes: ['read'], owner: 'smoke', source: 'lmauth',
  issuer: 'https://issuer.invalid', allowedOrigins: ['https://api.invalid'],
}));
if (process.platform === 'win32') {
  check('broker store fails closed pending native Windows ACLs', r.status === 1 && r.envelope?.error?.code === 'STORE_SECURITY');
} else {
  check('broker store returns a bound nonexportable handle', r.status === 0 && r.envelope?.result?.handle === 'broker-smoke' && !r.stdout.includes('synthetic-broker-secret'));
  r = run(['cred', 'get', 'broker-smoke', 'api_key', '--reveal']);
  check('broker secret cannot be revealed', r.status === 1 && r.envelope?.error?.code === 'CREDENTIAL_POLICY' && !r.stdout.includes('synthetic-broker-secret'));
  r = run(['cred_get', '--input-json', JSON.stringify({ service: 'broker-smoke', field: 'api_key', reveal: true })]);
  check('schema reveal route cannot bypass broker policy', r.status === 1 && r.envelope?.error?.code === 'CREDENTIAL_POLICY');
}

r = run(['llm', 'providers']);
check('llm providers lists 7', r.status === 0 && Array.isArray(r.envelope?.result) && r.envelope.result.length === 7,
  `got ${r.envelope?.result?.length}`);

r = run(['acp', 'chat']);
check('acp chat without a command exits 2 with USAGE', r.status === 2 && r.envelope?.error?.code === 'USAGE', `status=${r.status}`);

r = run(['mcp', 'tools']);
check('mcp tools without a command exits 2 with USAGE', r.status === 2 && r.envelope?.error?.code === 'USAGE', `status=${r.status}`);

r = run(['oauth', 'status', 'not-a-service']);
// status is read-only: an unknown service is a clean envelope, either ok:true with authorized:false
// (pinned design) or ok:false with an error code and a nonzero exit; never a crash, never a token.
check('oauth status on an unknown service is a clean envelope',
  (r.status === 0 && r.envelope?.ok === true && r.envelope.result?.authorized === false && r.envelope.result?.service === 'not-a-service') ||
  (r.status !== 0 && r.envelope?.ok === false && typeof r.envelope?.error?.code === 'string'),
  `status=${r.status} stdout=${r.stdout.slice(0, 200)}`);
check('oauth status prints nothing secret-shaped', !/(access|refresh)_token"\s*:\s*"[^"]+|Bearer\s+\S+|ya29\.|gho_|ghp_/i.test(r.stdout),
  r.stdout.slice(0, 200));

r = run(['bogus-area']);
check('unknown area exits 2 with USAGE', r.status === 2 && r.envelope?.error?.code === 'USAGE', `status=${r.status}`);

rmSync(dir, { recursive: true, force: true });
if (failures) { console.error(`${failures} smoke check(s) failed`); process.exit(1); }
console.log('smoke: all checks passed');
