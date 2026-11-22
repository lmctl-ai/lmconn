// Argument router. Each area lives in src/cmd-<area>.js and exports:
//   export async function run(args) -> number (exit code; emit()s its envelope)
//   export const ops = [...]  (cli.schema.v1 operation fragments, optional)
// Missing module = not implemented yet, exit 2 with a clear name.

import { emit, ok, emitFail } from './result.js';
import { AREA_LOADERS } from './schema.js';
import { brokerMode, policy } from './credential-policy.js';
import { SAFE_CODES, isBusy } from './crypto-store.js';
import { openDb } from './creds.js';
// JSON import attribute: works under Node >= 22.5 and gets embedded into
// bun --compile binaries, where a runtime readFileSync of ../package.json fails.
import pkg from '../package.json' with { type: 'json' };

const VERSION = pkg.version || '0.0.0';

const AREAS = new Set(['cred', 'key', 'llm', 'http', 'github', 'oauth', 'valkey', 'postgres', 'ldap', 'saml', 'acp', 'mcp', 'npm']);

const USAGE = [
  'lmconn — connectors for lmscript',
  '',
  'usage:',
  '  lmconn --version',
  '  lmconn --cli-schema --json        print the cli.schema.v1 document',
  '  lmconn cred <set|get|list|delete|oauth-store|store|encrypt-existing> ...',
  '  lmconn key <rotate|backup> ...',
  '  lmconn llm <providers|chat|probe> ...',
  '  lmconn http <request> ...',
  '  lmconn github <...> ...',
  '  lmconn oauth <authorize|device|refresh|status|list> ...',
  '  lmconn valkey <ping|get|set|del|cmd> ...',
  '  lmconn postgres <ping|query|sql-file|copy> ...',
  '  lmconn ldap <ping|bind|whoami|search|get|add|modify|compare|del> ...',
  '  lmconn saml <ping|metadata|sp-metadata|users|user-get|user-add|user-del|authn|assertion|verify> ...',
  '  lmconn acp chat --command CMD --prompt P ...',
  '  lmconn mcp <tools|call|session|resources|read|prompts|prompt> --command CMD ...',
  '  lmconn npm <pack|publish|whoami> ...',
].join('\n');

export async function main(argv) {
  if (argv.includes('--version') || argv.includes('-v')) {
    emit(ok({ name: 'lmconn', version: VERSION }));
    return 0;
  }
  if (argv.includes('--cli-schema')) {
    // lmapi contract: the bare cli.schema.v1 document, not the envelope (lmscript imports it as is).
    const mod = await import('./schema.js');
    process.stdout.write(JSON.stringify(await mod.schemaDocument(), null, 2) + '\n');
    return 0;
  }
  if (argv.includes('--input-json') || argv.includes('--input-file')) {
    // Schema-module call from lmscript: lmconn <op> --input-json '{"op","params"}' -> ordinary argv.
    const mod = await import('./schema.js');
    try {
      argv = await mod.argvFromSchemaCall(argv);
    } catch (err) {
      return emitFail(err.code === 'USAGE' || err.code === 'READONLY' ? err.code : 'USAGE', err.message);
    }
  }
  const area = argv[0];
  if (!area || argv.includes('--help') || argv.includes('-h')) {
    process.stderr.write(USAGE + '\n');
    return area ? 0 : 2;
  }
  if (!AREAS.has(area)) {
    return emitFail('USAGE', `unknown area: ${area}`, { areas: [...AREAS] });
  }
  try {
    // Protected handles are only usable by the origin-checking, receipt-only HTTP adapter.
    // Generic provider/GitHub adapters retain their legacy result contracts, so may not consume them.
    if (brokerMode() && !['cred', 'key', 'http', 'oauth', 'npm'].includes(area)) return emitFail('CREDENTIAL_POLICY', 'Broker mode exposes only credential and bound HTTP operations');
    const protectedHandle = service => typeof service === 'string' && policy(service)?.noReveal;
    if (area === 'github' && protectedHandle('github')) return emitFail('CREDENTIAL_POLICY', 'Protected handles require the bound HTTP adapter');
    if (area === 'llm' && argv[1] === 'chat' && protectedHandle(argv[2])) return emitFail('CREDENTIAL_POLICY', 'Protected handles require the bound HTTP adapter');
    if (area === 'llm' && argv[1] === 'probe') {
      const names = argv.length > 2 ? argv.slice(2) : openDb().prepare('SELECT service FROM credential_policy').all().map(row => row.service);
      if (names.some(protectedHandle)) return emitFail('CREDENTIAL_POLICY', 'Protected handles require the bound HTTP adapter');
    }
    const mod = await AREA_LOADERS[area]();
    return await mod.run(argv.slice(1));
  } catch (err) {
    if (SAFE_CODES.includes(err.code)) return emitFail(err.code, err.message);
    if (isBusy(err)) return emitFail('STORE_BUSY', 'Credential store is busy; retry');
    if (err?.code === 'ERR_MODULE_NOT_FOUND') {
      return emitFail('NOT_IMPLEMENTED', `area not implemented yet: ${area}`);
    }
    throw err;
  }
}
