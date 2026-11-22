// Native PostgreSQL protocol connector. No npm dependencies.
import net from 'node:net';
import crypto from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { emit, ok, emitFail } from './result.js';
import { getCred } from './creds.js';

export const ops = [
  { name: 'postgres ping', access: 'read', description: 'Check a PostgreSQL connection', params: baseParams() },
  { name: 'postgres query', access: 'write', description: 'Execute SQL and return rows', params: [...baseParams(), { name: 'sql', type: 'string', occurs: '1', positional: true, description: 'SQL statement' }] },
  { name: 'postgres sql-file', access: 'write', description: 'Execute SQL from a file', params: [...baseParams(), { name: 'file', type: 'string', occurs: '1', positional: true, description: 'SQL file path' }] },
  { name: 'postgres copy', access: 'write', description: 'COPY FROM STDIN CSV file', params: [...baseParams(), { name: 'table', type: 'string', occurs: '1', positional: true, description: 'Destination table or COPY target' }, { name: 'file', type: 'string', occurs: '1', positional: true, description: 'CSV file path' }] },
];
function baseParams() { return [
  { name: 'service', type: 'string', occurs: '1', positional: true, description: 'Credential-store service handle' },
  { name: 'host', type: 'string', occurs: '?', description: 'PostgreSQL host override' },
  { name: 'port', type: 'number', occurs: '?', description: 'PostgreSQL port override' },
  { name: 'database', type: 'string', occurs: '?', description: 'Database override' },
  { name: 'timeout', type: 'number', occurs: '?', default: 10000, description: 'Timeout in milliseconds' },
]; }

const err = (code, message) => Object.assign(new Error(message), { code });
const MAX_PACKET = 64 * 1024 * 1024;
export const copySql = table => `COPY ${table} FROM STDIN WITH (FORMAT csv, NULL '\\N')`;
const i32 = n => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
function packet(type, body) { return Buffer.concat([Buffer.from([type]), i32(body.length + 4), body]); }
function startup(params) {
  const fields = []; for (const [k, v] of Object.entries(params)) fields.push(Buffer.from(`${k}\0${v}\0`));
  const body = Buffer.concat([Buffer.from([0, 3, 0, 0]), ...fields, Buffer.from([0])]);
  return Buffer.concat([i32(body.length + 4), body]);
}
function readCString(buf, at) { const end = buf.indexOf(0, at); return [buf.toString('utf8', at, end < 0 ? buf.length : end), end < 0 ? buf.length : end + 1]; }
function parseError(body) { let p = 0, fields = {}; while (p < body.length && body[p]) { const k = String.fromCharCode(body[p++]); const [v, n] = readCString(body, p); fields[k] = v; p = n; } return err('POSTGRES_ERROR', fields.M || fields.S || 'PostgreSQL error'); }

class PgConnection {
  constructor(cfg) { this.cfg = cfg; this.socket = null; this.buffer = Buffer.alloc(0); this.waiters = []; this.closed = false; }
  async connect() {
    this.socket = await new Promise((resolve, reject) => { const s = net.createConnection({ host: this.cfg.host, port: this.cfg.port }); const timer = setTimeout(() => { s.destroy(); reject(err('TIMEOUT', 'PostgreSQL connection timed out')); }, this.cfg.timeout); s.once('connect', () => { clearTimeout(timer); resolve(s); }); s.once('error', e => { clearTimeout(timer); reject(err('NETWORK', `PostgreSQL connection failed: ${e.message}`)); }); });
    this.socket.on('data', c => { this.buffer = Buffer.concat([this.buffer, c]); this.drain(); });
    this.socket.on('error', e => this.rejectAll(err('NETWORK', `PostgreSQL connection failed: ${e.message}`)));
    this.socket.on('close', () => { this.closed = true; this.rejectAll(err('NETWORK', 'PostgreSQL connection closed')); });
    this.socket.write(startup({ user: this.cfg.user, database: this.cfg.database, application_name: 'lmconn' }));
    for (;;) { const p = await this.next(); if (p.type === 82) { const code = p.body.readInt32BE(0); if (code === 0) continue; if (code === 10) { await this.sasl(p.body.subarray(4)); continue; } throw err('AUTH_ERROR', `Unsupported PostgreSQL authentication method ${code}`); } if (p.type === 90) return this; if (p.type === 69) throw parseError(p.body); }
  }
  async sasl(mechs) {
    const list = mechs.toString().split('\0').filter(Boolean); if (!list.includes('SCRAM-SHA-256')) throw err('AUTH_ERROR', 'PostgreSQL server does not offer SCRAM-SHA-256');
    const nonce = crypto.randomBytes(18).toString('base64'); const user = this.cfg.user.replace(/=/g, '=3D').replace(/,/g, '=2C'); const firstBare = `n=${user},r=${nonce}`; const clientFirst = `n,,${firstBare}`;
    this.socket.write(packet(112, Buffer.concat([Buffer.from('SCRAM-SHA-256\0'), i32(Buffer.byteLength(clientFirst)), Buffer.from(clientFirst)])));
    let p = await this.next(); if (p.type === 69) throw parseError(p.body); if (p.type !== 82 || p.body.readInt32BE(0) !== 11) throw err('AUTH_ERROR', 'Invalid SCRAM challenge');
    const challenge = p.body.subarray(4).toString().replace(/\0$/, ''); const attrs = Object.fromEntries(challenge.split(',').map(x => [x[0], x.slice(2)])); const iterations = Number(attrs.i); if (!attrs.r || !attrs.r.startsWith(nonce) || !attrs.s || !Number.isInteger(iterations) || iterations < 1 || iterations > 1_000_000) throw err('AUTH_ERROR', 'Invalid SCRAM challenge');
    const salt = Buffer.from(attrs.s, 'base64'); const salted = crypto.pbkdf2Sync(Buffer.from(this.cfg.password), salt, iterations, 32, 'sha256'); const clientKey = crypto.createHmac('sha256', salted).update('Client Key').digest(); const storedKey = crypto.createHash('sha256').update(clientKey).digest(); const finalNoProof = `c=biws,r=${attrs.r}`; const authMessage = `${firstBare},${challenge},${finalNoProof}`; const signature = crypto.createHmac('sha256', storedKey).update(authMessage).digest(); const proof = Buffer.from(clientKey.map((v, i) => v ^ signature[i])).toString('base64');
    this.socket.write(packet(112, Buffer.from(`${finalNoProof},p=${proof}`))); p = await this.next(); if (p.type === 69) throw parseError(p.body); if (p.type !== 82 || p.body.readInt32BE(0) !== 12) throw err('AUTH_ERROR', 'SCRAM authentication failed'); const final = p.body.subarray(4).toString().replace(/\0$/, ''); const finalAttrs = Object.fromEntries(final.split(',').map(x => [x[0], x.slice(2)])); if (finalAttrs.e || !finalAttrs.v) throw err('AUTH_ERROR', 'SCRAM server rejected authentication'); const serverKey = crypto.createHmac('sha256', salted).update('Server Key').digest(); const expected = crypto.createHmac('sha256', serverKey).update(authMessage).digest('base64'); if (finalAttrs.v !== expected) throw err('AUTH_ERROR', 'SCRAM server signature mismatch');
  }
  next(timeout = this.cfg.timeout) { return new Promise((resolve, reject) => { const timer = setTimeout(() => { const i = this.waiters.findIndex(w => w.resolve === wrapped); if (i >= 0) this.waiters.splice(i, 1); reject(err('TIMEOUT', 'PostgreSQL operation timed out')); }, timeout); const wrapped = p => { clearTimeout(timer); resolve(p); }; this.waiters.push({ resolve: wrapped, reject }); this.drain(); }); }
  drain() { while (this.waiters.length && this.buffer.length >= 5) { const len = this.buffer.readInt32BE(1); if (len < 4 || len > MAX_PACKET) { this.rejectAll(err('PROTOCOL_ERROR', 'PostgreSQL packet length is invalid')); return; } if (this.buffer.length < len + 1) return; const p = { type: this.buffer[0], body: this.buffer.subarray(5, len + 1) }; this.buffer = this.buffer.subarray(len + 1); this.waiters.shift().resolve(p); } }
  rejectAll(e) { while (this.waiters.length) this.waiters.shift().reject(e); }
  async close() { if (this.socket && !this.closed) await new Promise(r => { this.socket.end(r); setTimeout(r, 100); }); }
  async query(sql, copyFile = null) {
    this.socket.write(packet(81, Buffer.from(`${sql}\0`))); let columns = []; let rows = []; let command = null, copy = false; const results = [];
    const finish = () => { if (command !== null || columns.length || rows.length) { const mapped = rows.map(r => Object.fromEntries(r.map((v, i) => [columns[i] || String(i), v]))); results.push({ columns, rows: mapped, command, rowCount: rows.length }); } columns = []; rows = []; command = null; };
    for (;;) { const p = await this.next(); if (p.type === 84) { let at = 2; const n = p.body.readInt16BE(0); for (let i = 0; i < n; i++) { const [name, np] = readCString(p.body, at); at = np + 18; columns.push(name); } } else if (p.type === 68) { let at = 2; const row = []; const n = p.body.readInt16BE(0); for (let i = 0; i < n; i++) { const len = p.body.readInt32BE(at); at += 4; if (len < 0) row.push(null); else { row.push(p.body.toString('utf8', at, at + len)); at += len; } } rows.push(row); } else if (p.type === 71) { copy = true; if (!copyFile) throw err('POSTGRES_ERROR', 'Server requested COPY data unexpectedly'); await this.sendCopy(copyFile); } else if (p.type === 67) { command = p.body.toString().replace(/\0$/, ''); finish(); } else if (p.type === 69) throw parseError(p.body); else if (p.type === 90) break; }
    finish(); const last = results.at(-1) || { columns: [], rows: [], command: null, rowCount: 0 }; return { ...last, copy, results };
  }
  async sendCopy(file) { await new Promise((resolve, reject) => { const rs = createReadStream(file, { highWaterMark: 64 * 1024 }); rs.on('data', c => { rs.pause(); this.socket.write(packet(100, c), e => { if (e) reject(e); else rs.resume(); }); }); rs.on('error', reject); rs.on('end', () => { this.socket.write(packet(99, Buffer.alloc(0)), resolve); }); }); }
}

function config(service, args) { const pick = (...keys) => keys.map(k => getCred(service, k)).find(v => v !== null && v !== undefined && v !== ''); const password = pick('password', 'pg_password', 'postgres_password'); const user = pick('username', 'user', 'pg_user', 'postgres_user'); if (!password || !user) throw err('MISSING_CREDENTIAL', `PostgreSQL service '${service}' needs username and password`); return { user, password, host: args.host || pick('host', 'pg_host') || '127.0.0.1', port: Number(args.port || pick('port', 'pg_port') || 5432), database: args.database || pick('database', 'db', 'pg_database') || user, timeout: Number(args.timeout || 10000) }; }
export async function run(args) {
  if (!args.length || args.includes('--help') || args.includes('-h')) { process.stderr.write('Usage: lmconn postgres <ping|query|sql-file|copy> <service> ...\n'); return args.length ? 0 : 2; }
  const sub = args[0], positional = []; const options = {}; for (let i = 1; i < args.length; i++) { const a = args[i]; if (a === '--host' || a === '--port' || a === '--database' || a === '--timeout') { if (!args[i + 1]) return emitFail('USAGE', `Missing value for ${a}`); options[a.slice(2)] = args[++i]; } else if (a.startsWith('--')) return emitFail('USAGE', `Unknown option: ${a}`); else positional.push(a); }
  const service = positional.shift(); if (!service) return emitFail('USAGE', 'Missing credential service handle'); if (sub === 'ping' && positional.length) return emitFail('USAGE', 'postgres ping takes only service'); if ((sub === 'query' || sub === 'sql-file') && positional.length !== 1) return emitFail('USAGE', `postgres ${sub} requires one argument`); if (sub === 'copy' && positional.length !== 2) return emitFail('USAGE', 'postgres copy requires table and CSV file'); if (!['ping', 'query', 'sql-file', 'copy'].includes(sub)) return emitFail('USAGE', `Unknown postgres subcommand: ${sub}`);
  let conn; try { const cfg = config(service, options); conn = new PgConnection(cfg); await conn.connect(); let result; if (sub === 'ping') result = { service, host: cfg.host, port: cfg.port, database: cfg.database, status: 'ok' }; else { const sql = sub === 'query' ? positional[0] : sub === 'sql-file' ? await readFile(positional[0], 'utf8') : copySql(positional[0]); result = await conn.query(sql, sub === 'copy' ? positional[1] : null); } emit(ok(result)); return 0; } catch (e) { return emitFail(e.code || 'POSTGRES_ERROR', e.message); } finally { await conn?.close(); }
}
export { PgConnection, parseError };
