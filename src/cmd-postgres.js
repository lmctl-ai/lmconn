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
  { name: 'target_session_attrs', type: 'string', occurs: '?', description: 'any, read-write, read-only, primary, standby, or prefer-standby' },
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
  constructor(cfg) {
    this.cfg = { ...cfg, timeout: Number(cfg.timeout) || 10000 };
    this.hosts = cfg.hosts && cfg.hosts.length ? cfg.hosts : [cfg.host || '127.0.0.1'];
    this.ports = cfg.ports && cfg.ports.length ? cfg.ports : [cfg.port || 5432];
    this.targetSessionAttrs = cfg.targetSessionAttrs || cfg.target_session_attrs || 'any';
    this.socket = null; this.buffer = Buffer.alloc(0); this.waiters = []; this.closed = false;
  }
  async open(host, port) {
    this.socket?.destroy();
    this.socket = null; this.buffer = Buffer.alloc(0); this.waiters = []; this.closed = false;
    const socket = await new Promise((resolve, reject) => { const s = net.createConnection({ host, port }); const timer = setTimeout(() => { s.destroy(); reject(err('TIMEOUT', 'PostgreSQL connection timed out')); }, this.cfg.timeout); s.once('connect', () => { clearTimeout(timer); resolve(s); }); s.once('error', e => { clearTimeout(timer); reject(err('NETWORK', `PostgreSQL connection failed: ${e.message}`)); }); });
    this.socket = socket;
    socket.on('data', c => { if (this.socket !== socket) return; this.buffer = Buffer.concat([this.buffer, c]); this.drain(); });
    socket.on('error', e => { if (this.socket !== socket) return; this.rejectAll(err('NETWORK', `PostgreSQL connection failed: ${e.message}`)); });
    socket.on('close', () => { if (this.socket !== socket) return; this.closed = true; this.rejectAll(err('NETWORK', 'PostgreSQL connection closed')); });
    socket.write(startup({ user: this.cfg.user, database: this.cfg.database, application_name: 'lmconn' }));
    for (;;) { const p = await this.next(); if (p.type === 82) { const code = p.body.readInt32BE(0); if (code === 0) continue; if (code === 10) { await this.sasl(p.body.subarray(4)); continue; } throw err('AUTH_ERROR', `Unsupported PostgreSQL authentication method ${code}`); } if (p.type === 90) return this; if (p.type === 69) throw parseError(p.body); }
  }
  async connect() {
    const ports = this.hosts.map((_, i) => this.ports[i] ?? this.ports[0]);
    let lastError = null;
    let fallback = null;
    for (let i = 0; i < this.hosts.length; i++) {
      const host = this.hosts[i], port = ports[i];
      try {
        await this.open(host, port);
        if (this.targetSessionAttrs === 'any') { this.cfg.host = host; this.cfg.port = port; return this; }
        const attrs = await this.sessionAttributes();
        if (this.targetSessionAttrs === 'prefer-standby') {
          if (String(attrs.in_recovery || '').toLowerCase() === 't') { this.cfg.host = host; this.cfg.port = port; return this; }
          if (fallback === null) fallback = [host, port];
          await this.close();
          continue;
        }
        if (this.matches(attrs)) { this.cfg.host = host; this.cfg.port = port; return this; }
        await this.close();
      } catch (e) {
        lastError = e;
        await this.close().catch(() => {});
      }
    }
    if (this.targetSessionAttrs === 'prefer-standby' && fallback !== null) {
      await this.open(fallback[0], fallback[1]);
      this.cfg.host = fallback[0]; this.cfg.port = fallback[1];
      return this;
    }
    throw lastError || err('NO_SUITABLE_SERVER', `no PostgreSQL host matched target_session_attrs=${this.targetSessionAttrs}`);
  }
  async sessionAttributes() {
    const r = await this.query("SELECT pg_is_in_recovery() AS in_recovery, current_setting('transaction_read_only') AS read_only");
    return r.rows[0] || {};
  }
  matches(attrs) {
    const readOnly = String(attrs.read_only || '').toLowerCase();
    const inRecovery = String(attrs.in_recovery || '').toLowerCase();
    switch (this.targetSessionAttrs) {
      case 'read-write': return readOnly === 'off';
      case 'read-only': return readOnly === 'on';
      case 'primary': return inRecovery === 'f';
      case 'standby': return inRecovery === 't';
      case 'prefer-standby': return inRecovery === 't';
      default: return true;
    }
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
  async close() { const socket = this.socket; this.socket = null; this.closed = true; if (socket && !socket.destroyed) await new Promise(r => { socket.end(r); setTimeout(r, 100); }); }
  // Anything that interrupts a query before ReadyForQuery (timeout, COPY failure, protocol error) leaves
  // unread or still-pending replies on the wire, so the connection must not be reused.
  discard() { this.closed = true; this.socket?.destroy(); this.buffer = Buffer.alloc(0); }
  async query(sql, copySource = null) {
    if (this.closed || !this.socket) throw err('NETWORK', 'PostgreSQL connection is closed');
    try { return await this.exchange(sql, copySource); }
    catch (e) { if (!e.readyForQuery) this.discard(); throw e; }
  }
  async exchange(sql, copySource) {
    this.socket.write(packet(81, Buffer.from(`${sql}\0`))); let columns = []; let rows = []; let command = null, copy = false; const results = []; let failure = null;
    const finish = () => { if (command !== null || columns.length || rows.length) { const mapped = rows.map(r => Object.fromEntries(r.map((v, i) => [columns[i] || String(i), v]))); results.push({ columns, rows: mapped, command, rowCount: rows.length }); } columns = []; rows = []; command = null; };
    for (;;) { const p = await this.next(); if (p.type === 84) { let at = 2; const n = p.body.readInt16BE(0); for (let i = 0; i < n; i++) { const [name, np] = readCString(p.body, at); at = np + 18; columns.push(name); } } else if (p.type === 68) { let at = 2; const row = []; const n = p.body.readInt16BE(0); for (let i = 0; i < n; i++) { const len = p.body.readInt32BE(at); at += 4; if (len < 0) row.push(null); else { row.push(p.body.toString('utf8', at, at + len)); at += len; } } rows.push(row); } else if (p.type === 71) { copy = true; if (!copySource) throw err('POSTGRES_ERROR', 'Server requested COPY data unexpectedly'); await this.sendCopy(copySource); } else if (p.type === 67) { command = p.body.toString().replace(/\0$/, ''); finish(); } else if (p.type === 69) failure = parseError(p.body); else if (p.type === 90) break; }
    // An ErrorResponse is still followed by ReadyForQuery. Throwing before consuming it would leave it
    // in the buffer, and every later query on this connection would read the previous query's reply.
    if (failure) { failure.readyForQuery = true; throw failure; }
    finish(); const last = results.at(-1) || { columns: [], rows: [], command: null, rowCount: 0 }; return { ...last, copy, results };
  }
  writeFrame(type, body) { return new Promise((resolve, reject) => this.socket.write(packet(type, body), e => e ? reject(e) : resolve())); }
  async copyFrom(sql, data) { return this.query(sql, { data }); }
  async begin() { await this.query('BEGIN'); return this; }
  async commit() { await this.query('COMMIT'); return this; }
  async rollback() { await this.query('ROLLBACK'); return this; }
  async transaction(fn) { await this.begin(); try { const result = await fn(this); await this.commit(); return result; } catch (e) { await this.rollback().catch(() => {}); throw e; } }
  async sendCopy(source) {
    if (source && typeof source === 'object' && Object.hasOwn(source, 'data')) {
      const data = Buffer.isBuffer(source.data) ? source.data : Buffer.from(source.data);
      for (let at = 0; at < data.length; at += 64 * 1024) await this.writeFrame(100, data.subarray(at, at + 64 * 1024));
      await this.writeFrame(99, Buffer.alloc(0));
      return;
    }
    await new Promise((resolve, reject) => { const rs = createReadStream(source, { highWaterMark: 64 * 1024 }); rs.on('data', c => { rs.pause(); this.socket.write(packet(100, c), e => { if (e) reject(e); else rs.resume(); }); }); rs.on('error', reject); rs.on('end', () => { this.socket.write(packet(99, Buffer.alloc(0)), resolve); }); });
  }
}

function config(service, args) {
  const pick = (...keys) => keys.map(k => getCred(service, k)).find(v => v !== null && v !== undefined && v !== '');
  const password = pick('password', 'pg_password', 'postgres_password');
  const user = pick('username', 'user', 'pg_user', 'postgres_user');
  if (!password || !user) throw err('MISSING_CREDENTIAL', `PostgreSQL service '${service}' needs username and password`);
  const hostValue = args.host || pick('host', 'pg_host') || '127.0.0.1';
  const portValue = args.port || pick('port', 'pg_port') || 5432;
  const hosts = String(hostValue).split(',').map(v => v.trim()).filter(Boolean);
  let ports = String(portValue).split(',').map(v => Number(v.trim()));
  if (hosts.length === 0) throw err('CONFIG', 'at least one PostgreSQL host is required');
  if (ports.some(v => !Number.isInteger(v) || v < 1 || v > 65535)) throw err('CONFIG', 'PostgreSQL ports must be integers between 1 and 65535');
  if (ports.length === 1 && hosts.length > 1) ports = hosts.map(() => ports[0]);
  if (ports.length !== hosts.length) throw err('CONFIG', 'PostgreSQL host and port lists must have the same length');
  const target = String(args.target_session_attrs || pick('target_session_attrs', 'targetSessionAttrs') || 'any').toLowerCase();
  if (!['any', 'read-write', 'read-only', 'primary', 'standby', 'prefer-standby'].includes(target)) throw err('CONFIG', `unsupported target_session_attrs: ${target}`);
  return { user, password, host: hosts[0], port: ports[0], hosts, ports, targetSessionAttrs: target, database: args.database || pick('database', 'db', 'pg_database') || user, timeout: Number(args.timeout || 10000) };
}

export async function run(args) {
  if (!args.length || args.includes('--help') || args.includes('-h')) { process.stderr.write('Usage: lmconn postgres <ping|query|sql-file|copy> <service> ...\n'); return args.length ? 0 : 2; }
  const sub = args[0], positional = []; const options = {}; for (let i = 1; i < args.length; i++) { const a = args[i]; if (a === '--host' || a === '--port' || a === '--database' || a === '--target-session-attrs' || a === '--timeout') { if (!args[i + 1]) return emitFail('USAGE', `Missing value for ${a}`); options[a.slice(2).replaceAll('-', '_')] = args[++i]; } else if (a.startsWith('--')) return emitFail('USAGE', `Unknown option: ${a}`); else positional.push(a); }
  const service = positional.shift(); if (!service) return emitFail('USAGE', 'Missing credential service handle'); if (sub === 'ping' && positional.length) return emitFail('USAGE', 'postgres ping takes only service'); if ((sub === 'query' || sub === 'sql-file') && positional.length !== 1) return emitFail('USAGE', `postgres ${sub} requires one argument`); if (sub === 'copy' && positional.length !== 2) return emitFail('USAGE', 'postgres copy requires table and CSV file'); if (!['ping', 'query', 'sql-file', 'copy'].includes(sub)) return emitFail('USAGE', `Unknown postgres subcommand: ${sub}`);
  let conn; try { const cfg = config(service, options); conn = new PgConnection(cfg); await conn.connect(); let result; if (sub === 'ping') result = { service, host: cfg.host, port: cfg.port, database: cfg.database, status: 'ok' }; else { const sql = sub === 'query' ? positional[0] : sub === 'sql-file' ? await readFile(positional[0], 'utf8') : copySql(positional[0]); result = await conn.query(sql, sub === 'copy' ? positional[1] : null); } emit(ok(result)); return 0; } catch (e) { return emitFail(e.code || 'POSTGRES_ERROR', e.message); } finally { await conn?.close(); }
}
export { PgConnection, parseError };
