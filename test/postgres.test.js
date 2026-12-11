import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PgConnection, parseError, copySql } from '../src/cmd-postgres.js';

const temp = mkdtempSync(join(tmpdir(), 'lmconn-pg-test-'));
after(() => rmSync(temp, { recursive: true, force: true }));
const i32 = n => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
const pkt = (type, body = Buffer.alloc(0)) => Buffer.concat([Buffer.from([type]), i32(body.length + 4), body]);
const auth = () => pkt(82, i32(0));
const ready = () => pkt(90, Buffer.from('I'));
const command = s => pkt(67, Buffer.from(`${s}\0`));
const rowDesc = names => { const n = Buffer.alloc(2); n.writeUInt16BE(names.length); return pkt(84, Buffer.concat([n, ...names.map(x => Buffer.concat([Buffer.from(`${x}\0`), Buffer.alloc(18)]))])); };
const row = vals => { const n = Buffer.alloc(2); n.writeUInt16BE(vals.length); return pkt(68, Buffer.concat([n, ...vals.map(v => v === null ? i32(-1) : Buffer.concat([i32(Buffer.byteLength(v)), Buffer.from(v)]))])); };
async function peer(on) { const s = net.createServer(on); await new Promise(r => s.listen(0, '127.0.0.1', r)); return { s, port: s.address().port, close: () => new Promise(r => s.close(r)) }; }
const cfg = (port, timeout = 500) => ({ host: '127.0.0.1', port, user: 'alice', password: 'pw', database: 'testdb', timeout });

test('fragmented query frames preserve exact numerics and SQL NULL', async () => {
  let first = true; const p = await peer(socket => socket.on('data', chunk => {
    if (first) { first = false; const x = Buffer.concat([auth(), ready()]); socket.write(x.subarray(0, 3)); setImmediate(() => socket.write(x.subarray(3))); }
    else { const x = Buffer.concat([rowDesc(['bigint_value', 'nullable']), row(['9223372036854775807', null]), command('SELECT 1'), ready()]); socket.write(x.subarray(0, 7)); setImmediate(() => socket.write(x.subarray(7))); }
  }));
  const c = new PgConnection(cfg(p.port));
  try { await c.connect(); const r = await c.query('SELECT 1'); assert.equal(r.rows[0].bigint_value, '9223372036854775807'); assert.equal(typeof r.rows[0].bigint_value, 'string'); assert.equal(r.rows[0].nullable, null); }
  finally { await c.close(); await p.close(); }
});

test('multiple resultsets remain separate', async () => {
  let first = true; const p = await peer(socket => socket.on('data', () => { if (first) { first = false; socket.write(Buffer.concat([auth(), ready()])); } else socket.write(Buffer.concat([rowDesc(['a']), row(['one']), command('SELECT 1'), rowDesc(['b']), row(['two']), command('SELECT 2'), ready()])); }));
  const c = new PgConnection(cfg(p.port));
  try { await c.connect(); const r = await c.query('SELECT 1; SELECT 2'); assert.equal(r.results.length, 2); assert.deepEqual(r.results.map(x => x.rows[0]), [{ a: 'one' }, { b: 'two' }]); }
  finally { await c.close(); await p.close(); }
});

test('SCRAM validates server proof and rejects a bad proof', async t => {
  for (const bad of [false, true]) await t.test(bad ? 'bad proof' : 'valid proof', async () => {
    let phase = 0, firstBare, challenge; const salt = Buffer.from('salt'), iterations = 4096;
    const p = await peer(socket => socket.on('data', chunk => {
      if (phase++ === 0) return socket.write(pkt(82, Buffer.concat([i32(10), Buffer.from('SCRAM-SHA-256\0\0')])));
      if (phase === 2) { const mechEnd = chunk.indexOf(0, 5); const n = chunk.readInt32BE(mechEnd + 1); firstBare = chunk.subarray(mechEnd + 5, mechEnd + 5 + n).toString().slice(3); const nonce = firstBare.match(/,r=([^,]+)/)[1]; challenge = `r=${nonce}server,s=${salt.toString('base64')},i=${iterations}`; return socket.write(pkt(82, Buffer.concat([i32(11), Buffer.from(`${challenge}\0`)]))); }
      const final = chunk.subarray(9).toString().replace(/\0$/, ''), a = Object.fromEntries(final.split(',').map(x => [x[0], x.slice(2)])); const noProof = `c=biws,r=${a.r}`; const msg = `${firstBare},${challenge},${noProof}`; const salted = crypto.pbkdf2Sync('pw', salt, iterations, 32, 'sha256'); const key = crypto.createHmac('sha256', salted).update('Server Key').digest(); const proof = crypto.createHmac('sha256', key).update(msg).digest('base64'); socket.write(pkt(82, Buffer.concat([i32(12), Buffer.from(`v=${bad ? 'bad' : proof}\0`)]))); if (!bad) socket.write(ready());
    }));
    const c = new PgConnection(cfg(p.port));
    try { if (bad) await assert.rejects(() => c.connect(), e => e.code === 'AUTH_ERROR'); else await c.connect(); } finally { await c.close(); await p.close(); }
  });
});

test('malformed packet length raises PROTOCOL_ERROR', async () => {
  const p = await peer(socket => socket.on('data', () => socket.write(Buffer.concat([auth(), ready(), Buffer.from([84, 0, 0, 0, 3])])))); const c = new PgConnection(cfg(p.port));
  try { await c.connect(); await assert.rejects(() => c.next(), e => e.code === 'PROTOCOL_ERROR'); } finally { await c.close(); await p.close(); }
});

test('stalled query times out and closed socket rejects next waiter', async () => {
  let sock; const p = await peer(socket => { sock = socket; socket.on('data', x => { if (x[0] !== 81) socket.write(Buffer.concat([auth(), ready()])); }); }); const c = new PgConnection(cfg(p.port, 40));
  try { await c.connect(); await assert.rejects(() => c.query('SELECT slow'), e => e.code === 'TIMEOUT'); sock.destroy(); await assert.rejects(() => c.next(200), e => e.code === 'NETWORK'); assert.equal(c.closed, true); } finally { await c.close(); await p.close(); }
});

test('COPY sends CSV stream frames and exact NULL SQL', async () => {
  const file = join(temp, 'rows.csv'); writeFileSync(file, '1,\\N\n2,"x"\n'); let phase = 0; const chunks = [];
  const p = await peer(socket => socket.on('data', x => { if (phase++ === 0) return socket.write(Buffer.concat([auth(), ready()])); if (x[0] === 81) socket.write(pkt(71, Buffer.alloc(12))); else if (x[0] === 100) chunks.push(x.subarray(5).toString()); else if (x[0] === 99) socket.write(Buffer.concat([command('COPY 2'), ready()])); })); const c = new PgConnection(cfg(p.port));
  try { await c.connect(); const r = await c.query(copySql('events'), file); assert.equal(r.copy, true); assert.equal(chunks.join(''), '1,\\N\n2,"x"\n'); assert.equal(copySql('events'), "COPY events FROM STDIN WITH (FORMAT csv, NULL '\\N')"); } finally { await c.close(); await p.close(); }
});

test('error decoding is safe', () => { const e = parseError(Buffer.from('SERROR\0Mpermission denied\0Ddetail\0\0')); assert.equal(e.code, 'POSTGRES_ERROR'); assert.equal(e.message, 'permission denied'); assert.ok(!e.message.includes('password')); });

function attrsPeer(inRecovery, readOnly) {
  let phase = 0;
  return peer(socket => socket.on('data', () => {
    if (phase++ === 0) return socket.write(Buffer.concat([auth(), ready()]));
    if (phase === 2) return socket.write(Buffer.concat([rowDesc(['in_recovery', 'read_only']), row([inRecovery, readOnly]), command('SELECT 1'), ready()]));
    socket.write(Buffer.concat([command('CREATE TABLE'), ready()]));
  }));
}

test('target_session_attrs=read-write skips a read-only host and writes to the primary', async () => {
  const ro = await attrsPeer('t', 'on');
  const rw = await attrsPeer('f', 'off');
  const c = new PgConnection({ ...cfg(rw.port), hosts: ['127.0.0.1', '127.0.0.1'], ports: [ro.port, rw.port], targetSessionAttrs: 'read-write' });
  try {
    await c.connect();
    assert.equal(c.cfg.port, rw.port);
    const result = await c.query('CREATE TABLE probe (x int)');
    assert.equal(result.command, 'CREATE TABLE');
  } finally { await c.close(); await ro.close(); await rw.close(); }
});

test('target_session_attrs=prefer-standby prefers a standby over a primary', async () => {
  const rw = await attrsPeer('f', 'off');
  const standby = await attrsPeer('t', 'on');
  const c = new PgConnection({ ...cfg(rw.port), hosts: ['127.0.0.1', '127.0.0.1'], ports: [rw.port, standby.port], targetSessionAttrs: 'prefer-standby' });
  try {
    await c.connect();
    assert.equal(c.cfg.port, standby.port);
  } finally { await c.close(); await rw.close(); await standby.close(); }
});

test('target_session_attrs=read-write fails rather than silently using a replica', async () => {
  const ro = await attrsPeer('t', 'on');
  const c = new PgConnection({ ...cfg(ro.port), hosts: ['127.0.0.1'], ports: [ro.port], targetSessionAttrs: 'read-write' });
  try {
    await assert.rejects(() => c.connect(), e => e.code === 'NO_SUITABLE_SERVER');
  } finally { await c.close(); await ro.close(); }
});

test('multi-host connect falls through an unreachable first host', async () => {
  const rw = await attrsPeer('f', 'off');
  const dead = net.createServer();
  await new Promise(r => dead.listen(0, '127.0.0.1', r));
  const deadPort = dead.address().port;
  await new Promise(r => dead.close(r));
  const c = new PgConnection({ ...cfg(rw.port), hosts: ['127.0.0.1', '127.0.0.1'], ports: [deadPort, rw.port] });
  try { await c.connect(); assert.equal(c.cfg.port, rw.port); } finally { await c.close(); await rw.close(); }
});

test('copyFrom streams CSV from memory without a temporary file', async () => {
  let phase = 0; const chunks = [];
  // TCP may coalesce Query/CopyData/CopyDone into one chunk (seen on macOS/Windows runners), so split frames.
  let buf = Buffer.alloc(0);
  const p = await peer(socket => socket.on('data', data => {
    if (phase++ === 0) return socket.write(Buffer.concat([auth(), ready()]));
    buf = Buffer.concat([buf, data]);
    while (buf.length >= 5 && buf.length >= 1 + buf.readInt32BE(1)) {
      const len = 1 + buf.readInt32BE(1), x = buf.subarray(0, len); buf = buf.subarray(len);
      if (x[0] === 81) socket.write(pkt(71, Buffer.alloc(12)));
      else if (x[0] === 100) chunks.push(x.subarray(5));
      else if (x[0] === 99) socket.write(Buffer.concat([command('COPY 2'), ready()]));
    }
  }));
  const c = new PgConnection(cfg(p.port));
  try {
    await c.connect();
    const r = await c.copyFrom(copySql('events'), Buffer.from('1,\\N\n2,"x"\n'));
    assert.equal(r.copy, true);
    assert.equal(Buffer.concat(chunks).toString(), '1,\\N\n2,"x"\n');
  } finally { await c.close(); await p.close(); }
});

test('transaction commits and rolls back on failure', async () => {
  const run = async fail => {
    const seen = []; let phase = 0;
    const p = await peer(socket => socket.on('data', x => {
      if (phase++ === 0) return socket.write(Buffer.concat([auth(), ready()]));
      const sql = x.subarray(5).toString().replace(/\0$/, ''); seen.push(sql);
      socket.write(Buffer.concat([command(sql.split(' ')[0]), ready()]));
    }));
    const c = new PgConnection(cfg(p.port));
    try {
      await c.connect();
      const work = async conn => { await conn.query('INSERT INTO events VALUES (1)'); if (fail) throw new Error('boom'); };
      if (fail) await assert.rejects(() => c.transaction(work), /boom/);
      else await c.transaction(work);
      return seen;
    } finally { await c.close(); await p.close(); }
  };
  assert.deepEqual(await run(false), ['BEGIN', 'INSERT INTO events VALUES (1)', 'COMMIT']);
  assert.deepEqual(await run(true), ['BEGIN', 'INSERT INTO events VALUES (1)', 'ROLLBACK']);
});

test('direct API applies a default timeout when none is supplied', async () => {
  let phase = 0;
  const p = await peer(socket => socket.on('data', () => {
    if (phase++ === 0) return socket.write(Buffer.concat([auth(), ready()]));
    socket.write(Buffer.concat([rowDesc(['n']), row(['1']), command('SELECT 1'), ready()]));
  }));
  const c = new PgConnection({ host: '127.0.0.1', port: p.port, user: 'alice', password: 'pw', database: 'testdb' });
  try { await c.connect(); const r = await c.query('SELECT 1'); assert.equal(r.rows[0].n, '1'); }
  finally { await c.close(); await p.close(); }
});

test('a failed query consumes ReadyForQuery so the next query reads its own reply', async () => {
  let n = 0; const p = await peer(socket => socket.on('data', () => {
    n++;
    if (n === 1) socket.write(Buffer.concat([auth(), ready()]));
    else if (n === 2) socket.write(Buffer.concat([pkt(69, Buffer.from('SERROR\0Mboom\0\0')), ready()]));
    else socket.write(Buffer.concat([rowDesc(['a']), row([String(n)]), command('SELECT 1'), ready()]));
  }));
  const c = new PgConnection(cfg(p.port));
  try {
    await c.connect();
    await assert.rejects(() => c.query('SELECT broken'), e => e.message === 'boom');
    assert.deepEqual((await c.query('SELECT 3')).rows, [{ a: '3' }]);
    assert.deepEqual((await c.query('SELECT 4')).rows, [{ a: '4' }]);
  } finally { await c.close(); await p.close(); }
});

test('a timed-out query discards the connection instead of serving its late reply', async () => {
  let n = 0; const p = await peer(socket => socket.on('data', () => {
    if (n++ === 0) socket.write(Buffer.concat([auth(), ready()]));
    else setTimeout(() => socket.writable && socket.write(Buffer.concat([rowDesc(['a']), row(['late']), command('SELECT 1'), ready()])), 80);
  }));
  const c = new PgConnection(cfg(p.port, 30));
  try {
    await c.connect();
    await assert.rejects(() => c.query('SELECT slow'), e => e.code === 'TIMEOUT');
    await new Promise(r => setTimeout(r, 120));
    await assert.rejects(() => c.query('SELECT next'), e => e.code === 'NETWORK');
  } finally { await c.close(); await p.close(); }
});

test('an unexpected COPY request discards the connection', async () => {
  let n = 0; const p = await peer(socket => socket.on('data', () => { socket.write(n++ === 0 ? Buffer.concat([auth(), ready()]) : pkt(71, Buffer.alloc(12))); }));
  const c = new PgConnection(cfg(p.port));
  try {
    await c.connect();
    await assert.rejects(() => c.query('COPY t FROM STDIN'), e => e.code === 'POSTGRES_ERROR');
    assert.equal(c.closed, true);
  } finally { await c.close(); await p.close(); }
});
