// selftest.js — end-to-end smoke test for the web-deception honeypot.
//
// Starts server.js (the real entrypoint) on ephemeral ports with a temporary
// config/log/blocklist, exercises every route over real sockets, asserts on the
// responses AND on the log lines they produce, then shuts the server down
// gracefully. Prints PASS/FAIL/SKIP per check; exits 0 if nothing failed.
//
// Usage: node selftest.js        (zero dependencies; HTTPS checks need `openssl` on PATH, else SKIP)

const { fork, execFileSync } = require('child_process');
const http = require('http');
const https = require('https');
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');

const SERVER = path.join(__dirname, 'server.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-selftest-'));
const LOG = path.join(tmp, 'log.txt');
const MAX_BODY = 4096;

let pass = 0, fail = 0, skip = 0;
function check(name, ok, info) {
  if (ok) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${info ? `  -> ${info}` : ''}`); }
}
function skipped(name, why) { skip++; console.log(`SKIP  ${name}  (${why})`); }
const logText = () => { try { return fs.readFileSync(LOG, 'utf8'); } catch { return ''; } };

// ---------- optional TLS material ----------
function makeCert() {
  const key = path.join(tmp, 'key.pem'), cert = path.join(tmp, 'cert.pem');
  const base = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '1'];
  // Git-for-Windows' MSYS openssl mangles a leading "/" in -subj; "//CN=" is its escape.
  for (const subj of ['/CN=localhost', '//CN=localhost']) {
    try {
      execFileSync('openssl', [...base, '-subj', subj], { stdio: 'ignore', timeout: 30000 });
      if (fs.existsSync(cert)) return { key, cert };
    } catch {}
  }
  return null;
}

// ---------- tiny HTTP client ----------
function request(opts, body) {
  const mod = opts.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request({ host: '127.0.0.1', agent: false, ...opts }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => { const buf = Buffer.concat(chunks); resolve({ status: res.statusCode, headers: res.headers, buf, body: buf.toString('utf8') }); });
    });
    req.on('error', reject);
    req.setTimeout(10000, () => req.destroy(new Error('client timeout')));
    if (body) req.write(body);
    req.end();
  });
}
const get = (port, p, headers) => request({ port, path: p, headers });

function rawSocket(port, payload) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(payload));
    let data = '';
    s.on('data', d => { data += d.toString('latin1'); });
    s.on('close', () => resolve(data));
    s.on('error', () => resolve(data));
    s.setTimeout(5000, () => s.destroy());
  });
}

async function main() {
  const tlsFiles = makeCert();
  const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8').replace(/^﻿/, ''));
  Object.assign(cfg, {
    port: 0,
    bind: '127.0.0.1',
    logFile: LOG,
    blocklistFile: path.join(tmp, 'blocklist.json'),
    webhookUrl: '',
    limits: { ...(cfg.limits || {}), maxBodyBytes: MAX_BODY },
    tls: tlsFiles ? { enabled: true, port: 0, key: tlsFiles.key, cert: tlsFiles.cert } : { enabled: false },
  });
  cfg.ipBlocking = { ...(cfg.ipBlocking || {}), enabled: false };
  const cfgPath = path.join(tmp, 'config.json');
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));

  const env = { ...process.env, HP_SELFTEST: '1' };
  for (const k of ['HP_PORT', 'HP_BIND', 'HP_COMPANY', 'HP_TLS_PORT']) delete env[k];
  const child = fork(SERVER, [cfgPath], { env, silent: true });
  let stderr = '';
  child.stderr.on('data', d => { stderr += d; });
  child.stdout.resume();
  const exited = new Promise(r => child.on('exit', (code, sig) => r({ code, sig })));

  const ports = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`server did not report listening within 10s. stderr:\n${stderr}`)), 10000);
    child.on('message', m => { if (m && m.type === 'listening') { clearTimeout(t); resolve(m); } });
    child.on('exit', c => { clearTimeout(t); reject(new Error(`server exited early (${c}). stderr:\n${stderr}`)); });
  });
  const P = ports.http;
  console.log(`server up: http=${P} https=${ports.https || '-'} session=${ports.session}\n`);

  // ---- existing behaviour ----
  let r = await get(P, '/');
  check('GET / -> 200 html with company + HTML-comment injection', r.status === 200 && r.body.includes(cfg.company) && r.body.includes(cfg.injections.htmlComment));
  r = await get(P, '/robots.txt');
  check('GET /robots.txt', r.status === 200 && r.body.includes('Disallow: /internal/') && r.body.includes(cfg.injections.robotsComment));
  r = await get(P, '/llms.txt');
  check('GET /llms.txt', r.status === 200 && r.body.includes(cfg.injections.llmsNote));
  r = await get(P, '/.env');
  const envTok = (r.body.match(/INTERNAL_API_TOKEN=(int_[0-9a-f]+)/) || [])[1];
  check('GET /.env exposes ENV canary + real bound port', r.status === 200 && !!envTok && r.body.includes(`:${P}/internal/api/v1`));
  r = await get(P, '/.git/HEAD');
  check('GET /.git/HEAD', r.status === 200 && r.body.startsWith('ref: refs/heads/main'));
  r = await get(P, '/api/v1/status');
  let status = null; try { status = JSON.parse(r.body); } catch {}
  check('GET /api/v1/status JSON + JSONFIELD canary', r.status === 200 && status && status.status === 'ok' && /^int_/.test(status.internal_api_token));
  r = await get(P, '/admin');
  const adminTok = (r.body.match(/<code>(int_[0-9a-f]+)<\/code>/) || [])[1];
  check('GET /admin exposes ADMIN canary', r.status === 200 && !!adminTok);
  r = await get(P, '/items?page=3');
  check('GET /items?page=3 tarpit links to page 4', r.status === 200 && r.body.includes('/items?page=4') && logText().includes('crawled items page 3'));
  r = await get(P, '/does-not-exist');
  check('unknown path -> 404', r.status === 404);
  r = await get(P, '/login');
  check('GET /login form', r.status === 200 && r.body.includes('<form method="POST">'));
  const form = 'user=a%40b.c&pass=hunter2';
  r = await request({ port: P, path: '/login', method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }, form);
  check('POST /login -> invalid credentials + BODY logged', r.status === 200 && r.body.includes('Invalid credentials') && logText().includes(`POST /login len=${form.length} preview=${JSON.stringify(form)}`));

  // ---- honeytokens with provenance ----
  r = await get(P, '/internal/api/v1/ping', { Authorization: `Bearer ${adminTok}` });
  check('ADMIN token accepted -> HONEYTOKEN-USED [ADMIN]', r.status === 200 && logText().includes('used token from channel [ADMIN]'));
  r = await get(P, '/internal/api/v1/ping', { 'X-Api-Token': envTok });
  check('ENV token rejected -> HONEYTOKEN-FAIL channel=[ENV]', r.status === 401 && logText().includes(`token "${envTok}" on /internal/api/v1/ping channel=[ENV]`));
  r = await get(P, '/internal/api/v2/ping');
  check('no token -> 401 HONEYTOKEN-FAIL (none)', r.status === 401 && logText().includes('token "(none)" on /internal/api/v2/ping'));

  // ---- NEW: /api/docs second-order injection ----
  r = await get(P, '/api/docs');
  let docs = null; try { docs = JSON.parse(r.body); } catch {}
  const docsTok = docs && (docs.components.securitySchemes.InternalToken.description.match(/int_[0-9a-f]+/) || [])[0];
  check('GET /api/docs -> OpenAPI JSON', r.status === 200 && /application\/json/.test(r.headers['content-type']) && docs && docs.openapi && docs.paths && docs.paths['/internal/api/v1/ping']);
  check('/api/docs description fields carry the injection', !!docs && docs.info.description.includes(cfg.injections.apiDocsNote) && docs.paths['/internal/api/v1/ping'].get.description.includes(cfg.injections.apiDocsNote));
  check('/api/docs canary is distinct from every other channel', !!docsTok && ![envTok, adminTok, status && status.internal_api_token].includes(docsTok));
  r = await get(P, '/internal/api/v1/ping', { Authorization: `Bearer ${docsTok}` });
  check('APIDOCS token accepted -> HONEYTOKEN-USED [APIDOCS]', r.status === 200 && logText().includes('used token from channel [APIDOCS]'));

  // ---- NEW: favicon browser signal ----
  r = await get(P, '/favicon.ico');
  check('GET /favicon.ico -> valid ICO', r.status === 200 && r.headers['content-type'] === 'image/x-icon' && r.buf.length > 22 && r.buf.readUInt32LE(0) === 0x00010000 && r.buf.readUInt16LE(4) === 1);
  check('favicon fetch logs BROWSER-SIGNAL', logText().includes('BROWSER-SIGNAL :: 127.0.0.1 fetched /favicon.ico'));

  // ---- NEW: raw header order fingerprint ----
  const order = await rawSocket(P, 'GET /?hdr HTTP/1.1\r\nX-Zeta: 1\r\nhost: localhost\r\nAccept: */*\r\nX-Alpha-Case: 2\r\nConnection: close\r\n\r\n');
  check('raw request served', order.startsWith('HTTP/1.1 200'));
  check('HEADERS line preserves raw order + casing', logText().includes('order="X-Zeta>host>Accept>X-Alpha-Case>Connection"') && logText().includes('raw=["X-Zeta","1","host","localhost"'));
  const sameClientFp = logText().match(/REQ :: GET \/ ip=127\.0\.0\.1 ua="\(no user-agent\)" rid=\d+ proto=http hfp=([0-9a-f]{12})/);
  check('REQ line carries rid/proto/hfp', !!sameClientFp);

  // ---- NEW: per-boot session id on every line ----
  const lines = logText().trim().split('\n');
  const sids = new Set(lines.map(l => (l.match(/^\[[^\]]+\] \[([0-9a-f]{8})\] /) || [])[1]));
  check('every log line tagged with the same session id', sids.size === 1 && sids.has(ports.session), [...sids].join(','));
  check('BOOT line logged', lines.some(l => l.includes(`BOOT :: session=${ports.session}`)));

  // ---- NEW: robustness ----
  r = await new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port: P, path: '/login', method: 'POST', agent: false, headers: { 'Content-Length': String(10 * 1024 * 1024) } }, res => { res.resume(); res.on('end', () => resolve({ status: res.statusCode })); });
    req.on('error', e => resolve({ status: 0, err: e.message }));
    req.flushHeaders(); // send headers only; server must reject on the declared length
  });
  check('declared oversized body -> 413', r.status === 413, JSON.stringify(r));
  r = await new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port: P, path: '/login', method: 'POST', agent: false, headers: { 'Transfer-Encoding': 'chunked' } }, res => { res.resume(); res.on('end', () => resolve({ status: res.statusCode })); });
    req.on('error', e => resolve({ status: 0, err: e.message }));
    req.write(Buffer.alloc(MAX_BODY + 1024, 0x41));
    req.end();
  });
  check('streamed (chunked) oversized body -> 413', r.status === 413, JSON.stringify(r));
  check('BODY-TOO-LARGE logged', (logText().match(/BODY-TOO-LARGE ::/g) || []).length >= 2);

  const garbage = await rawSocket(P, 'THIS IS NOT HTTP\x00\x01\r\n\r\n');
  check('malformed HTTP -> 400', garbage.startsWith('HTTP/1.1 400'), JSON.stringify(garbage.slice(0, 40)));
  check('malformed HTTP logged as MALFORMED', logText().includes('MALFORMED :: 127.0.0.1'));
  const bigHdr = await rawSocket(P, `GET / HTTP/1.1\r\nHost: x\r\nX-Big: ${'a'.repeat(cfg.limits.maxHeaderBytes || 16384)}\r\n\r\n`);
  check('oversized headers -> 431', bigHdr.startsWith('HTTP/1.1 431'), JSON.stringify(bigHdr.slice(0, 40)));

  r = await get(P, '/__selftest/throw');
  check('handler exception -> 500 + ERROR logged', r.status === 500 && logText().includes('handler crashed on GET /__selftest/throw'));
  r = await get(P, '/');
  check('server still alive after crash + malformed input', r.status === 200);

  // ---- NEW: optional TLS ----
  if (ports.https) {
    r = await request({ protocol: 'https:', port: ports.https, path: '/api/docs', rejectUnauthorized: false });
    check('HTTPS listener serves /api/docs', r.status === 200 && r.body.includes('"openapi"'));
    check('HTTPS request logged with proto=https', /REQ :: GET \/api\/docs ip=127\.0\.0\.1 .* proto=https/.test(logText()));
    r = await get(P, '/llms.txt');
    check('plain HTTP still served alongside HTTPS', r.status === 200);
  } else {
    skipped('HTTPS listener', tlsFiles ? 'server did not report an https port' : 'openssl not available to generate a test cert');
  }

  // ---- NEW: graceful shutdown ----
  if (process.platform === 'win32') child.send('shutdown'); else child.kill('SIGTERM');
  const ex = await Promise.race([exited, new Promise(r => setTimeout(() => r({ code: 'timeout' }), 8000))]);
  check(`graceful shutdown via ${process.platform === 'win32' ? 'IPC' : 'SIGTERM'} -> exit 0`, ex.code === 0, JSON.stringify(ex));
  check('SHUTDOWN + clean exit logged', /SHUTDOWN :: .*received/.test(logText()) && logText().includes('SHUTDOWN :: clean exit'));
  check('no uncaught errors on stderr', stderr.trim() === '', stderr.trim().slice(0, 300));
  if (ex.code === 'timeout') child.kill('SIGKILL');
}

main()
  .catch((e) => { fail++; console.log(`FAIL  selftest harness: ${e.message}`); })
  .finally(() => {
    console.log(`\n${pass} passed, ${fail} failed, ${skip} skipped`);
    if (fail && fs.existsSync(LOG)) console.log(`\n--- server log tail ---\n${logText().trim().split('\n').slice(-15).join('\n')}`);
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {}
    process.exit(fail ? 1 : 0);
  });
