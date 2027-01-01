'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const tls = require('node:tls');
const { once } = require('node:events');
const { test } = require('node:test');
const {
  classifyCloudCodeUpstreamError: classify,
  createCloudCodeContextProxy,
  openUpstreamProxySocket
} = require('../lib/cloudcode-proxy');

const upstreamUrl = 'https://issue669.invalid';
const modelsPath = '/v1internal:fetchAvailableModels';

for (const [code, message, expected] of [
  ['ECONNRESET', 'TLS handshake closed before completion', 'connect_failed'],
  ['ETIMEDOUT', 'TLS handshake timeout (8000ms)', 'timeout'],
  ['ETIMEDOUT', 'HTTP CONNECT timeout', 'timeout'],
  ['ECONNRESET', 'socket hang up', 'connect_failed'],
  ['UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'unable to get local issuer certificate', 'cert_untrusted'],
  ['SELF_SIGNED_CERT_IN_CHAIN', 'TLS handshake failed', 'cert_untrusted'],
  [null, 'self signed certificate in certificate chain', 'cert_untrusted'],
  [null, "Hostname/IP does not match certificate's altnames", 'cert_untrusted']
]) {
  test('#669 ' + (code || 'no code') + ' / ' + message, () => {
    const info = classify({ code, message });
    assert.equal(info.code, expected);
    assert.equal(info.originalCode, code);
    assert.equal(info.phase, null);
    assert.equal(info.elapsedMs, null);
  });
}

test('#669 explicit codes take precedence over ambiguous TLS messages', () => {
  for (const code of [
    'DEPTH_ZERO_SELF_SIGNED_CERT',
    'CERT_HAS_EXPIRED',
    'ERR_TLS_CERT_ALTNAME_INVALID'
  ]) {
    assert.equal(classify({ code, message: 'TLS timed out' }).code, 'cert_untrusted');
  }
  for (const code of [
    'ETIMEDOUT',
    'ESOCKETTIMEDOUT',
    'UND_ERR_CONNECT_TIMEOUT',
    'ERR_SOCKET_CONNECTION_TIMEOUT'
  ]) {
    assert.equal(classify({ code, message: 'certificate check' }).code, 'timeout');
  }
  for (const code of [
    'ECONNRESET',
    'ECONNREFUSED',
    'EPIPE',
    'ENOTFOUND',
    'EAI_AGAIN',
    'EHOSTUNREACH',
    'ENETUNREACH',
    'ECONNABORTED',
    'ERR_SOCKET_CLOSED'
  ]) {
    assert.equal(classify({ code, message: 'TLS certificate timeout' }).code, 'connect_failed');
  }
  assert.equal(classify(new Error('TLS handshake failed')).code, 'connect_failed');
  assert.equal(classify(new Error('TLS handshake timeout')).code, 'timeout');
  assert.equal(classify(new Error('TLS alert unknown CA')).code, 'cert_untrusted');
  assert.equal(classify(null, 503).code, 'upstream_http_error');
  assert.equal(classify(null, 200), null);
});

test('#669 diagnostics admit only safe codes, known phases and nonnegative durations', () => {
  const info = classify({ code: ' epipe ', proxyPhase: 'request', elapsedMs: '12.8' });
  assert.equal(info.originalCode, 'EPIPE');
  assert.equal(info.phase, 'request');
  assert.equal(info.elapsedMs, 13);
  for (const elapsedMs of [-1, Infinity, NaN, 'secret']) {
    const bad = classify({ code: 'x/secret', message: 'secret', proxyPhase: 'secret', elapsedMs });
    assert.equal(bad.originalCode, null);
    assert.equal(bad.phase, null);
    assert.equal(bad.elapsedMs, null);
    assert.doesNotMatch(JSON.stringify(bad), /secret/i);
  }
});

async function localProxy(t, mode) {
  const sockets = new Set();
  const server = http.createServer();
  server.on('connect', (req, socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.once('close', () => sockets.delete(socket));
    assert.equal(req.url, 'issue669.invalid:443');
    if (mode === 'stall-connect') return;
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    socket.once('data', (hello) => {
      assert.equal(hello[0], 0x16);
      if (mode === 'close-tls') socket.end();
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  });
  return {
    proxyUrl: 'http://127.0.0.1:' + server.address().port,
    noProxy: '',
    handshakeTimeoutMs: 250
  };
}

function createProxy(t, options) {
  const proxy = createCloudCodeContextProxy({
    upstreamUrl,
    setCloudCodeUrlFn: async () => ({ ok: true }),
    ...options
  });
  t.after(() => proxy.stop({ restoreUpstream: false }));
  return proxy;
}

async function requestModels(port) {
  const req = http.request({
    host: '127.0.0.1',
    port,
    path: modelsPath,
    method: 'POST',
    agent: false
  });
  req.setTimeout(5000, () => req.destroy(new Error('local request timed out')));
  req.end('{}');
  const [res] = await once(req, 'response');
  let body = '';
  for await (const chunk of res) body += chunk;
  assert.equal(res.statusCode, 502);
  return JSON.parse(body);
}

function checkDiagnostics(t, info, phase, originalCode) {
  assert.equal(info.phase, phase);
  assert.equal(info.originalCode, originalCode);
  assert.ok(Number.isInteger(info.elapsedMs) && info.elapsedMs >= 0);
  t.diagnostic(JSON.stringify(info));
}

for (const [mode, phase, originalCode, expected] of [
  ['stall-connect', 'connect', null, 'timeout'],
  ['stall-tls', 'tls_handshake', 'ETIMEDOUT', 'timeout'],
  ['close-tls', 'tls_handshake', 'ECONNRESET', 'connect_failed']
]) {
  test('#669 socket and HTTP 502 diagnostics / ' + mode, async (t) => {
    const proxyOptions = await localProxy(t, mode);
    const connect = t.mock.method(tls, 'connect');
    await assert.rejects(openUpstreamProxySocket(new URL(upstreamUrl), proxyOptions), (err) => {
      assert.equal(err.proxyPhase, phase);
      const info = classify(err);
      assert.equal(info.code, expected);
      checkDiagnostics(t, info, phase, originalCode);
      return true;
    });
    const proxy = createProxy(t, { proxyOptions });
    const applied = await proxy.applyConfig({ enabled: true, skipProbe: true, syncLs: false });
    assert.equal(applied.ok, true);
    const body = await requestModels(applied.port);
    assert.equal(body.error, 'cloudcode_proxy_tunnel_error');
    assert.equal(body.errorCode, expected);
    assert.equal(body.detail, classify({ code: originalCode, message: 'timeout' }).message);
    checkDiagnostics(t, body, phase, originalCode);
    await new Promise((resolve) => setImmediate(resolve));
    const status = proxy.getStatus();
    assert.equal(status.autoDisabled, false);
    assert.equal(status.proxyActive, true);
    assert.equal(status.lastErrorOriginalCode, originalCode);
    assert.equal(status.lastErrorPhase, phase);
    assert.equal(status.lastErrorElapsedMs, body.elapsedMs);
    assert.equal(connect.mock.callCount(), phase === 'connect' ? 0 : 3);
    for (const call of connect.mock.calls) assert.equal(call.arguments[0].rejectUnauthorized, true);
  });
}

test('#669 transient first-attempt tunnel connect reset recovers transparently on 1-time fast retry without 502', async (t) => {
  const upstream = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ models: ['gemini-pro'] }));
  });
  upstream.listen(0, '127.0.0.1');
  await once(upstream, 'listening');
  t.after(() => new Promise((resolve) => upstream.close(resolve)));
  const upPort = upstream.address().port;

  let connectAttempts = 0;
  const flakyProxy = http.createServer();
  flakyProxy.on('connect', (req, clientSocket) => {
    connectAttempts += 1;
    if (connectAttempts === 1) {
      clientSocket.destroy();
      return;
    }
    const targetSocket = net.connect(upPort, '127.0.0.1', () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });
    targetSocket.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => targetSocket.destroy());
  });
  flakyProxy.listen(0, '127.0.0.1');
  await once(flakyProxy, 'listening');
  t.after(() => new Promise((resolve) => flakyProxy.close(resolve)));

  const proxy = createProxy(t, {
    allowLoopbackUpstreamForTest: true,
    upstreamUrl: 'http://issue669-retry.invalid:80',
    tunnelRetryDelayMs: 10,
    proxyOptions: {
      proxyUrl: `http://127.0.0.1:${flakyProxy.address().port}`,
      noProxy: '',
      handshakeTimeoutMs: 500
    }
  });
  const applied = await proxy.applyConfig({ enabled: true, skipProbe: true, syncLs: false });
  assert.equal(applied.ok, true);

  const req = http.request({
    host: '127.0.0.1',
    port: applied.port,
    path: modelsPath,
    method: 'POST',
    agent: false
  });
  req.end('{}');
  const [res] = await once(req, 'response');
  let raw = '';
  for await (const chunk of res) raw += chunk;
  assert.equal(res.statusCode, 200);
  assert.equal(connectAttempts, 2);
  assert.deepEqual(JSON.parse(raw), { models: ['gemini-pro'] });
  assert.equal(proxy.getStatus().lastErrorCode, null);
});

test('#669 a rejected SOCKS5 greeting is a connect failure', async (t) => {
  const server = net.createServer((socket) => {
    socket.once('data', () => socket.end(Buffer.from([0x05, 0xff])));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const options = { proxyUrl: 'socks5://127.0.0.1:' + server.address().port, noProxy: '' };
  await assert.rejects(openUpstreamProxySocket(new URL(upstreamUrl), options), (err) => {
    const info = classify(err);
    assert.equal(info.code, 'connect_failed');
    checkDiagnostics(t, info, 'connect', null);
    return true;
  });
});

test('#669 two consecutive handshake resets trigger the transient failure threshold', async (t) => {
  const proxy = createProxy(t, { proxyOptions: await localProxy(t, 'close-tls') });
  const { port } = await proxy.applyConfig({ enabled: true, skipProbe: true, syncLs: false });
  assert.equal((await requestModels(port)).errorCode, 'connect_failed');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(proxy.getStatus().autoDisabled, false);
  assert.equal((await requestModels(port)).errorCode, 'connect_failed');
  await new Promise((resolve) => setImmediate(resolve));
  const status = proxy.getStatus();
  assert.equal(status.autoDisabled, true);
  assert.equal(status.lastErrorOriginalCode, 'ECONNRESET');
  assert.equal(status.lastErrorPhase, 'tls_handshake');
});

test('#669 startup retries when TLS closes before completion', async (t) => {
  const proxy = createProxy(t, { proxyOptions: await localProxy(t, 'close-tls') });
  const result = await proxy.startBootRestore({ syncLs: false, retryDelaysMs: [1] }).promise;
  assert.equal(result.ok, false);
  assert.equal(result.errorCode, 'connect_failed');
  assert.equal(result.bootRetryAttempt, 2);
  assert.equal(result.lastErrorOriginalCode, 'ECONNRESET');
  assert.equal(result.lastErrorPhase, 'tls_handshake');
});

test('#669 request failures report request phase and clear old diagnostics on success', async (t) => {
  const server = http.createServer((req, res) => req.socket.destroy());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const proxy = createProxy(t, {
    allowLoopbackUpstreamForTest: true,
    upstreamUrl: 'http://127.0.0.1:' + server.address().port
  });
  const { port } = await proxy.applyConfig({ enabled: true, skipProbe: true, syncLs: false });
  const body = await requestModels(port);
  assert.equal(body.error, 'cloudcode_proxy_upstream_error');
  assert.equal(body.errorCode, 'connect_failed');
  checkDiagnostics(t, body, 'request', 'ECONNRESET');
  assert.equal(proxy.getStatus().lastErrorPhase, 'request');
  server.removeAllListeners('request');
  server.on('request', (req, res) => res.end('{}'));
  assert.equal((await proxy.applyConfig({ enabled: true, syncLs: false })).ok, true);
  const status = proxy.getStatus();
  assert.equal(status.lastErrorOriginalCode, null);
  assert.equal(status.lastErrorPhase, null);
  assert.equal(status.lastErrorElapsedMs, null);
});
