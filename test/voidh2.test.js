import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  H2Presets,
  VoidH2Error,
  HttpError,
  validateSettings,
  validateSessionOptions,
  resolveH2Config,
  packSettings,
  unpackSettings,
  describeSettings,
  createSelfSignedCert,
  createServer,
  createClient,
  createPool
} from '../src/index.js';

describe('voidh2 settings & presets', () => {
  it('validates all RFC 9113 settings and rejects out-of-range values', () => {
    const valid = validateSettings({
      headerTableSize: 8192,
      enablePush: false,
      initialWindowSize: 1048576,
      maxFrameSize: 32768,
      maxConcurrentStreams: 500,
      maxHeaderListSize: 65535,
      enableConnectProtocol: true
    });
    assert.equal(valid.maxFrameSize, 32768);
    assert.equal(valid.enableConnectProtocol, true);

    assert.throws(
      () => validateSettings({ maxFrameSize: 1024 }),
      (err) => err instanceof VoidH2Error && err.code === 'INVALID_H2_SETTING'
    );
    assert.throws(
      () => validateSettings({ initialWindowSize: -1 }),
      (err) => err instanceof VoidH2Error && err.code === 'INVALID_H2_SETTING'
    );
    assert.throws(
      () => validateSettings({ enablePush: 'yes' }),
      (err) => err instanceof VoidH2Error && err.code === 'INVALID_H2_SETTING'
    );
  });

  it('validates session options and resolves presets with overrides', () => {
    const { settings, session } = resolveH2Config(
      'hardened',
      { maxConcurrentStreams: 150 },
      { maxSessionMemory: 32 }
    );
    assert.equal(settings.maxConcurrentStreams, 150);
    assert.equal(settings.enablePush, false);
    assert.equal(session.maxSessionMemory, 32);
    assert.equal(session.strictFieldWhitespaceValidation, true);

    assert.throws(() => validateSessionOptions({ maxSessionMemory: 0 }), VoidH2Error);
    assert.throws(() => resolveH2Config('nonexistent'), VoidH2Error);
  });

  it('packs, unpacks, and describes HTTP/2 settings', () => {
    const input = {
      headerTableSize: 8192,
      enablePush: false,
      initialWindowSize: 131072,
      maxFrameSize: 32768
    };
    const packed = packSettings(input);
    assert.ok(Buffer.isBuffer(packed));
    const unpacked = unpackSettings(packed);
    assert.equal(unpacked.headerTableSize, 8192);
    assert.equal(unpacked.enablePush, false);
    assert.equal(unpacked.initialWindowSize, 131072);
    assert.equal(unpacked.maxFrameSize, 32768);

    const desc = describeSettings(input);
    assert.equal(desc.maxFrameSize.value, 32768);
    assert.ok(desc.maxFrameSize.description.length > 0);
  });
});

describe('voidh2 secure TLS server & client', () => {
  const tls = createSelfSignedCert({ altNames: ['localhost', '127.0.0.1'] });
  const server = createServer({
    preset: 'highThroughput',
    tls,
    pingInterval: 0,
    idleTimeout: 10_000
  });

  server.use(async (ctx, next) => {
    ctx.set('x-powered-by', 'voidh2');
    await next();
  });

  server.group('/api/v1', (api) => {
    api.get('/users/:id', async (ctx) => {
      await ctx.json({
        id: ctx.params.id,
        role: ctx.query.get('role') ?? 'member'
      });
    });

    api.post('/echo', async (ctx) => {
      const body = await ctx.readJson();
      await ctx.json({ ok: true, body }, 201);
    });
  });

  server.get('/files/*filepath', async (ctx) => {
    await ctx.text(`file:${ctx.params.filepath}`);
  });

  server.get('/compressed', async (ctx) => {
    const large = { items: Array.from({ length: 2000 }, (_, i) => `item-${i}`) };
    await ctx.json(large);
  });

  server.get('/hints', async (ctx) => {
    ctx.earlyHints({ link: '</style.css>; rel=preload; as=style' });
    ctx.sensitive('x-secret-token');
    ctx.set('x-secret-token', 'super-secret');
    await ctx.html('<h1>Early Hints</h1>');
  });

  server.get('/sse', (ctx) => {
    const sse = ctx.sse();
    sse.send({ msg: 'hello' }, 'greeting', '1');
    sse.send('world');
    sse.close();
  });

  server.get('/boom', () => {
    throw HttpError.badRequest('Invalid input', { field: 'email' });
  });

  let client;
  let pool;

  after(async () => {
    await client?.close();
    await pool?.close();
    await server.close();
  });

  it('starts secure h2 server and handles routing, params, JSON, compression, hints, SSE, and errors', async () => {
    const addr = await server.listen(0, '127.0.0.1');
    const origin = `https://127.0.0.1:${addr.port}`;

    client = createClient(origin, {
      preset: 'highThroughput',
      tls: { rejectUnauthorized: false },
      pingInterval: 0
    });

    // Parametric + query route
    const userRes = await client.get('/api/v1/users/42?role=admin');
    assert.equal(userRes.status, 200);
    assert.equal(userRes.headers['x-powered-by'], 'voidh2');
    assert.deepEqual(userRes.json(), { id: '42', role: 'admin' });

    // POST JSON
    const postRes = await client.post('/api/v1/echo', { hello: 'world' });
    assert.equal(postRes.status, 201);
    assert.deepEqual(postRes.json(), { ok: true, body: { hello: 'world' } });

    // Wildcard route
    const fileRes = await client.get('/files/assets/logo.svg');
    assert.equal(fileRes.status, 200);
    assert.equal(fileRes.text(), 'file:assets/logo.svg');

    // HEAD request
    const headRes = await client.head('/files/assets/logo.svg');
    assert.equal(headRes.status, 200);
    assert.equal(headRes.body.length, 0);

    // Compression (br / gzip) + automatic decompression
    const compRes = await client.get('/compressed');
    assert.equal(compRes.status, 200);
    assert.ok(['br', 'gzip', 'deflate'].includes(compRes.headers['content-encoding']));
    assert.equal(compRes.json().items.length, 2000);

    // 103 Early Hints
    let receivedHints = null;
    const hintsRes = await client.get('/hints', {
      onEarlyHints: (h) => { receivedHints = h; }
    });
    assert.equal(hintsRes.status, 200);
    assert.equal(receivedHints[':status'], 103);
    assert.equal(receivedHints.link, '</style.css>; rel=preload; as=style');

    // SSE stream
    const sseRes = await client.get('/sse');
    assert.equal(sseRes.status, 200);
    assert.ok(sseRes.text().includes('event: greeting'));
    assert.ok(sseRes.text().includes('data: {"msg":"hello"}'));

    // Structured HttpError with void envelope
    const errRes = await client.get('/boom');
    assert.equal(errRes.status, 400);
    assert.deepEqual(errRes.json(), {
      ok: false,
      void: 'error',
      error: 'BAD_REQUEST',
      message: 'Invalid input',
      details: { field: 'email' }
    });

    // 404 Not Found
    const notFoundRes = await client.get('/does-not-exist');
    assert.equal(notFoundRes.status, 404);

    // PING RTT
    const rtt = await client.ping();
    assert.equal(typeof rtt, 'number');
    assert.ok(rtt >= 0);

    // Dynamic settings update & metrics
    const updated = server.updateSettings({ maxConcurrentStreams: 777 });
    assert.equal(updated.maxConcurrentStreams, 777);

    const metrics = server.metrics();
    assert.ok(metrics.totalRequests >= 9);
    assert.ok(metrics.activeSessions >= 1);

    // Multi-origin pool
    pool = createPool({ tls: { rejectUnauthorized: false }, pingInterval: 0 });
    const poolRes = await pool.request(`${origin}/api/v1/users/99`);
    assert.equal(poolRes.status, 200);
    assert.deepEqual(poolRes.json(), { id: '99', role: 'member' });
  });
});

describe('voidh2 h2c cleartext multiplexing', () => {
  const server = createServer({
    preset: 'lowLatency',
    pingInterval: 0
  });

  server.get('/ping/:n', async (ctx) => {
    await ctx.json({ n: Number(ctx.params.n) });
  });

  let client;

  after(async () => {
    await client?.close();
    await server.close();
  });

  it('multiplexes 50 concurrent requests over h2c', async () => {
    const addr = await server.listen(0, '127.0.0.1');
    client = createClient(`http://127.0.0.1:${addr.port}`, {
      preset: 'lowLatency',
      pingInterval: 0
    });

    const results = await Promise.all(
      Array.from({ length: 50 }, (_, i) => client.get(`/ping/${i}`))
    );

    assert.equal(results.length, 50);
    results.forEach((res, i) => {
      assert.equal(res.status, 200);
      assert.deepEqual(res.json(), { n: i });
    });
  });
});

describe('voidh2 high-tier modules (VoidTLS, VoidShield, VoidCache, VoidTelemetry, VoidCircuitBreaker)', () => {
  it('supports VoidTLS cipher profiles, ticket keys, and timing-safe payload signing', async () => {
    const {
      VOID_CIPHER_PROFILES,
      detectCpuCipherPriority,
      createTicketKeys,
      signPayload,
      verifyPayload
    } = await import('../src/index.js');

    const prio = detectCpuCipherPriority();
    assert.ok(prio === 'aes-first' || prio === 'chacha-first');
    assert.ok(VOID_CIPHER_PROFILES.ultraFast);
    assert.ok(VOID_CIPHER_PROFILES.quantumHardened);

    const tickets = createTicketKeys();
    assert.equal(tickets.length, 48);

    const sig = signPayload('voidsociety-payload', 'secret-key');
    assert.equal(verifyPayload('voidsociety-payload', sig, 'secret-key'), true);
    assert.equal(verifyPayload('tampered-payload', sig, 'secret-key'), false);
  });

  it('enforces VoidShield rate-limit, VoidCache HIT/304, VoidTelemetry, and VoidCircuitBreaker', async () => {
    const { VoidCache, VoidCircuitBreaker } = await import('../src/index.js');
    const tls = createSelfSignedCert();
    const cache = new VoidCache({ ttlMs: 5000, minCompressBytes: 64 });

    const server = createServer({
      preset: 'highThroughput',
      tls: { ...tls, cipherProfile: 'ultraFast' },
      shield: { rateLimit: 5, windowMs: 10_000 },
      adaptive: true,
      pingInterval: 0
    });

    server.get('/cached', cache.middleware(), async (ctx) => {
      await ctx.json({ msg: 'hello-voidsociety', pad: 'x'.repeat(120) });
    });

    server.get('/fail', async (ctx) => {
      await ctx.json({ error: 'upstream down' }, 503);
    });

    const addr = await server.listen(0, '127.0.0.1');
    const origin = `https://127.0.0.1:${addr.port}`;

    const client = createClient(origin, {
      tls: { rejectUnauthorized: false },
      pingInterval: 0,
      circuitBreaker: { failureThreshold: 2, resetTimeoutMs: 5000 }
    });

    // 1. Cache MISS -> HIT -> HIT-304
    const r1 = await client.get('/cached');
    assert.equal(r1.status, 200);
    assert.equal(r1.headers['server'], 'voidh2');
    assert.equal(r1.headers['x-void-cache'], 'MISS');
    const etag = r1.headers['etag'];
    assert.ok(etag);

    const r2 = await client.get('/cached');
    assert.equal(r2.status, 200);
    assert.equal(r2.headers['x-void-cache'], 'HIT');

    const r3 = await client.get('/cached', { headers: { 'if-none-match': etag } });
    assert.equal(r3.status, 304);
    assert.equal(r3.headers['x-void-cache'], 'HIT-304');

    // 2. Circuit Breaker trips to OPEN after 2 consecutive 503s
    await client.get('/fail');
    await client.get('/fail');
    assert.equal(client.stats().circuitState, 'OPEN');
    await assert.rejects(
      () => client.get('/cached'),
      (err) => err instanceof VoidH2Error && err.code === 'CIRCUIT_OPEN'
    );

    // 3. VoidShield rate-limit triggers 429 on 6th request (5 allowed above)
    const rawClient = createClient(origin, {
      tls: { rejectUnauthorized: false },
      pingInterval: 0
    });
    const r6 = await rawClient.get('/cached');
    assert.equal(r6.status, 429);

    // 4. Telemetry & Shield metrics populated
    const m = server.metrics();
    assert.ok(m.latency.totalCompleted >= 5);
    assert.ok(m.latency.p95Ms >= 0);
    assert.equal(m.shield.blockedRequests, 1);

    // Standalone VoidCircuitBreaker unit check
    const cb = new VoidCircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 100 });
    cb.recordFailure();
    assert.equal(cb.state, 'OPEN');

    await rawClient.close();
    await client.close();
    await server.close();
  });
});

describe('voidh2 proprietary VOID_CIPHERS, VoidTLS, and VoidPresets', () => {
  it('resolves VOID_* cipher names and boots a server using voidHyper + voidUltraFast', async () => {
    const {
      VOID_CIPHERS,
      VoidTLS,
      VoidPresets,
      VoidServer,
      VoidClient
    } = await import('../src/index.js');

    const resolved = VoidTLS.resolveCiphers([
      VOID_CIPHERS.VOID_TLS13_AES128_AEAD,
      VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD
    ]);
    assert.equal(resolved, 'TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256');
    assert.ok(VoidPresets.voidHyper);
    assert.ok(VoidPresets.voidFortress);
    assert.ok(VoidPresets.voidZeroLatency);

    const tls = VoidTLS.createSelfSignedCert();
    const server = new VoidServer({
      preset: 'voidHyper',
      tls: {
        ...tls,
        cipherProfile: 'voidUltraFast',
        ciphers: [VOID_CIPHERS.VOID_TLS13_AES128_AEAD, VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD]
      },
      pingInterval: 0
    });

    server.get('/void', async (ctx) => {
      await ctx.json({ engine: 'voidh2', org: 'voidsociety', author: 'alp' });
    });

    const addr = await server.listen(0, '127.0.0.1');
    const client = new VoidClient(`https://127.0.0.1:${addr.port}`, {
      preset: 'voidHyper',
      tls: { rejectUnauthorized: false },
      pingInterval: 0
    });

    const res = await client.get('/void');
    assert.equal(res.status, 200);
    assert.equal(res.headers['server'], 'voidh2');
    assert.equal(res.headers['x-void-powered'], 'voidsociety');
    assert.deepEqual(res.json(), { engine: 'voidh2', org: 'voidsociety', author: 'alp' });

    await client.close();
    await server.close();
  });
});

describe('voidh2 multi-hardware, memory-leak guards, and voidOk envelope', () => {
  it('profiles host hardware, bounds VoidShield/VoidCache memory, and returns voidOk', async () => {
    const {
      VoidHardware,
      VoidCluster,
      VoidShield,
      VoidCache,
      VoidServer,
      VoidClient,
      VoidTLS
    } = await import('../src/index.js');

    const hw = VoidHardware.profile();
    assert.ok(hw.cores >= 1);
    assert.ok(hw.recommendedMaxSessionMemoryMb >= 8);
    assert.ok(hw.recommendedClientConnections >= 2);

    const cluster = new VoidCluster({ workers: 2 });
    assert.equal(cluster.workersCount, 2);

    // VoidShield bucket cap prevents unbounded memory growth
    const shield = new VoidShield({ rateLimit: 10, maxBuckets: 3 });
    for (let i = 0; i < 10; i++) {
      shield.consume(`ip-${i}`);
    }
    assert.equal(shield._buckets.size, 3);

    // VoidCache byte cap evicts older entries cleanly
    const cache = new VoidCache({ maxEntries: 100, maxTotalBytes: 200, minCompressBytes: 10_000 });
    await cache.set('/a', Buffer.alloc(120, 'a'));
    await cache.set('/b', Buffer.alloc(120, 'b'));
    assert.ok(cache.currentBytes <= 200);
    assert.equal(cache.get('/a'), null);
    assert.ok(cache.get('/b'));
    cache.clear();
    assert.equal(cache.currentBytes, 0);

    // voidOk standardized response envelope
    const tls = VoidTLS.createSelfSignedCert();
    const server = new VoidServer({ tls, pingInterval: 0 });
    server.get('/ok', (ctx) => ctx.voidOk({ status: 'void-ready' }));
    const addr = await server.listen(0, '127.0.0.1');

    const client = new VoidClient(`https://127.0.0.1:${addr.port}`, {
      tls: { rejectUnauthorized: false },
      pingInterval: 0
    });
    const res = await client.get('/ok');
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), { ok: true, void: 'ok', data: { status: 'void-ready' } });

    await client.close();
    await server.close();
  });
});

describe('voidh2 v1.1.0 capabilities (sendFile, multipart, stream response, AbortSignal, AdaptiveTuner)', () => {
  it('supports pre-compiled middleware, sendFile (200/304/206), readMultipart, responseType stream, AbortSignal, and VoidAdaptiveTuner', async () => {
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const {
      VoidServer,
      VoidClient,
      VoidTLS,
      VoidAdaptiveTuner,
      VoidCluster,
      VoidShield
    } = await import('../src/index.js');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'voidh2-test-'));
    const sampleFile = path.join(tmpDir, 'hello.txt');
    fs.writeFileSync(sampleFile, '0123456789abcdefghijklmnopqrstuvwxyz', 'utf8');

    const tls = VoidTLS.createSelfSignedCert();
    const server = new VoidServer({ tls, pingInterval: 0 });

    server.use(async (ctx, next) => {
      ctx.set('x-compiled', 'yes');
      await next();
    });

    server.get('/static/:name', (ctx) => ctx.sendFile(ctx.params.name, { root: tmpDir }));
    server.post('/upload', async (ctx) => {
      const form = await ctx.readMultipart();
      await ctx.json({
        fields: form.fields,
        files: form.files.map((f) => ({
          fieldname: f.fieldname,
          filename: f.filename,
          size: f.data.length,
          text: f.data.toString('utf8')
        }))
      });
    });

    const addr = await server.listen(0, '127.0.0.1');
    const client = new VoidClient(`https://127.0.0.1:${addr.port}`, {
      tls: { rejectUnauthorized: false },
      pingInterval: 0
    });

    // 1. sendFile 200 + ETag + 304 + 206 Partial Content
    const f1 = await client.get('/static/hello.txt');
    assert.equal(f1.status, 200);
    assert.equal(f1.headers['x-compiled'], 'yes');
    assert.equal(f1.text(), '0123456789abcdefghijklmnopqrstuvwxyz');

    const f304 = await client.get('/static/hello.txt', {
      headers: { 'if-none-match': f1.headers['etag'] }
    });
    assert.equal(f304.status, 304);

    const f206 = await client.get('/static/hello.txt', {
      headers: { range: 'bytes=0-9' }
    });
    assert.equal(f206.status, 206);
    assert.equal(f206.text(), '0123456789');

    // 2. responseType: 'stream'
    const streamRes = await client.request({ path: '/static/hello.txt', responseType: 'stream' });
    assert.equal(streamRes.status, 200);
    const streamChunks = [];
    for await (const ch of streamRes.stream) streamChunks.push(ch);
    assert.equal(Buffer.concat(streamChunks).toString('utf8'), '0123456789abcdefghijklmnopqrstuvwxyz');

    // 3. readMultipart
    const boundary = '----VoidBoundary123';
    const mpBody = [
      `--${boundary}`,
      'Content-Disposition: form-data; name="org"',
      '',
      'voidsociety',
      `--${boundary}`,
      'Content-Disposition: form-data; name="doc"; filename="note.txt"',
      'Content-Type: text/plain',
      '',
      'void-file-content',
      `--${boundary}--`,
      ''
    ].join('\r\n');

    const upRes = await client.post('/upload', mpBody, {
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}` }
    });
    assert.equal(upRes.status, 200);
    assert.deepEqual(upRes.json(), {
      fields: { org: 'voidsociety' },
      files: [{ fieldname: 'doc', filename: 'note.txt', size: 17, text: 'void-file-content' }]
    });

    // 4. AbortSignal
    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      () => client.get('/static/hello.txt', { signal: ac.signal }),
      (err) => err.code === 'ABORT_ERR'
    );

    // 5. VoidAdaptiveTuner & VoidCluster.consumeShared fallback
    const tuner = new VoidAdaptiveTuner(server, { highLoadStreams: 0 });
    const adj = tuner.evaluate();
    assert.ok(adj && adj.patch.initialWindowSize === 1048576);

    const cluster = new VoidCluster({ workers: 1 });
    const localShield = new VoidShield({ rateLimit: 5 });
    cluster.attachShield(localShield);
    assert.equal(await VoidCluster.consumeShared('k1', localShield), 4);

    await client.close();
    await server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});

describe('voidh2 HTTP/1.1 fallback, multi-session warmup/loadBalance, and VoidSettings', () => {
  it('serves HTTP/1.1 clients via allowHTTP1 bridge and distributes load across warmed H2 sessions', async () => {
    const https = await import('node:https');
    const {
      VoidServer,
      VoidClient,
      VoidTLS,
      VoidSettings
    } = await import('../src/index.js');

    assert.ok(VoidSettings.Presets.voidHyper);
    assert.equal(VoidSettings.Constants.VOID_CODE_OK, 0);

    const tls = VoidTLS.createSelfSignedCert();
    const server = new VoidServer({
      preset: 'voidHyper',
      tls,
      allowHTTP1: true,
      pingInterval: 0
    });

    server.get('/dual', (ctx) => ctx.voidOk({ proto: ctx.stream.session ? 'h2' : 'http1' }));
    const addr = await server.listen(0, '127.0.0.1');

    // 1. HTTP/1.1 client hitting allowHTTP1 server
    const h1Res = await new Promise((resolve, reject) => {
      const req = https.get(
        `https://127.0.0.1:${addr.port}/dual`,
        { rejectUnauthorized: false, ALPNProtocols: ['http/1.1'], agent: false },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) }));
        }
      );
      req.on('error', reject);
    });
    assert.equal(h1Res.status, 200);
    assert.deepEqual(h1Res.body, { ok: true, void: 'ok', data: { proto: 'http1' } });

    // 2. Multi-session warmup + roundRobin H2 client
    const client = new VoidClient(`https://127.0.0.1:${addr.port}`, {
      tls: { rejectUnauthorized: false },
      maxConnections: 3,
      loadBalance: 'roundRobin',
      pingInterval: 0
    });
    await client.warmup(3);
    assert.equal(client.stats().activeSessions, 3);

    const res = await client.get('/dual');
    assert.equal(res.status, 200);
    assert.deepEqual(res.json(), { ok: true, void: 'ok', data: { proto: 'h2' } });

    await client.close();
    await server.close();
  });
});

describe('voidh2 VoidWire direct binary HTTP/2 frame engine', () => {
  it('compiles pre-encoded HPACK batches and fires zero-nghttp2 requests over raw TLS', async () => {
    const { VoidServer, VoidTLS, VoidWire } = await import('../src/index.js');

    const tls = VoidTLS.createSelfSignedCert();
    const server = new VoidServer({ preset: 'voidHyper', tls, pingInterval: 0 });
    server.patch('/api/v10/guilds/123/vanity-url', async (ctx) => {
      const body = await ctx.readJson();
      await ctx.json({ updated: body.code });
    });

    const addr = await server.listen(0, '127.0.0.1');
    const wire = new VoidWire({
      host: '127.0.0.1',
      port: addr.port,
      servername: 'localhost',
      cipherProfile: 'fastmode',
      rejectUnauthorized: false,
      reconnectDelayMs: 0
    });

    await wire.connect();

    const batch = wire.compile({
      method: 'PATCH',
      path: '/api/v10/guilds/123/vanity-url',
      authority: 'localhost',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code: 'voidsociety' }),
      count: 2
    });

    const responses = [];
    const allDone = new Promise((resolve) => {
      wire.on('response', (ev) => {
        if (ev.body.length > 0) {
          responses.push({ sid: ev.sid, status: ev.status, json: JSON.parse(ev.body.toString('utf8')) });
          if (responses.length === 2) resolve();
        }
      });
    });

    const fired = wire.fire(batch);
    assert.deepEqual(fired, { minSid: 1, maxSid: 3 });

    await allDone;
    assert.equal(responses.length, 2);
    assert.equal(responses[0].status, 200);
    assert.deepEqual(responses[0].json, { updated: 'voidsociety' });
    assert.deepEqual(responses[1].json, { updated: 'voidsociety' });

    wire.close();
    await server.close();
  });
});

describe('voidh2 advanced capabilities (VoidWire.send + WINDOW_UPDATE, VoidWirePool, dedupe, hedge, schema, cors, health)', () => {
  it('handles large 120KB VoidWire.send(), VoidWirePool, request deduplication, hedged requests, schema validation, voidCors, and server.health()', async () => {
    const {
      VoidServer,
      VoidClient,
      VoidTLS,
      VoidWire,
      VoidWirePool,
      voidCors,
      voidSecurityHeaders
    } = await import('../src/index.js');

    const tls = VoidTLS.createSelfSignedCert();
    const server = new VoidServer({
      preset: 'fast',
      tls: { ...tls, cipherProfile: 'fastmode' },
      pingInterval: 0,
      shield: false
    });

    server.use(voidCors({ origin: 'https://app.voidsociety.dev' }), voidSecurityHeaders());

    let hits = 0;
    server.get('/dedupe', async (ctx) => {
      hits += 1;
      await new Promise((r) => setTimeout(r, 25));
      await ctx.voidOk({ hits });
    });

    let hedgeCalls = 0;
    server.get('/hedge', async (ctx) => {
      hedgeCalls += 1;
      if (hedgeCalls === 1) {
        await new Promise((r) => setTimeout(r, 80));
      }
      await ctx.json({ call: hedgeCalls });
    });

    server.post('/validated', async (ctx) => {
      const body = await ctx.readJson({
        required: ['email'],
        types: { email: 'string', age: 'number' }
      });
      await ctx.voidOk(body, 201);
    });

    const bigText = 'V'.repeat(120 * 1024); // 120 KiB (> 64 KiB initial window -> tests WINDOW_UPDATE)
    server.get('/big-wire', (ctx) => ctx.text(bigText));

    const addr = await server.listen(0, '127.0.0.1');
    const origin = `https://127.0.0.1:${addr.port}`;

    // 1. VoidClient dedupe (10 parallel GETs -> 1 upstream hit) + hedge + schema + cors
    const client = new VoidClient(origin, {
      preset: 'fast',
      tls: { rejectUnauthorized: false },
      maxConnections: 2,
      pingInterval: 0
    });

    const deduped = await Promise.all(
      Array.from({ length: 10 }, () => client.get('/dedupe', { dedupe: true }))
    );
    assert.equal(hits, 1);
    assert.equal(client.stats().deduped, 9);
    assert.equal(deduped[0].headers['access-control-allow-origin'], 'https://app.voidsociety.dev');
    assert.equal(deduped[0].headers['x-content-type-options'], 'nosniff');

    // Preflight OPTIONS
    const preflight = await client.request({ method: 'OPTIONS', path: '/dedupe' });
    assert.equal(preflight.status, 204);

    // Schema validation 400 vs 201
    const badSchema = await client.post('/validated', { age: 'not-a-number', email: 'a@b.c' });
    assert.equal(badSchema.status, 400);
    assert.equal(badSchema.json().error, 'VOID_VALIDATION_ERROR');

    const okSchema = await client.post('/validated', { email: 'alp@v0idsociety.dev', age: 25 });
    assert.equal(okSchema.status, 201);

    // Hedged request (2nd request finishes faster than 80ms 1st request)
    const hedgeRes = await client.get('/hedge', { hedgeAfterMs: 15 });
    assert.equal(hedgeRes.status, 200);
    assert.equal(hedgeRes.json().call, 2);
    assert.ok(client.stats().hedged >= 1);

    // 2. VoidWire.send() with 120 KiB payload (automatic WINDOW_UPDATE) + Huffman status decoding
    const { VoidHpack } = await import('../src/index.js');
    // RFC 7541 Huffman-encoded '429' (0x48, 0x83, 0x64, 0x4f, 0x7f)
    assert.equal(VoidHpack.decodeStatus(Buffer.from([0x48, 0x83, 0x64, 0x4f, 0x7f]), 0), 429);
    // Plain ASCII '401' (0x48, 0x03, '4', '0', '1')
    assert.equal(VoidHpack.decodeStatus(Buffer.from([0x48, 0x03, 0x34, 0x30, 0x31]), 0), 401);

    const wire = new VoidWire({
      host: '127.0.0.1',
      port: addr.port,
      servername: 'localhost',
      cipherProfile: 'fastmode',
      rejectUnauthorized: false,
      reconnectDelayMs: 0
    });
    await wire.connect();
    const bigRes = await wire.send({ path: '/big-wire', authority: 'localhost' });
    assert.equal(bigRes.status, 200);
    assert.equal(bigRes.body.length, 120 * 1024);

    // 3. VoidWirePool
    const wirePool = new VoidWirePool({
      host: '127.0.0.1',
      port: addr.port,
      servername: 'localhost',
      connections: 2,
      rejectUnauthorized: false,
      reconnectDelayMs: 0
    });
    await wirePool.connect();
    const pRes = await wirePool.send({ path: '/dedupe', authority: 'localhost' });
    assert.equal(pRes.status, 200);
    assert.equal(pRes.json().void, 'ok');

    // 4. server.health()
    const health = server.health();
    assert.equal(health.status, 'healthy');
    assert.equal(health.engine, 'voidh2');
    assert.ok(health.memoryRssMb > 0);

    wirePool.close();
    wire.close();
    await client.close();
    await server.close();
  });
});
