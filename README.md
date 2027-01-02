# voidh2

**Zero-dependency Node.js HTTP/2 networking engine built from scratch over `Buffer`, `node:tls`, and `node:net` (no `node:http2` / `nghttp2`) — by [voidsociety](https://github.com/v0idsociety).**

---

## What Is voidh2?

`voidh2` is a standalone, production-grade networking library that implements **RFC 9113 (HTTP/2)** and **RFC 7541 (HPACK)** directly at the binary `Buffer` level over raw `node:tls` and `node:net` sockets rather than wrapping Node.js's built-in `node:http2` (`nghttp2`) bindings.

Alongside its custom protocol engine, `voidh2` ships the surrounding production infrastructure in a single zero-dependency package:

- **From-Scratch HTTP/2 Engine (`src/void-h2.js`, `src/void-hpack.js`, `src/void-constants.js`)** — 9-byte binary frame parser/serializer, `HEADERS` + `CONTINUATION` fragmentation/reassembly, full 257-symbol RFC 7541 Huffman encoder/decoder, HPACK dynamic table with `sensitiveHeaders` (never-indexed) support, bidirectional `WINDOW_UPDATE` flow control, `PING`, `GOAWAY`, `RST_STREAM`, and Server Push (`PUSH_PROMISE`).
- **Server & Pre-Compiled Router (`src/void-server.js`, `src/void-router.js`)** — TLS (`node:tls`) and cleartext h2c (`node:net`), `allowHTTP1` ALPN fallback bridge for HTTP/1.1 clients, `sendFile` (`ETag` / `304` / `206` byte ranges), `readMultipart`, `readJson` schema validation, `sse()`, `earlyHints()`, `pushJson()` / `pushAsset()`, and `acceptExtendedConnect()`.
- **Resilient Client & Connection Pool (`src/void-client.js`)** — Multi-session pooling (`warmup()`, `leastLoaded` / `roundRobin`), automatic `GOAWAY` / `REFUSED_STREAM` retries, request deduplication (`dedupe`), hedged requests (`hedgeAfterMs`), `VoidCircuitBreaker`, `AbortSignal`, and `responseType: 'stream'`.
- **Direct Binary Wire Engine (`src/void-wire.js`)** — `VoidWire` and `VoidWirePool` for compiling pre-encoded HPACK frame batches (`compile()` / `fire()`) into a single `socket.write()` burst, plus Promise-based `send()` with automatic flow control.
- **Hardware-Aware TLS (`src/void-tls.js`)** — `VOID_CIPHERS` (`VOID_TLS13_AES128_AEAD`, `VOID_TLS13_CHACHA20_AEAD`, `VOID_TLS13_AES256_AEAD`), CPU-aware AES-NI vs. ChaCha20 priority (`detectCpuCipherPriority()`), `X25519` ECDH, automated TLS Session Ticket rotation, timing-safe HMAC-SHA256 (`signPayload()` / `verifyPayload()`), and pure-JS `createSelfSignedCert()`.
- **Protection, Caching, Telemetry & Scaling (`src/void-shield.js`, `src/void-cache.js`, `src/void-telemetry.js`, `src/void-tuner.js`, `src/void-cluster.js`)** — `VoidShield` (token-bucket rate limiting + Rapid Reset `RST_STREAM` flood mitigation), `VoidCache` (memory-bounded LRU + TTL + pre-compressed `br`/`gzip` + `304`), `VoidTelemetry` (P50/P95/P99 latency & RPS), `VoidAdaptiveTuner`, and `VoidCluster` + `VoidHardware`.

---

## Installation

```bash
npm install voidh2
```

- **Requirements:** Node.js `>= 18.0.0`
- **Dependencies:** `0` (zero third-party runtime dependencies, dual ESM/CJS exports, full TypeScript definitions in `types/voidh2.d.ts`)

---

## How to Use

### 1. TLS HTTP/2 Server (Router, Cache, Shield, CORS, Health)

```js
import {
  VoidServer,
  VoidTLS,
  VoidCache,
  voidCors,
  voidSecurityHeaders
} from 'voidh2';

const tls = VoidTLS.createSelfSignedCert({ altNames: ['localhost', '127.0.0.1'] });
const cache = new VoidCache({ ttlMs: 30_000, maxTotalBytes: 32 * 1024 * 1024 });

const server = new VoidServer({
  preset: 'voidHyper',
  tls: { ...tls, cipherProfile: 'fastmode' },
  allowHTTP1: true, // Accept HTTP/1.1 clients via ALPN fallback
  shield: { rateLimit: 300, windowMs: 10_000, maxResetsPerWindow: 50 },
  adaptive: true
});

server.use(voidCors({ origin: '*' }), voidSecurityHeaders());

server.get('/health', (ctx) => ctx.voidOk(server.health()));

server.get('/feed', cache.middleware(), (ctx) => {
  ctx.json({ items: ['void', 'society'], ts: Date.now() });
});

server.post('/users', async (ctx) => {
  const body = await ctx.readJson({
    required: ['email'],
    types: { email: 'string', age: 'number' }
  });
  await ctx.voidOk(body, 201);
});

const { address, port } = await server.listen(8443, '127.0.0.1');
console.log(`voidh2 listening on https://${address}:${port}`);
```

> Omit `tls` to start the server in **cleartext `h2c`** (HTTP/2 over raw TCP) mode.

### 2. Resilient HTTP/2 Client (`VoidClient` & `VoidPool`)

```js
import { VoidClient, VoidPool } from 'voidh2';

const client = new VoidClient('https://127.0.0.1:8443', {
  preset: 'voidHyper',
  tls: { rejectUnauthorized: false },
  maxConnections: 4,
  loadBalance: 'roundRobin',
  dedupe: true,       // Coalesces concurrent identical GET/HEAD requests into one flight
  hedgeAfterMs: 25,   // Dispatches a hedged backup request if primary exceeds 25ms
  circuitBreaker: { failureThreshold: 5, resetTimeoutMs: 10_000 }
});

await client.warmup(4);

const res = await client.get('/health');
console.log(res.status, res.json());
console.log(client.stats());

await client.close();

// Multi-origin connection pool
const pool = new VoidPool({ tls: { rejectUnauthorized: false } });
const feed = await pool.request('https://127.0.0.1:8443/feed');
await pool.close();
```

### 3. Direct Binary Frame Dispatch (`VoidWire` & `VoidWirePool`)

Pre-compile HPACK-encoded request batches and flush them in a single `socket.write()` call:

```js
import { VoidWire } from 'voidh2';

const wire = new VoidWire({
  host: '127.0.0.1',
  port: 8443,
  servername: 'localhost',
  cipherProfile: 'fastmode',
  rejectUnauthorized: false
});

await wire.connect();

// Promise-based single request with automatic WINDOW_UPDATE
const single = await wire.send({
  method: 'GET',
  path: '/health',
  authority: 'localhost'
});
console.log(single.status, single.json());

// Pre-compiled zero-allocation burst
const batch = wire.compile({
  method: 'POST',
  path: '/users',
  authority: 'localhost',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ email: 'alp@v0idsociety.dev', age: 25 }),
  count: 10
});
wire.fire(batch);

wire.close();
```

### 4. Maximum-Throughput Mode (`config.fastest`)

`config.fastest` switches servers, clients, and `VoidWire` instances into a zero-copy, zero-overhead fast path (8 MiB stream window, 32 MiB connection window, 128 KiB max frame size, 512 KB ping-pong TX slabs, bounded HPACK header block decoding cache, single-socket HTTP/2 multiplexing, and no per-request timers/telemetry/shield overhead):

```js
import { config, VoidServer, VoidClient, VoidWire } from 'voidh2';

// Pass fastest config options (with optional overrides)
const server = new VoidServer(config.fastest({ tls }));
const client = new VoidClient('https://127.0.0.1:8443', config.fastest({
  tls: { rejectUnauthorized: false, servername: 'localhost' }
}));
const wire = new VoidWire(config.fastest({
  host: '127.0.0.1',
  port: 8443,
  servername: 'localhost',
  rejectUnauthorized: false
}));

// Or enable on an existing instance
config.fastest(server);

// Or enable globally for all newly created instances
config.fastest(true);
```

### 5. Pre-HPACK Templates (`VoidHpack.prepare` & `clone` / `setEncoded`)

Pre-encode static request headers into HPACK `Buffer`s once at startup and clone or selectively update only individual headers without re-encoding static fields:

```js
import { VoidHpack } from 'voidh2';

const base = VoidHpack.prepare({
  method: 'PATCH',
  path: '/api/v9/guilds/123/vanity-url',
  authority: 'example.com',
  headers: {
    authorization: 'token',
    'x-auth-token': 'initial',
    'content-type': 'application/json'
  }
});

// Inherits pre-encoded HPACK Buffers from `base` without re-encoding static headers
const reqTpl = base.clone({ body: JSON.stringify({ code: 'void' }) });

// Encode a dynamic header once and reuse its HPACK Buffer across cloned templates
base.set('x-auth-token', 'rotated');
const encodedToken = base.getEncoded('x-auth-token');
reqTpl.setEncoded('x-auth-token', encodedToken, 'rotated');

wire.fire(reqTpl);
```

### 6. Multi-Core Clustering (`VoidCluster` & `VoidHardware`)

```js
import { VoidCluster, VoidHardware, VoidShield, VoidServer } from 'voidh2';

const hw = VoidHardware.profile();
const sharedShield = new VoidShield({ rateLimit: 500 });
const cluster = new VoidCluster({ workers: hw.recommendedWorkers }).attachShield(sharedShield);

await cluster.start(async () => {
  const server = new VoidServer({ preset: 'voidHyper' });
  server.use(async (ctx, next) => {
    const remaining = await VoidCluster.consumeShared(ctx.authority || 'global', sharedShield);
    if (remaining < 0) return ctx.send('Too Many Requests', 429);
    await next();
  });
  await server.listen(8080, '0.0.0.0');
});
```

---

## Configuration Profiles

### `VoidPresets` (HTTP/2 Tuning Profiles)

| Preset | Aliases | Purpose |
|---|---|---|
| `default` | `voidStandard`, `standard` | Balanced defaults for general APIs and web services |
| `fast` | `voidHyper`, `highThroughput` | Expanded flow-control windows (2 MiB) and high concurrency (2048 streams) |
| `fastest` | `voidFastest` | Extreme throughput profile (8 MiB window, 4096 streams, zero-copy TX, minimal overhead) |
| `lowlatency` | `voidZeroLatency`, `lowLatency` | Tuned for responsive, low-latency multiplexed RPCs |
| `strict` | `voidFortress`, `hardened` | Tight limits, aligned padding, and strict header validation for public edges |
| `stream` | `voidStream`, `streaming` | Large stream buffers (4 MiB) and `enableConnectProtocol: true` |

### `VOID_CIPHER_PROFILES` (TLS Profiles)

- `fastmode` (`voidUltraFast`) — Selects AES-128-GCM or ChaCha20 priority based on CPU hardware acceleration (AES-NI / ARMv8 Crypto).
- `strict` (`voidQuantumHardened`) — TLS 1.3 only (`TLS_AES_256_GCM_SHA384` + `TLS_CHACHA20_POLY1305_SHA256`).
- `chacha` (`voidChaChaEdge`) — ChaCha20-Poly1305 prioritized TLS 1.2/1.3.
- `compat` (`voidCompatible`) — Broad client compatibility with automatic ECDH curve selection.

---

## When Should You Use voidh2?

### Ideal Use Cases

1. **High-Concurrency APIs & Microservices:** Services multiplexing hundreds of concurrent streams over persistent TLS/TCP connections that benefit from request deduplication (`dedupe`) and hedged requests (`hedgeAfterMs`) to cut tail latency.
2. **Direct Protocol Control Without `node:http2` / `nghttp2`:** Workloads requiring full visibility and control over HPACK encoding, `WINDOW_UPDATE` flow control, frame fragmentation, or pre-compiled binary bursts (`VoidWire`).
3. **Zero-Dependency Production Stacks:** Teams wanting routing, compression, caching, rate limiting, circuit breaking, and P50/P95/P99 telemetry in one self-contained package without third-party dependency sprawl.
4. **Internal Cleartext `h2c` & Dual-Protocol Edge Servers:** Internal service-to-service `h2c` links, or TLS edge servers serving both HTTP/2 and legacy HTTP/1.1 clients (`allowHTTP1: true`).
5. **Built-In Protocol-Level Flood Protection:** Public-facing services needing Rapid Reset (`RST_STREAM`) mitigation, header flood caps, and memory-bounded rate limits/caches out of the box.

### When Not to Use It

- **HTTP/3 (QUIC / UDP) requirements:** `voidh2` implements HTTP/2 over TCP/TLS (with optional HTTP/1.1 fallback); it does not implement QUIC or HTTP/3.
- **Simple one-off HTTP/1.1 scripts:** For occasional standalone requests in a CLI script, Node.js's built-in `fetch()` is simpler; `voidh2` is built for persistent multiplexed servers, connection pools, and high-throughput clients.

---

## Module Architecture

| File | Responsibility |
|---|---|
| `src/void-constants.js` | RFC 9113 frame types, flags, error codes, and HTTP/2 constants |
| `src/void-hpack.js` | RFC 7541 HPACK static/dynamic table and full Huffman codec |
| `src/void-h2.js` | `VoidH2Stream`, `VoidH2Session`, `VoidServerSession`, `VoidClientSession` |
| `src/void-core.js` | `VoidPresets`, `VoidSettings`, validation, and `packSettings` / `unpackSettings` |
| `src/void-tls.js` | `VoidTLS`, `VOID_CIPHERS`, ticket rotation, HMAC signing, `createSelfSignedCert` |
| `src/void-server.js` | `VoidServer` / `VoidH2Server` (`tls` / `net` server and HTTP/1.1 bridge) |
| `src/void-router.js` | `VoidRouter`, `VoidContext`, `voidCors`, `voidSecurityHeaders`, `sendFile`, SSE |
| `src/void-client.js` | `VoidClient`, `VoidPool`, `VoidCircuitBreaker`, `dedupe`, and `hedgeAfterMs` |
| `src/void-wire.js` | `VoidWire` and `VoidWirePool` zero-allocation binary burst engine |
| `src/void-shield.js` | `VoidShield` rate limiting, header flood, and Rapid Reset protection |
| `src/void-cache.js` | `VoidCache` LRU + TTL + `br`/`gzip` + `ETag` response cache |
| `src/void-codec.js` | Brotli, Gzip, and Deflate compression/decompression helpers |
| `src/void-telemetry.js` | Ring-buffer P50/P95/P99 latency and RPS telemetry |
| `src/void-tuner.js` | Runtime adaptive HTTP/2 flow-control and concurrency tuner |
| `src/void-cluster.js` | `VoidCluster` and `VoidHardware` multi-core worker orchestration |
| `src/void-errors.js` | `VoidH2Error` and `HttpError` structured error classes |

---

## License

MIT © 2026 [voidsociety](https://github.com/v0idsociety)
