# voidh2

**Advanced, zero-dependency Node.js multiplexed networking engine by [voidsociety](https://github.com/voidsociety) (created by `alp`).**

`voidh2` is a standalone, production-grade Node.js networking library designed for modern multiplexed services, combining an advanced server, pre-compiled router, hardware-aware TLS engine, protocol shield, in-memory cache, adaptive flow-control tuner, multi-core cluster orchestrator, and resilient connection pool in a single zero-dependency package.

---

## Core Architecture

- **VoidServer & VoidRouter (`src/void-server.js`, `src/void-router.js`)** — Pre-compiled middleware and route pipelines, lazy context allocations, static file serving (`sendFile` with `ETag`, `304`, and `206` byte ranges), zero-dependency `readMultipart`, `voidOk` / structured error envelopes, SSE, Server Push (`pushAsset` / `pushJson`), Extended CONNECT (`acceptExtendedConnect`), and `allowHTTP1` fallback.
- **VoidTLS (`src/void-tls.js`)** — Hardware-aware TLS 1.3 cipher selection (`VOID_CIPHERS`: `VOID_TLS13_AES128_AEAD`, `VOID_TLS13_CHACHA20_AEAD`, `VOID_TLS13_AES256_AEAD`), `X25519` ECDH, automated TLS Session Ticket rotation, timing-safe HMAC-SHA256 signing (`signPayload` / `verifyPayload`), and in-memory `createSelfSignedCert()`.
- **VoidShield (`src/void-shield.js`)** — Stream reset flood mitigation, bounded token-bucket rate limiting (`maxBuckets` + `prune()`), and header flood protection.
- **VoidCache (`src/void-cache.js`)** — Memory-bounded LRU + TTL response cache with pre-compressed `br`/`gzip` variants and `ETag` / `304 Not Modified` negotiation.
- **VoidClient & VoidPool (`src/void-client.js`)** — Multi-session connection pooling with `warmup()`, `leastLoaded` / `roundRobin` load balancing, `VoidCircuitBreaker` (`CLOSED` / `OPEN` / `HALF_OPEN`), `AbortSignal`, and `responseType: 'stream'` for large payloads.
- **VoidCluster & VoidHardware (`src/void-cluster.js`)** — Multi-core worker orchestration with hardware-aware memory budgeting and cross-worker IPC `VoidShield` synchronization.
- **VoidAdaptiveTuner & VoidTelemetry (`src/void-tuner.js`, `src/void-telemetry.js`)** — Runtime flow-control window tuning and fixed ring-buffer P50/P95/P99 latency & RPS telemetry.

---

## Installation

```bash
npm install voidh2
```

Requires **Node.js >= 18.0.0**.

---

## Quick Start

### Server

```js
import {
  VoidServer,
  VoidTLS,
  VoidCache
} from 'voidh2';

const tls = VoidTLS.createSelfSignedCert();
const cache = new VoidCache({ ttlMs: 30_000 });

const server = new VoidServer({
  preset: 'voidHyper',
  tls: {
    ...tls,
    cipherProfile: 'voidUltraFast'
  },
  shield: { rateLimit: 300, windowMs: 10_000 },
  adaptive: true
});

server.get('/health', (ctx) => ctx.voidOk({ metrics: server.metrics() }));

server.get('/feed', cache.middleware(), (ctx) => {
  ctx.json({ items: ['void', 'society'], ts: Date.now() });
});

const { address, port } = await server.listen(8443);
console.log(`voidh2 listening on https://${address}:${port}`);
```

### Client

```js
import { VoidClient } from 'voidh2';

const client = new VoidClient('https://localhost:8443', {
  preset: 'voidHyper',
  tls: { rejectUnauthorized: false },
  maxConnections: 4,
  loadBalance: 'roundRobin',
  circuitBreaker: { failureThreshold: 5, resetTimeoutMs: 10_000 }
});

await client.warmup(4);

const res = await client.get('/health');
console.log(res.status, res.json());
console.log(client.stats());

await client.close();
```

---

## Profiles (`VoidPresets`)

- `voidStandard` — Balanced configuration for general workloads
- `voidHyper` — Expanded flow-control windows, frame sizes, and session memory for heavy APIs
- `voidZeroLatency` — Tuned for responsive multiplexed streams
- `voidFortress` — Strict limits for public-facing edge deployments
- `voidStream` — Extended buffers and Extended CONNECT support for long-lived streams

---

## License

MIT © 2026 [alp (voidsociety)](https://github.com/voidsociety)
