# Changelog

All notable changes to `voidh2` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.2] - 2026-12-28

### Changed
- Updated package author and license metadata to `voidsociety` while keeping repository links intact.

## [1.1.1] - 2026-12-28

### Fixed
- `VoidHpack.decodeStatus`: Added RFC 7541 Huffman digit decoding for status codes (`401`, `403`, `429`, `502`, `503`, etc.).
- `VoidHpack.encodeHeaders`: Added RFC 7541 static table indexing for common headers.
- `VoidWire`: Switched partial frame RX slicing to zero-copy `subarray` views.

## [1.1.0] - 2026-12-28

### Added
- **`VoidWire` & `VoidHpack` (`src/void-wire.js`)**: Direct binary HTTP/2 wire client over raw `node:tls` (bypassing `nghttp2`), featuring pre-compiled HPACK frame batches (`wire.compile()` / `wire.fire()`), TLS session resumption, `setNoDelay(true)`, and zero-allocation stream ID patching.

## [1.0.2] - 2026-12-28

### Fixed
- Pointed `repository`, `bugs`, and `homepage` in `package.json` to `https://github.com/alpbabaz/voidh2`.

## [1.0.1] - 2026-12-28

### Changed
- Updated repository, homepage, and organization GitHub links to `v0idsociety`.

## [1.0.0] - 2026-12-28

### Added
- Initial release of `voidh2` by `voidsociety`.
- **Core Engine (`src/void-core.js`, `src/void-codec.js`, `src/void-errors.js`)**: `VoidSettings`, `VoidPresets` (`voidStandard`, `voidHyper`, `voidZeroLatency`, `voidFortress`, `voidStream`), `VoidConstants`, `VoidH2Error`, `VoidHttpError`, and `br`/`gzip`/`deflate` codec.
- **Security & TLS (`src/void-tls.js`, `src/void-shield.js`)**: `VoidTLS` with `VOID_CIPHERS`, `VOID_CIPHER_PROFILES`, `X25519` ECDH, automated Session Ticket rotation, HMAC-SHA256 signing, in-memory `createSelfSignedCert()`, and `VoidShield` rate-limit / flood protection.
- **Server & Router (`src/void-server.js`, `src/void-router.js`)**: `VoidServer`, `VoidRouter` with pre-compiled middleware pipelines, `VoidContext` (`voidOk`, `sendFile` with `ETag`/`304`/`206`, `readMultipart`, `sse`, `earlyHints`, `pushAsset`, `pushJson`, `acceptExtendedConnect`), and `allowHTTP1` fallback bridge.
- **Client & Resilience (`src/void-client.js`)**: `VoidClient`, `VoidPool`, `VoidCircuitBreaker`, `warmup()`, `leastLoaded` / `roundRobin` load balancing, `AbortSignal`, and `responseType: 'stream'`.
- **Scaling & Telemetry (`src/void-cache.js`, `src/void-cluster.js`, `src/void-tuner.js`, `src/void-telemetry.js`)**: `VoidCache` (memory-bounded LRU+TTL), `VoidCluster` + `VoidHardware` (multi-core orchestration & IPC `VoidShield`), `VoidAdaptiveTuner`, and `VoidTelemetry` (P50/P95/P99 & RPS).
- Dual ESM/CJS exports and full TypeScript definitions (`types/voidh2.d.ts`).
