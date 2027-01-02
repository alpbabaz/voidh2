import tls from 'node:tls';
import net from 'node:net';
import zlib from 'node:zlib';
import { EventEmitter } from 'node:events';
import { H2Constants as constants } from './void-constants.js';
import { VoidClientSession } from './void-h2.js';
import { VOID_CIPHER_PROFILES, clearVerifiedEndpoint, getSharedClientContext, getVerifiedEndpoint, lookupCachedHost, recordVerifiedEndpoint, resolveVoidCiphers } from './void-tls.js';
import { config, resolveH2Config } from './void-core.js';
import { VoidHpackTemplate } from './void-hpack.js';
import { decompressBuffer } from './void-codec.js';
import { VoidH2Error } from './void-errors.js';

const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE']);
const EMPTY_BUF = Buffer.alloc(0);

class VoidResponse {
  constructor(status, headers, body) {
    this.status = status;
    this.ok = status >= 200 && status < 300;
    this.headers = headers;
    this.body = body;
  }

  text() {
    return this.body.toString('utf8');
  }

  json() {
    return this.body.length ? JSON.parse(this.body.toString('utf8')) : null;
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class VoidCircuitBreaker {
  constructor(options = {}) {
    this.failureThreshold = options.failureThreshold ?? 5;
    this.resetTimeoutMs = options.resetTimeoutMs ?? 10_000;
    this.state = 'CLOSED';
    this.failures = 0;
    this.openedAt = 0;
  }

  canExecute() {
    if (this.state === 'CLOSED') return true;
    if (this.state === 'OPEN') {
      if (Date.now() - this.openedAt >= this.resetTimeoutMs) {
        this.state = 'HALF_OPEN';
        return true;
      }
      return false;
    }
    return true;
  }

  recordSuccess() {
    this.failures = 0;
    this.state = 'CLOSED';
  }

  recordFailure() {
    this.failures += 1;
    if (this.failures >= this.failureThreshold || this.state === 'HALF_OPEN') {
      this.state = 'OPEN';
      this.openedAt = Date.now();
    }
  }
}

export class VoidH2Client extends EventEmitter {
  constructor(origin, options = {}) {
    super();
    this.origin = new URL(origin).origin;
    this._url = new URL(this.origin);
    const isFastest = Boolean(
      options.fastest ||
      options.preset === 'fastest' ||
      options.preset === 'voidFastest' ||
      config._fastestDefault
    );
    const { settings, session } = resolveH2Config(
      options.preset ?? (isFastest ? 'fastest' : 'standard'),
      options.settings,
      options.sessionOptions
    );
    this._fastest = isFastest;
    this.settings = settings;
    this.sessionOptions = session;
    this.tls = options.tls ?? {};
    this.maxConnections = options.maxConnections ?? (isFastest ? 1 : 4);
    this.loadBalance = options.loadBalance ?? 'leastLoaded';
    this._rrIndex = 0;
    this.timeout = options.timeout ?? (isFastest ? 0 : 30_000);
    this.retries = options.retries ?? (isFastest ? 0 : 2);
    this.dedupe = options.dedupe ?? false;
    this.hedgeAfterMs = options.hedgeAfterMs ?? 0;
    this.pingInterval = options.pingInterval ?? (isFastest ? 0 : 30_000);
    this.defaultHeaders = isFastest && !options.headers
      ? { 'user-agent': 'voidh2/1.0' }
      : {
          'accept-encoding': 'br, gzip, deflate',
          'user-agent': 'voidh2/1.0 (voidsociety)',
          ...options.headers
        };
    if (options.preset === 'chrome' || options.preset === 'browser' || options.preset === 'voidBrowser') {
      if (!options.headers?.['user-agent'] && !options.headers?.['User-Agent']) {
        delete this.defaultHeaders['user-agent'];
      }
    }

    this.circuitBreaker = options.circuitBreaker
      ? new VoidCircuitBreaker(typeof options.circuitBreaker === 'object' ? options.circuitBreaker : {})
      : null;

    this._pool = [];
    this._closed = false;
    this._savedTlsSession = null;
    this._cachedTlsBase = null;
    this._stats = { requests: 0, failures: 0, deduped: 0, hedged: 0 };
    this._inflight = new Map();
    this._fastTplCache = new Map();
  }

  enableFastest() {
    this._fastest = true;
    this.loadBalance = 'leastLoaded';
    this.timeout = 0;
    this.retries = 0;
    this.pingInterval = 0;
    return this;
  }

  _createSessionEntry() {
    const isHttps = this._url.protocol === 'https:';
    const host = this._url.hostname;
    const port = Number(this._url.port) || (isHttps ? 443 : 80);

    let socket;
    if (isHttps) {
      let base = this._cachedTlsBase;
      if (base === null) {
        const { cipherProfile, ciphers, servername, ...restTls } = this.tls;
        const profile = cipherProfile
          ? (VOID_CIPHER_PROFILES[cipherProfile] ?? VOID_CIPHER_PROFILES.fastmode)
          : null;
        const resolvedMin = restTls.minVersion ?? profile?.minVersion;
        const resolvedMax = restTls.maxVersion ?? profile?.maxVersion;
        const resolvedCiphers = ciphers ? resolveVoidCiphers(ciphers) : profile?.ciphers();
        const resolvedCurve = restTls.ecdhCurve ?? profile?.ecdhCurve ?? 'auto';
        const resolvedALPN = restTls.ALPNProtocols ?? profile?.ALPNProtocols ?? ['h2'];
        const sharedCtx = getSharedClientContext({
          ...restTls,
          minVersion: resolvedMin,
          maxVersion: resolvedMax,
          ciphers: resolvedCiphers,
          ecdhCurve: resolvedCurve
        });
        base = {
          host,
          port,
          ALPNProtocols: resolvedALPN,
          ...(sharedCtx ? { secureContext: sharedCtx } : {}),
          ...(resolvedMin ? { minVersion: resolvedMin } : {}),
          ...(resolvedMax ? { maxVersion: resolvedMax } : {}),
          ...(resolvedCiphers ? { ciphers: resolvedCiphers } : {}),
          ...(resolvedCurve ? { ecdhCurve: resolvedCurve } : {}),
          highWaterMark: restTls.highWaterMark ?? (this._fastest ? 262144 : 131072),
          lookup: restTls.lookup ?? lookupCachedHost,
          ...restTls
        };
        if (servername !== undefined) {
          base.servername = servername;
        } else if (!net.isIP(host)) {
          base.servername = host;
        }
        this._cachedTlsBase = base;
      }

      const verified = getVerifiedEndpoint(host, port);
      const tlsOpts = verified !== null
        ? {
            ...base,
            host: verified.address,
            family: verified.family,
            autoSelectFamily: false,
            ...(this._savedTlsSession && base.session === undefined ? { session: this._savedTlsSession } : {})
          }
        : (this._savedTlsSession && base.session === undefined ? { ...base, session: this._savedTlsSession } : base);
      let tcpConnected = false;
      socket = tls.connect(tlsOpts);
      socket.once('connect', () => {
        tcpConnected = true;
        if (socket.remoteAddress) recordVerifiedEndpoint(host, port, socket.remoteAddress, socket.remoteFamily);
      });
      socket.once('error', () => {
        if (!tcpConnected) clearVerifiedEndpoint(host, port);
      });
      socket.on('session', (sess) => {
        this._savedTlsSession = sess;
      });
    } else {
      const verified = getVerifiedEndpoint(host, port);
      let tcpConnected = false;
      socket = net.connect(verified !== null
        ? {
            host: verified.address,
            port,
            family: verified.family,
            autoSelectFamily: false,
            highWaterMark: this._fastest ? 262144 : 131072
          }
        : {
            host,
            port,
            highWaterMark: this._fastest ? 262144 : 131072,
            lookup: lookupCachedHost
          });
      socket.once('connect', () => {
        tcpConnected = true;
        if (socket.remoteAddress) recordVerifiedEndpoint(host, port, socket.remoteAddress, socket.remoteFamily);
      });
      socket.once('error', () => {
        if (!tcpConnected) clearVerifiedEndpoint(host, port);
      });
    }

    const sessOpts = isHttps && (this._cachedTlsBase?.ALPNProtocols?.length === 1 && this._cachedTlsBase.ALPNProtocols[0] === 'h2')
      ? { ...this.sessionOptions, _earlyPreface: true }
      : this.sessionOptions;
    const session = new VoidClientSession(socket, this.settings, sessOpts);

    const entry = {
      session,
      activeStreams: 0,
      draining: false,
      pingTimer: null
    };

    if (this.pingInterval > 0) {
      entry.pingTimer = setInterval(() => {
        if (session.destroyed || session.closed) return;
        try {
          session.ping((err) => {
            if (err && !session.destroyed) {
              entry.draining = true;
            }
          });
        } catch {
          entry.draining = true;
        }
      }, this.pingInterval);
      entry.pingTimer.unref?.();
    }

    session.on('goaway', () => {
      entry.draining = true;
    });

    session.on('error', (err) => {
      entry.draining = true;
      this.emit('sessionError', err, session);
    });

    session.on('close', () => {
      if (entry.pingTimer) clearInterval(entry.pingTimer);
      const idx = this._pool.indexOf(entry);
      if (idx !== -1) this._pool.splice(idx, 1);
    });

    this._pool.push(entry);
    return entry;
  }

  async warmup(count = this.maxConnections) {
    const target = Math.min(this.maxConnections, Math.max(1, count));
    const needed = target - this._pool.length;
    if (needed <= 0) return;
    const entries = Array.from({ length: needed }, () => this._createSessionEntry());
    await Promise.all(
      entries.map(
        (e) =>
          new Promise((resolve) => {
            if (e.session.destroyed || e.session.closed) return resolve();
            e.session.once('connect', resolve);
            e.session.once('error', resolve);
          })
      )
    );
  }

  _acquireSessionEntry() {
    if (this._closed) {
      throw new VoidH2Error('VoidH2Client is closed', { code: 'CLIENT_CLOSED' });
    }

    const pool = this._pool;
    const len = pool.length;
    if (len === 1 && this.maxConnections === 1) {
      const only = pool[0];
      const s = only.session;
      if (!only.draining && !s.destroyed && !s.closed && only.activeStreams < (s.remoteSettings?.maxConcurrentStreams ?? 100)) {
        return only;
      }
    }
    let activeCount = 0;
    let best = null;

    if (this.loadBalance === 'roundRobin') {
      if (len < this.maxConnections) {
        return this._createSessionEntry();
      }
      const start = this._rrIndex;
      for (let i = 0; i < len; i++) {
        const entry = pool[(start + i) % len];
        const s = entry.session;
        if (entry.draining || s.destroyed || s.closed) continue;
        const limit = s.remoteSettings?.maxConcurrentStreams ?? 100;
        if (entry.activeStreams < limit) {
          this._rrIndex = (start + i + 1) >>> 0;
          return entry;
        }
      }
    }

    for (let i = 0; i < len; i++) {
      const entry = pool[i];
      const s = entry.session;
      if (entry.draining || s.destroyed || s.closed) continue;
      const limit = s.remoteSettings?.maxConcurrentStreams ?? 100;
      if (entry.activeStreams < limit) {
        activeCount += 1;
        if (best === null || entry.activeStreams < best.activeStreams) {
          best = entry;
        }
      }
    }

    if (len < this.maxConnections && (activeCount === 0 || (best !== null && best.activeStreams > 0))) {
      return this._createSessionEntry();
    }

    if (best !== null) {
      return best;
    }

    return this._createSessionEntry();
  }

  ping() {
    const entry = this._acquireSessionEntry();
    return new Promise((resolve, reject) => {
      entry.session.ping((err, duration) => {
        if (err) reject(err);
        else resolve(duration);
      });
    });
  }

  openStream(options = {}) {
    const entry = this._acquireSessionEntry();
    const prepared = options.prepared;
    if (prepared) {
      let bodyOverride;
      if (options.body !== undefined) {
        if (options.body === null) {
          bodyOverride = null;
        } else if (Buffer.isBuffer(options.body)) {
          bodyOverride = options.body;
        } else if (options.body instanceof Uint8Array) {
          bodyOverride = Buffer.from(options.body.buffer, options.body.byteOffset, options.body.byteLength);
        } else if (typeof options.body === 'object') {
          bodyOverride = Buffer.from(JSON.stringify(options.body), 'utf8');
        } else {
          bodyOverride = Buffer.from(String(options.body), 'utf8');
        }
      }
      const entry = this._acquireSessionEntry();
      if (this._fastest && timeoutMs === 0 && !options.signal && !prepared.indexed) {
        return new Promise((resolve, reject) => {
          entry.activeStreams += 1;
          let doneCalled = false;
          entry.session._fastPreparedFastest(prepared, bodyOverride, (err, resHeaders, rawBody) => {
            if (doneCalled) return;
            doneCalled = true;
            entry.activeStreams = Math.max(0, entry.activeStreams - 1);
            if (err) {
              reject(err);
              return;
            }
            const status = Number(resHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
            const enc = resHeaders['content-encoding'];
            if (!enc || enc === 'identity' || rawBody.length === 0) {
              resolve(new VoidResponse(status, resHeaders, rawBody));
              return;
            }
            decompressBuffer(rawBody, enc).then(
              (body) => resolve(new VoidResponse(status, resHeaders, body)),
              reject
            );
          });
        });
      }
      return new Promise((resolve, reject) => {
        entry.activeStreams += 1;
        let doneCalled = false;
        entry.session._fastPrepared(prepared, bodyOverride, timeoutMs, options.signal, (err, resHeaders, rawBody) => {
          if (doneCalled) return;
          doneCalled = true;
          entry.activeStreams = Math.max(0, entry.activeStreams - 1);
          if (err) {
            reject(err);
            return;
          }
          const status = Number(resHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
          const enc = resHeaders['content-encoding'];
          if (!enc || enc === 'identity' || rawBody.length === 0) {
            resolve(new VoidResponse(status, resHeaders, rawBody));
            return;
          }
          decompressBuffer(rawBody, enc).then(
            (body) => resolve(new VoidResponse(status, resHeaders, body)),
            reject
          );
        });
      });
    }

    const method = (options.method ?? 'GET').toUpperCase();
    const path = options.path ?? '/';

    const scheme = this._url.protocol === 'https:' ? 'https' : 'http';
    const reqHeaders = {
      [constants.HTTP2_HEADER_METHOD]: method,
      [constants.HTTP2_HEADER_AUTHORITY]: this._url.host,
      [constants.HTTP2_HEADER_SCHEME]: scheme,
      [constants.HTTP2_HEADER_PATH]: path,
      ...this.defaultHeaders,
      ...options.headers
    };

    entry.activeStreams += 1;
    const stream = entry.session.request(reqHeaders);

    if (options.priority && typeof stream.priority === 'function') {
      stream.priority(options.priority);
    }

    stream.once('close', () => {
      entry.activeStreams = Math.max(0, entry.activeStreams - 1);
    });

    return stream;
  }

  prepare(spec = {}) {
    const method = (spec.method ?? 'GET').toUpperCase();
    const path = spec.path ?? '/';
    const scheme = spec.scheme ?? (this._url.protocol === 'https:' ? 'https' : 'http');
    const authority = spec.authority ?? this._url.host;
    return new VoidHpackTemplate({
      method,
      path,
      scheme,
      authority,
      headers: {
        ...this.defaultHeaders,
        ...spec.headers
      },
      body: spec.body,
      huffman: spec.huffman,
      indexed: spec.indexed,
      sensitive: spec.sensitive,
      count: spec.count
    });
  }

  sendPrepared(prepared, options = {}) {
    if (this._fastest && options && Object.keys(options).length === 0 && !this.circuitBreaker && !this.dedupe && this.hedgeAfterMs === 0 && this.retries === 0) {
      return this._sendFastPrepared(prepared, undefined);
    }
    return this.request({
      ...options,
      method: prepared.method,
      path: prepared.path,
      prepared
    });
  }

  _getFastTemplate(method, path) {
    const key = `${method}\0${path}`;
    let tpl = this._fastTplCache.get(key);
    if (tpl === undefined) {
      if (this._fastTplCache.size >= 512) {
        const oldest = this._fastTplCache.keys().next().value;
        if (oldest !== undefined) this._fastTplCache.delete(oldest);
      }
      tpl = this.prepare({ method, path });
      this._fastTplCache.set(key, tpl);
    }
    return tpl;
  }

  _sendFastPrepared(prepared, bodyOverride) {
    const entry = this._acquireSessionEntry();
    return new Promise((resolve, reject) => {
      entry.activeStreams += 1;
      let doneCalled = false;
      entry.session._fastPreparedFastest(prepared, bodyOverride, (err, resHeaders, rawBody) => {
        if (doneCalled) return;
        doneCalled = true;
        entry.activeStreams = Math.max(0, entry.activeStreams - 1);
        if (err) {
          reject(err);
          return;
        }
        const status = Number(resHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
        const enc = resHeaders['content-encoding'];
        if (!enc || enc === 'identity' || rawBody.length === 0) {
          resolve(new VoidResponse(status, resHeaders, rawBody));
          return;
        }
        decompressBuffer(rawBody, enc).then(
          (body) => resolve(new VoidResponse(status, resHeaders, body)),
          reject
        );
      });
    });
  }

  _fastGet(path = '/') {
    this._stats.requests += 1;
    const tpl = this._getFastTemplate('GET', path);
    return this._sendFastPrepared(tpl, undefined);
  }

  request(options = {}) {
    if (
      this._fastest &&
      !this.circuitBreaker &&
      !this.dedupe &&
      !options.dedupe &&
      this.hedgeAfterMs === 0 &&
      !options.hedgeAfterMs &&
      this.retries === 0 &&
      !options.retries
    ) {
      this._stats.requests += 1;
      return this._executeOnce(options);
    }
    return this._requestSlow(options);
  }

  async _requestSlow(options = {}) {
    if (this.circuitBreaker && !this.circuitBreaker.canExecute()) {
      throw new VoidH2Error(`VoidCircuitBreaker is OPEN for ${this.origin}`, {
        code: 'CIRCUIT_OPEN',
        http2Code: constants.NGHTTP2_REFUSED_STREAM
      });
    }

    const method = (options.method ?? options.prepared?.method ?? 'GET').toUpperCase();
    const shouldDedupe = (options.dedupe ?? this.dedupe) && (method === 'GET' || method === 'HEAD') && !options.responseType && !options.stream;

    if (shouldDedupe) {
      const key = `${method}:${options.path ?? '/'}`;
      const existing = this._inflight.get(key);
      if (existing) {
        this._stats.deduped += 1;
        return existing;
      }
      const p = this._dispatchRequest(options, method).finally(() => {
        this._inflight.delete(key);
      });
      this._inflight.set(key, p);
      return p;
    }

    return this._dispatchRequest(options, method);
  }

  async _dispatchRequest(options, method) {
    this._stats.requests += 1;
    const maxRetries = options.retries ?? (IDEMPOTENT_METHODS.has(method) ? this.retries : 1);
    const hedgeMs = options.hedgeAfterMs ?? this.hedgeAfterMs;

    let lastError;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        const res = hedgeMs > 0 && IDEMPOTENT_METHODS.has(method) && !options.responseType && !options.stream
          ? await this._executeHedged(options, hedgeMs)
          : await this._executeOnce(options);
        if (this.circuitBreaker) {
          if (res.status >= 500) this.circuitBreaker.recordFailure();
          else this.circuitBreaker.recordSuccess();
        }
        return res;
      } catch (err) {
        lastError = err;
        const guaranteedUnprocessed =
          err?.http2Code === constants.NGHTTP2_REFUSED_STREAM ||
          err?.code === 'ERR_HTTP2_GOAWAY_SESSION';
        const retryable =
          guaranteedUnprocessed ||
          (IDEMPOTENT_METHODS.has(method) && (
            err?.code === 'ERR_HTTP2_SESSION_ERROR' ||
            err?.code === 'ECONNRESET'
          ));

        if (!retryable || attempt === maxRetries || options.signal?.aborted) {
          this._stats.failures += 1;
          this.circuitBreaker?.recordFailure();
          throw err;
        }
        const backoff = Math.min(1000, 50 * 2 ** attempt) + Math.floor(Math.random() * 25);
        await sleep(backoff);
      }
    }
    this._stats.failures += 1;
    this.circuitBreaker?.recordFailure();
    throw lastError;
  }

  _executeHedged(options, hedgeMs) {
    const ac1 = new AbortController();
    const ac2 = new AbortController();
    if (options.signal) {
      if (options.signal.aborted) return this._executeOnce(options);
      const onParentAbort = () => { ac1.abort(); ac2.abort(); };
      options.signal.addEventListener('abort', onParentAbort, { once: true });
    }

    return new Promise((resolve, reject) => {
      let done = false;
      let hedgeTimer = null;
      let pending = 1;
      let firstErr = null;

      const finish = (err, res, winnerAc, loserAc) => {
        if (done) return;
        if (!err) {
          done = true;
          if (hedgeTimer) clearTimeout(hedgeTimer);
          loserAc.abort();
          resolve(res);
          return;
        }
        firstErr = firstErr ?? err;
        pending -= 1;
        if (pending === 0 && !hedgeTimer) {
          done = true;
          reject(firstErr);
        }
      };

      this._executeOnce({ ...options, signal: ac1.signal }).then(
        (res) => finish(null, res, ac1, ac2),
        (err) => finish(err, null, ac1, ac2)
      );

      hedgeTimer = setTimeout(() => {
        hedgeTimer = null;
        if (done) return;
        pending += 1;
        this._stats.hedged += 1;
        this._executeOnce({ ...options, signal: ac2.signal }).then(
          (res) => finish(null, res, ac2, ac1),
          (err) => finish(err, null, ac2, ac1)
        );
      }, hedgeMs);
      hedgeTimer.unref?.();
    });
  }

  stats() {
    return {
      origin: this.origin,
      activeSessions: this._pool.filter((e) => !e.session.destroyed && !e.session.closed).length,
      activeStreams: this._pool.reduce((acc, e) => acc + e.activeStreams, 0),
      requests: this._stats.requests,
      failures: this._stats.failures,
      deduped: this._stats.deduped,
      hedged: this._stats.hedged,
      circuitState: this.circuitBreaker ? this.circuitBreaker.state : 'DISABLED'
    };
  }

  _executeOnce(options) {
    const timeoutMs = options.timeout ?? this.timeout;
    const prepared = options.prepared;
    if (prepared && !options.responseType && !options.stream && !options.onPush && !options.onEarlyHints) {
      let bodyOverride;
      if (options.body !== undefined) {
        if (options.body === null) {
          bodyOverride = null;
        } else if (Buffer.isBuffer(options.body)) {
          bodyOverride = options.body;
        } else if (options.body instanceof Uint8Array) {
          bodyOverride = Buffer.from(options.body.buffer, options.body.byteOffset, options.body.byteLength);
        } else if (typeof options.body === 'object') {
          bodyOverride = Buffer.from(JSON.stringify(options.body), 'utf8');
        } else {
          bodyOverride = Buffer.from(String(options.body), 'utf8');
        }
      }
      const entry = this._acquireSessionEntry();
      if (this._fastest && timeoutMs === 0 && !options.signal && !prepared.indexed) {
        return new Promise((resolve, reject) => {
          entry.activeStreams += 1;
          let doneCalled = false;
          entry.session._fastPreparedFastest(prepared, bodyOverride, (err, resHeaders, rawBody) => {
            if (doneCalled) return;
            doneCalled = true;
            entry.activeStreams = Math.max(0, entry.activeStreams - 1);
            if (err) {
              reject(err);
              return;
            }
            const status = Number(resHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
            const enc = resHeaders['content-encoding'];
            if (!enc || enc === 'identity' || rawBody.length === 0) {
              resolve(new VoidResponse(status, resHeaders, rawBody));
              return;
            }
            decompressBuffer(rawBody, enc).then(
              (body) => resolve(new VoidResponse(status, resHeaders, body)),
              reject
            );
          });
        });
      }
      return new Promise((resolve, reject) => {
        entry.activeStreams += 1;
        let doneCalled = false;
        entry.session._fastPrepared(prepared, bodyOverride, timeoutMs, options.signal, (err, resHeaders, rawBody) => {
          if (doneCalled) return;
          doneCalled = true;
          entry.activeStreams = Math.max(0, entry.activeStreams - 1);
          if (err) {
            reject(err);
            return;
          }
          const status = Number(resHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
          const enc = resHeaders['content-encoding'];
          if (!enc || enc === 'identity' || rawBody.length === 0) {
            resolve(new VoidResponse(status, resHeaders, rawBody));
            return;
          }
          decompressBuffer(rawBody, enc).then(
            (body) => resolve(new VoidResponse(status, resHeaders, body)),
            reject
          );
        });
      });
    }

    const method = (options.method ?? 'GET').toUpperCase();
    const path = options.path ?? '/';
    const hasCustomHeaders = options.headers !== undefined;
    const hasBody = options.body !== undefined && options.body !== null;

    if (
      this._fastest &&
      !hasCustomHeaders &&
      !hasBody &&
      timeoutMs === 0 &&
      !options.signal &&
      !options.responseType &&
      !options.stream &&
      !options.onPush &&
      !options.onEarlyHints
    ) {
      const tpl = this._getFastTemplate(method, path);
      return this._sendFastPrepared(tpl, undefined);
    }

    let payload = null;

    const scheme = this._url.protocol === 'https:' ? 'https' : 'http';
    let reqHeaders;
    if (!hasCustomHeaders && !hasBody) {
      reqHeaders = {
        [constants.HTTP2_HEADER_METHOD]: method,
        [constants.HTTP2_HEADER_AUTHORITY]: this._url.host,
        [constants.HTTP2_HEADER_SCHEME]: scheme,
        [constants.HTTP2_HEADER_PATH]: path,
        ...this.defaultHeaders
      };
    } else {
      reqHeaders = {
        [constants.HTTP2_HEADER_METHOD]: method,
        [constants.HTTP2_HEADER_AUTHORITY]: this._url.host,
        [constants.HTTP2_HEADER_SCHEME]: scheme,
        [constants.HTTP2_HEADER_PATH]: path,
        ...this.defaultHeaders,
        ...options.headers
      };
      if (hasBody) {
        if (Buffer.isBuffer(options.body)) {
          payload = options.body;
        } else if (options.body instanceof Uint8Array) {
          payload = Buffer.from(options.body.buffer, options.body.byteOffset, options.body.byteLength);
        } else if (typeof options.body === 'object') {
          payload = Buffer.from(JSON.stringify(options.body), 'utf8');
          if (!reqHeaders['content-type']) reqHeaders['content-type'] = 'application/json';
        } else {
          payload = Buffer.from(String(options.body), 'utf8');
        }
        reqHeaders['content-length'] = String(payload.length);
      }
    }

    const entry = this._acquireSessionEntry();
    const isStreamMode = options.responseType === 'stream' || options.stream === true;

    if (!isStreamMode && !options.onPush && !options.onEarlyHints && typeof entry.session._fastRequest === 'function') {
      return new Promise((resolve, reject) => {
        entry.activeStreams += 1;
        let doneCalled = false;
        entry.session._fastRequest(reqHeaders, payload, timeoutMs, options.signal, (err, resHeaders, rawBody) => {
          if (doneCalled) return;
          doneCalled = true;
          entry.activeStreams = Math.max(0, entry.activeStreams - 1);
          if (err) {
            reject(err);
            return;
          }
          const status = Number(resHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
          const enc = resHeaders['content-encoding'];
          if (!enc || enc === 'identity' || rawBody.length === 0) {
            resolve(new VoidResponse(status, resHeaders, rawBody));
            return;
          }
          decompressBuffer(rawBody, enc).then(
            (body) => resolve(new VoidResponse(status, resHeaders, body)),
            reject
          );
        });
      });
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      let onAbort = null;
      const done = (err, res) => {
        if (settled) return;
        settled = true;
        if (options.signal && onAbort) {
          options.signal.removeEventListener('abort', onAbort);
        }
        if (err) reject(err);
        else resolve(res);
      };

      entry.activeStreams += 1;
      const streamHasBody = payload !== null && payload.length > 0;
      const stream = entry.session.request(reqHeaders, { endStream: !streamHasBody });

      if (options.priority && typeof stream.priority === 'function') {
        stream.priority(options.priority);
      }

      if (options.onPush) {
        entry.session.once('stream', (pushedStream, pushHeaders) => {
          options.onPush(pushedStream, pushHeaders);
        });
      }

      if (timeoutMs > 0) {
        stream.setTimeout(timeoutMs, () => {
          if (!stream.destroyed) stream.close(constants.NGHTTP2_CANCEL);
          done(
            new VoidH2Error(`HTTP/2 request timed out after ${timeoutMs}ms`, {
              code: 'REQUEST_TIMEOUT',
              http2Code: constants.NGHTTP2_CANCEL
            })
          );
        });
      }

      if (options.signal) {
        if (options.signal.aborted) {
          stream.close(constants.NGHTTP2_CANCEL);
          done(new VoidH2Error('Request aborted', { code: 'ABORT_ERR', http2Code: constants.NGHTTP2_CANCEL }));
          return;
        }
        onAbort = () => {
          if (!stream.destroyed) stream.close(constants.NGHTTP2_CANCEL);
          done(new VoidH2Error('Request aborted', { code: 'ABORT_ERR', http2Code: constants.NGHTTP2_CANCEL }));
        };
        options.signal.addEventListener('abort', onAbort, { once: true });
      }

      let resHeaders = {};
      const chunks = isStreamMode ? null : [];

      if (options.onEarlyHints) {
        stream.on('headers', (h) => {
          if (Number(h[constants.HTTP2_HEADER_STATUS]) === 103) {
            options.onEarlyHints(h);
          }
        });
      }

      stream.on('response', (h) => {
        resHeaders = h;
        if (isStreamMode) {
          const status = Number(h[constants.HTTP2_HEADER_STATUS] ?? 200);
          const enc = String(h['content-encoding'] ?? '').toLowerCase().trim();
          let outStream = stream;
          if (enc === 'br') outStream = stream.pipe(zlib.createBrotliDecompress());
          else if (enc === 'gzip' || enc === 'x-gzip') outStream = stream.pipe(zlib.createGunzip());
          else if (enc === 'deflate') outStream = stream.pipe(zlib.createInflate());

          done(null, {
            status,
            ok: status >= 200 && status < 300,
            headers: h,
            stream: outStream
          });
        }
      });

      if (!isStreamMode) {
        stream.on('data', (chunk) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });

        const finalize = (body) => {
          const status = Number(resHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
          done(null, new VoidResponse(status, resHeaders, body));
        };

        stream.on('end', () => {
          const rawBody = chunks.length === 1
            ? chunks[0]
            : chunks.length === 0
              ? EMPTY_BUF
              : Buffer.concat(chunks);
          chunks.length = 0;

          const enc = resHeaders['content-encoding'];
          if (!enc || enc === 'identity' || rawBody.length === 0) {
            finalize(rawBody);
            return;
          }
          decompressBuffer(rawBody, enc).then(finalize, (err) => done(err));
        });
      }

      stream.on('error', (err) => {
        if (chunks) chunks.length = 0;
        done(err);
      });

      stream.on('close', () => {
        entry.activeStreams = Math.max(0, entry.activeStreams - 1);
        if (!settled && stream.rstCode && stream.rstCode !== constants.NGHTTP2_NO_ERROR) {
          done(
            new VoidH2Error(`Stream reset with code ${stream.rstCode}`, {
              code: 'H2_STREAM_RESET',
              http2Code: stream.rstCode
            })
          );
        }
      });

      if (streamHasBody) {
        stream.end(payload);
      }
    });
  }

  get(path, opts) {
    if (opts === undefined && this._fastest && !this.circuitBreaker && !this.dedupe && this.hedgeAfterMs === 0 && this.retries === 0) {
      return this._fastGet(path);
    }
    return this.request({ ...opts, method: 'GET', path });
  }
  head(path, opts = {}) { return this.request({ ...opts, method: 'HEAD', path }); }
  delete(path, opts = {}) { return this.request({ ...opts, method: 'DELETE', path }); }
  post(path, body, opts = {}) { return this.request({ ...opts, method: 'POST', path, body }); }
  put(path, body, opts = {}) { return this.request({ ...opts, method: 'PUT', path, body }); }
  patch(path, body, opts = {}) { return this.request({ ...opts, method: 'PATCH', path, body }); }

  async close() {
    this._closed = true;
    await Promise.all(
      this._pool.map(
        (entry) =>
          new Promise((resolve) => {
            if (entry.pingTimer) clearInterval(entry.pingTimer);
            if (entry.session.destroyed || entry.session.closed) {
              resolve();
              return;
            }
            entry.session.close(() => resolve());
          })
      )
    );
    this._pool = [];
  }
}

export class VoidH2Pool {
  constructor(defaultOptions = {}) {
    this.defaultOptions = defaultOptions;
    this.clients = new Map();
  }

  for(originOrUrl, overrides) {
    const origin = new URL(originOrUrl).origin;
    let client = this.clients.get(origin);
    if (!client) {
      client = new VoidH2Client(origin, { ...this.defaultOptions, ...overrides });
      this.clients.set(origin, client);
    }
    return client;
  }

  request(url, options = {}) {
    const parsed = new URL(url);
    const client = this.for(parsed.origin);
    return client.request({
      ...options,
      path: `${parsed.pathname}${parsed.search}`
    });
  }

  async close() {
    await Promise.all([...this.clients.values()].map((c) => c.close()));
    this.clients.clear();
  }
}

export function createClient(origin, options) {
  return new VoidH2Client(origin, options);
}

export function createPool(options) {
  return new VoidH2Pool(options);
}

export const VoidClient = VoidH2Client;
export const VoidPool = VoidH2Pool;
