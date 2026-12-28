import http2 from 'node:http2';
import zlib from 'node:zlib';
import { EventEmitter } from 'node:events';
import { resolveH2Config } from './void-core.js';
import { decompressBuffer } from './void-codec.js';
import { VoidH2Error } from './void-errors.js';

const { constants } = http2;

const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE']);
const EMPTY_BUF = Buffer.alloc(0);

/**
 * Monomorphic HTTP/2 response wrapper avoiding per-request closure allocations.
 */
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

/**
 * voidsociety Circuit Breaker for resilient HTTP/2 upstream origins.
 * States: CLOSED (normal) -> OPEN (fast-fail) -> HALF_OPEN (probe recovery).
 */
export class VoidCircuitBreaker {
  /**
   * @param {object} [options]
   * @param {number} [options.failureThreshold=5]
   * @param {number} [options.resetTimeoutMs=10000]
   */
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
    return true; // HALF_OPEN probe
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

/**
 * High-performance HTTP/2 client with session pooling, `MAX_CONCURRENT_STREAMS` awareness,
 * automatic `GOAWAY` recovery, `PING` health checks, retries, and response decompression.
 */
export class VoidH2Client extends EventEmitter {
  /**
   * @param {string|URL} origin - Target origin (e.g., `https://localhost:8443` or `http://127.0.0.1:8080`).
   * @param {object} [options]
   * @param {'standard'|'highThroughput'|'lowLatency'|'hardened'|'streaming'} [options.preset='standard']
   * @param {import('../types/index.js').H2Settings} [options.settings]
   * @param {import('../types/index.js').H2SessionOptions} [options.sessionOptions]
   * @param {object} [options.tls] - Extra TLS connect options (`ca`, `rejectUnauthorized`, `cert`, `key`, etc.).
   * @param {number} [options.maxConnections=4] - Maximum concurrent HTTP/2 sessions to this origin.
   * @param {number} [options.timeout=30000] - Default request timeout in ms.
   * @param {number} [options.retries=2] - Max retries on `REFUSED_STREAM` / `GOAWAY` / transient errors.
   * @param {number} [options.pingInterval=30000] - Background PING keep-alive interval in ms (0 to disable).
   * @param {Record<string, string>} [options.headers] - Default headers sent with every request.
   */
  constructor(origin, options = {}) {
    super();
    this.origin = new URL(origin).origin;
    const { settings, session } = resolveH2Config(
      options.preset ?? 'standard',
      options.settings,
      options.sessionOptions
    );
    this.settings = settings;
    this.sessionOptions = session;
    this.tls = options.tls ?? {};
    this.maxConnections = options.maxConnections ?? 4;
    this.loadBalance = options.loadBalance ?? 'leastLoaded';
    this._rrIndex = 0;
    this.timeout = options.timeout ?? 30_000;
    this.retries = options.retries ?? 2;
    this.dedupe = options.dedupe ?? false;
    this.hedgeAfterMs = options.hedgeAfterMs ?? 0;
    this.pingInterval = options.pingInterval ?? 30_000;
    this.defaultHeaders = {
      'accept-encoding': 'br, gzip, deflate',
      'user-agent': 'voidh2/1.0 (voidsociety)',
      ...options.headers
    };

    this.circuitBreaker = options.circuitBreaker
      ? new VoidCircuitBreaker(typeof options.circuitBreaker === 'object' ? options.circuitBreaker : {})
      : null;

    /** @type {Array<{ session: import('node:http2').ClientHttp2Session, activeStreams: number, draining: boolean, pingTimer: NodeJS.Timeout|null }>} */
    this._pool = [];
    this._closed = false;
    this._stats = { requests: 0, failures: 0, deduped: 0, hedged: 0 };
    /** @type {Map<string, Promise<VoidResponse>>} */
    this._inflight = new Map();
  }

  _createSessionEntry() {
    const session = http2.connect(this.origin, {
      settings: this.settings,
      ...this.sessionOptions,
      ...this.tls
    });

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

  /**
   * Pre-warms `count` HTTP/2 sessions in parallel so the first requests incur zero handshake latency.
   * @param {number} [count=this.maxConnections]
   */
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

    const active = [];
    for (const entry of this._pool) {
      const s = entry.session;
      if (entry.draining || s.destroyed || s.closed) continue;
      const limit = s.remoteSettings?.maxConcurrentStreams ?? 100;
      if (entry.activeStreams < limit) {
        active.push(entry);
      }
    }

    // If all existing sessions are busy and we have room, scale out a new session
    if (
      this._pool.length < this.maxConnections &&
      (active.length === 0 || active.every((e) => e.activeStreams > 0))
    ) {
      return this._createSessionEntry();
    }

    if (active.length > 0) {
      if (this.loadBalance === 'roundRobin') {
        const picked = active[this._rrIndex % active.length];
        this._rrIndex = (this._rrIndex + 1) >>> 0;
        return picked;
      }
      // leastLoaded
      let best = active[0];
      for (let i = 1; i < active.length; i++) {
        if (active[i].activeStreams < best.activeStreams) best = active[i];
      }
      return best;
    }

    return this._createSessionEntry();
  }

  /**
   * Sends a PING frame on an active session and returns the round-trip time in milliseconds.
   * @returns {Promise<number>}
   */
  ping() {
    const entry = this._acquireSessionEntry();
    return new Promise((resolve, reject) => {
      entry.session.ping((err, duration) => {
        if (err) reject(err);
        else resolve(duration);
      });
    });
  }

  /**
   * Opens a raw `ClientHttp2Stream` for custom streaming or Server-Sent Events consumption.
   * @param {object} options
   * @param {string} [options.path='/']
   * @param {string} [options.method='GET']
   * @param {Record<string, string|number|string[]>} [options.headers]
   * @param {{ weight?: number, parent?: number, exclusive?: boolean }} [options.priority]
   */
  openStream(options = {}) {
    const entry = this._acquireSessionEntry();
    const method = (options.method ?? 'GET').toUpperCase();
    const path = options.path ?? '/';

    const reqHeaders = {
      [constants.HTTP2_HEADER_METHOD]: method,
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

  /**
   * Performs an HTTP/2 request with automatic retries, decompression, and timeout handling.
   *
   * @param {object} options
   * @param {string} [options.path='/']
   * @param {string} [options.method='GET']
   * @param {Record<string, string|number|string[]>} [options.headers]
   * @param {string|Buffer|Uint8Array|object|null} [options.body]
   * @param {number} [options.timeout]
   * @param {AbortSignal} [options.signal]
   * @param {number} [options.retries]
   * @param {{ weight?: number, parent?: number, exclusive?: boolean }} [options.priority]
   * @param {(headers: object) => void} [options.onEarlyHints]
   * @param {(stream: import('node:http2').ClientHttp2Stream, headers: object) => void} [options.onPush]
   */
  async request(options = {}) {
    if (this.circuitBreaker && !this.circuitBreaker.canExecute()) {
      throw new VoidH2Error(`VoidCircuitBreaker is OPEN for ${this.origin}`, {
        code: 'CIRCUIT_OPEN',
        http2Code: constants.NGHTTP2_REFUSED_STREAM
      });
    }

    const method = (options.method ?? 'GET').toUpperCase();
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
    const maxRetries = options.retries ?? (IDEMPOTENT_METHODS.has(method) ? this.retries : 0);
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
        const retryable =
          err?.http2Code === constants.NGHTTP2_REFUSED_STREAM ||
          err?.code === 'ERR_HTTP2_GOAWAY_SESSION' ||
          err?.code === 'ERR_HTTP2_SESSION_ERROR' ||
          err?.code === 'ECONNRESET';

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

  /**
   * Returns live client pool and circuit-breaker telemetry.
   */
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
    const method = (options.method ?? 'GET').toUpperCase();
    const path = options.path ?? '/';
    const timeoutMs = options.timeout ?? this.timeout;

    let payload = null;
    const hasCustomHeaders = options.headers !== undefined;
    const hasBody = options.body !== undefined && options.body !== null;

    let reqHeaders;
    if (!hasCustomHeaders && !hasBody) {
      reqHeaders = {
        [constants.HTTP2_HEADER_METHOD]: method,
        [constants.HTTP2_HEADER_PATH]: path,
        ...this.defaultHeaders
      };
    } else {
      reqHeaders = {
        [constants.HTTP2_HEADER_METHOD]: method,
        [constants.HTTP2_HEADER_PATH]: path,
        ...this.defaultHeaders,
        ...options.headers
      };
      if (hasBody) {
        if (Buffer.isBuffer(options.body) || options.body instanceof Uint8Array) {
          payload = Buffer.from(options.body);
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
      const stream = entry.session.request(reqHeaders);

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
      const isStreamMode = options.responseType === 'stream' || options.stream === true;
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
          if (!enc || enc === 'identity') {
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

      if (payload && payload.length > 0) {
        stream.end(payload);
      } else {
        stream.end();
      }
    });
  }

  get(path, opts = {}) { return this.request({ ...opts, method: 'GET', path }); }
  head(path, opts = {}) { return this.request({ ...opts, method: 'HEAD', path }); }
  delete(path, opts = {}) { return this.request({ ...opts, method: 'DELETE', path }); }
  post(path, body, opts = {}) { return this.request({ ...opts, method: 'POST', path, body }); }
  put(path, body, opts = {}) { return this.request({ ...opts, method: 'PUT', path, body }); }
  patch(path, body, opts = {}) { return this.request({ ...opts, method: 'PATCH', path, body }); }

  /**
   * Gracefully closes all pooled HTTP/2 sessions.
   * @returns {Promise<void>}
   */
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

/**
 * Multi-origin HTTP/2 connection pool manager.
 */
export class VoidH2Pool {
  /**
   * @param {ConstructorParameters<typeof VoidH2Client>[1]} [defaultOptions={}]
   */
  constructor(defaultOptions = {}) {
    this.defaultOptions = defaultOptions;
    /** @type {Map<string, VoidH2Client>} */
    this.clients = new Map();
  }

  /**
   * Returns (or creates) a pooled `VoidH2Client` for the given origin.
   * @param {string|URL} originOrUrl
   * @param {ConstructorParameters<typeof VoidH2Client>[1]} [overrides]
   * @returns {VoidH2Client}
   */
  for(originOrUrl, overrides) {
    const origin = new URL(originOrUrl).origin;
    let client = this.clients.get(origin);
    if (!client) {
      client = new VoidH2Client(origin, { ...this.defaultOptions, ...overrides });
      this.clients.set(origin, client);
    }
    return client;
  }

  /**
   * Sends a request to a full URL using the appropriate pooled origin client.
   * @param {string|URL} url
   * @param {Parameters<VoidH2Client['request']>[0]} [options]
   */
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
