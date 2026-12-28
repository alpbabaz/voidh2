import http2 from 'node:http2';
import { EventEmitter } from 'node:events';
import { resolveH2Config, validateSettings } from './void-core.js';
import { buildServerTlsOptions, createTicketKeys } from './void-tls.js';
import { HttpError, VoidH2Error } from './void-errors.js';
import { H2Context, Router } from './void-router.js';
import { VoidShield } from './void-shield.js';
import { VoidTelemetry } from './void-telemetry.js';
import { VoidAdaptiveTuner } from './void-tuner.js';

const { constants } = http2;

/**
 * Production-grade HTTP/2 server built on Node.js `node:http2` with full settings tuning,
 * automatic PING keep-alives, flood protection, graceful GOAWAY shutdown, and metrics.
 */
export class VoidH2Server extends EventEmitter {
  /**
   * @param {object} [options]
   * @param {'standard'|'highThroughput'|'lowLatency'|'hardened'|'streaming'} [options.preset='standard']
   * @param {import('../types/index.js').H2Settings} [options.settings]
   * @param {import('../types/index.js').H2SessionOptions} [options.sessionOptions]
   * @param {object} [options.tls] - TLS options (`key`, `cert`, `pfx`, etc.). Omit for h2c cleartext.
   * @param {boolean} [options.allowHTTP1=false] - Enable HTTP/1.1 fallback on TLS ALPN.
   * @param {Router} [options.router] - Custom Router instance.
   * @param {number} [options.pingInterval=30000] - Keep-alive PING interval in ms (0 to disable).
   * @param {number} [options.pingTimeout=10000] - PING ack timeout in ms before closing dead session.
   * @param {number} [options.idleTimeout=60000] - Idle session timeout in ms (0 to disable).
   * @param {number} [options.requestTimeout=30000] - Per-stream request timeout in ms (0 to disable).
   * @param {number} [options.maxBodySize=10485760] - Max request body size in bytes (10 MiB).
   * @param {{ enabled?: boolean, threshold?: number, level?: number }} [options.compression]
   * @param {(err: Error, ctx: H2Context) => void|Promise<void>} [options.onError]
   */
  constructor(options = {}) {
    super();

    const { settings, session } = resolveH2Config(
      options.preset ?? 'standard',
      options.settings,
      options.sessionOptions
    );

    this.settings = settings;
    this.sessionOptions = session;
    this.isSecure = Boolean(options.tls);
    this.allowHTTP1 = Boolean(options.allowHTTP1);
    this.router = options.router ?? new Router();
    this.pingInterval = options.pingInterval ?? 30_000;
    this.pingTimeout = options.pingTimeout ?? 10_000;
    this.idleTimeout = options.idleTimeout ?? 60_000;
    this.requestTimeout = options.requestTimeout ?? 30_000;
    this.ticketRotationInterval = options.ticketRotationInterval ?? 1_800_000; // 30 min
    this.maxBodySize = options.maxBodySize ?? 10 * 1024 * 1024;
    this.compression = { enabled: true, threshold: 16384, ...options.compression };
    this.poweredBy = options.poweredBy ?? true;
    this.onError = options.onError;

    this.telemetry = new VoidTelemetry();
    this.shield = options.shield === false
      ? null
      : new VoidShield(typeof options.shield === 'object' ? options.shield : {});
    this.tuner = options.adaptive
      ? new VoidAdaptiveTuner(this, typeof options.adaptive === 'object' ? options.adaptive : {})
      : null;

    if (this.shield && options.shield) {
      this.router.use(this.shield.middleware());
    }

    /** @type {Set<import('node:http2').ServerHttp2Session>} */
    this.sessions = new Set();
    /** @type {Map<import('node:http2').ServerHttp2Session, { pingRttMs: number|null, timer: NodeJS.Timeout|null }>} */
    this._sessionMeta = new Map();

    this._metrics = {
      activeSessions: 0,
      totalSessions: 0,
      activeStreams: 0,
      totalRequests: 0,
      totalErrors: 0,
      bytesIn: 0,
      bytesOut: 0
    };

    // RFC 9113 Section 8.4: A server MUST NOT send SETTINGS_ENABLE_PUSH = 1.
    const serverH2Settings = { ...this.settings };
    if (serverH2Settings.enablePush === true) {
      delete serverH2Settings.enablePush;
    }

    const serverOptions = {
      settings: serverH2Settings,
      ...this.sessionOptions,
      allowHTTP1: this.allowHTTP1
    };

    if (this.isSecure) {
      const tlsOpts = buildServerTlsOptions(options.tls, this.allowHTTP1);
      this.raw = http2.createSecureServer({ ...tlsOpts, ...serverOptions });
      if (this.ticketRotationInterval > 0 && typeof this.raw.setTicketKeys === 'function') {
        this._ticketTimer = setInterval(() => {
          try {
            this.raw.setTicketKeys(createTicketKeys());
          } catch {
            // ignore if server closing
          }
        }, this.ticketRotationInterval);
        this._ticketTimer.unref?.();
      }
    } else {
      this.raw = http2.createServer(serverOptions);
    }

    this._onBytesIn = (n) => { this._metrics.bytesIn += n; };
    this._onBytesOut = (n) => { this._metrics.bytesOut += n; };

    this._bindServerEvents();
  }

  // Convenience router delegation
  use(...args) { this.router.use(...args); return this; }
  group(...args) { this.router.group(...args); return this; }
  get(...args) { this.router.get(...args); return this; }
  post(...args) { this.router.post(...args); return this; }
  put(...args) { this.router.put(...args); return this; }
  patch(...args) { this.router.patch(...args); return this; }
  delete(...args) { this.router.delete(...args); return this; }
  head(...args) { this.router.head(...args); return this; }
  options(...args) { this.router.options(...args); return this; }
  connect(...args) { this.router.on('CONNECT', ...args); return this; }
  all(...args) { this.router.all(...args); return this; }

  _bindServerEvents() {
    this.raw.on('session', (session) => {
      this.sessions.add(session);
      this._metrics.activeSessions = this.sessions.size;
      this._metrics.totalSessions += 1;

      const meta = { pingRttMs: null, timer: null };
      this._sessionMeta.set(session, meta);

      if (this.shield) {
        this.shield.attachSession(session, (reason) => {
          this.emit('shieldTrip', { reason, session });
        });
      }

      if (this.idleTimeout > 0) {
        session.setTimeout(this.idleTimeout, () => {
          if (!session.destroyed) {
            session.goaway(constants.NGHTTP2_NO_ERROR);
            session.close();
          }
        });
      }

      if (this.pingInterval > 0) {
        meta.timer = setInterval(() => {
          if (session.destroyed || session.closed) return;
          let timedOut = false;
          const pingTimer = setTimeout(() => {
            timedOut = true;
            if (!session.destroyed) {
              session.destroy(
                new VoidH2Error('HTTP/2 PING timeout', {
                  code: 'PING_TIMEOUT',
                  http2Code: constants.NGHTTP2_SETTINGS_TIMEOUT
                })
              );
            }
          }, this.pingTimeout);
          pingTimer.unref?.();

          try {
            session.ping((err, duration) => {
              clearTimeout(pingTimer);
              if (timedOut || err) return;
              meta.pingRttMs = duration;
              this.emit('ping', { duration, session });
            });
          } catch {
            clearTimeout(pingTimer);
          }
        }, this.pingInterval);
        meta.timer.unref?.();
      }

      session.on('error', (err) => {
        this._metrics.totalErrors += 1;
        this.emit('sessionError', err, session);
      });

      session.on('goaway', (errorCode, lastStreamID, opaqueData) => {
        this.emit('goaway', { errorCode, lastStreamID, opaqueData, session });
      });

      session.on('close', () => {
        if (meta.timer) clearInterval(meta.timer);
        this._sessionMeta.delete(session);
        this.sessions.delete(session);
        this._metrics.activeSessions = this.sessions.size;
      });

      this.emit('session', session);
    });

    this.raw.on('stream', (stream, headers) => {
      this._handleStream(stream, headers);
    });

    if (this.allowHTTP1) {
      this.raw.on('request', (req, res) => {
        if (req.httpVersionMajor < 2) {
          this._handleHttp1Request(req, res);
        }
      });
    }

    this.raw.on('error', (err) => {
      this._metrics.totalErrors += 1;
      this.emit('error', err);
    });
  }

  _handleHttp1Request(req, res) {
    const startAt = performance.now();
    this._metrics.activeStreams += 1;
    this._metrics.totalRequests += 1;

    const headers = {
      ...req.headers,
      [constants.HTTP2_HEADER_METHOD]: req.method ?? 'GET',
      [constants.HTTP2_HEADER_PATH]: req.url ?? '/',
      [constants.HTTP2_HEADER_AUTHORITY]: req.headers.host ?? '',
      [constants.HTTP2_HEADER_SCHEME]: this.isSecure ? 'https' : 'http'
    };

    // Lightweight HTTP/1.1 -> ServerHttp2Stream adapter for unified VoidRouter dispatch
    const adapterStream = {
      session: null,
      pushAllowed: false,
      get closed() { return res.writableEnded; },
      get destroyed() { return res.destroyed; },
      [Symbol.asyncIterator]() { return req[Symbol.asyncIterator](); },
      respond(outHeaders, opts) {
        const status = Number(outHeaders[constants.HTTP2_HEADER_STATUS] ?? 200);
        const clean = {};
        for (const [k, v] of Object.entries(outHeaders)) {
          if (!k.startsWith(':')) clean[k] = v;
        }
        res.writeHead(status, clean);
        if (opts?.endStream) res.end();
      },
      write(chunk) { return res.write(chunk); },
      end(chunk) { return res.end(chunk); },
      close() { if (!res.writableEnded) res.end(); },
      destroy(err) { res.destroy(err); },
      additionalHeaders() {}
    };

    res.on('close', () => {
      this._metrics.activeStreams = Math.max(0, this._metrics.activeStreams - 1);
      this.telemetry.record(performance.now() - startAt);
      ctx._release();
    });

    const ctx = new H2Context({
      stream: adapterStream,
      headers,
      compression: this.compression,
      maxBodySize: this.maxBodySize,
      poweredBy: this.poweredBy,
      onBytesIn: this._onBytesIn,
      onBytesOut: this._onBytesOut
    });

    const onFail = (err) => {
      this._metrics.totalErrors += 1;
      if (this.onError) {
        Promise.resolve(this.onError(err, ctx)).catch(() => {});
      } else {
        this._defaultErrorHandler(err, ctx);
      }
    };

    try {
      const result = this.router.handle(ctx);
      if (result && typeof result.then === 'function') {
        result.then(() => {
          if (!ctx._responded && !res.writableEnded) ctx.send('', 204);
        }, onFail);
      } else if (!ctx._responded && !res.writableEnded) {
        ctx.send('', 204);
      }
    } catch (err) {
      onFail(err);
    }
  }

  _handleStream(stream, headers) {
    const startAt = performance.now();
    this._metrics.activeStreams += 1;
    this._metrics.totalRequests += 1;

    const ctx = new H2Context({
      stream,
      headers,
      compression: this.compression,
      maxBodySize: this.maxBodySize,
      poweredBy: this.poweredBy,
      onBytesIn: this._onBytesIn,
      onBytesOut: this._onBytesOut
    });

    if (this.requestTimeout > 0) {
      stream.setTimeout(this.requestTimeout, () => {
        if (!stream.destroyed && !stream.closed) {
          stream.close(constants.NGHTTP2_CANCEL);
        }
      });
    }

    stream.on('close', () => {
      this._metrics.activeStreams = Math.max(0, this._metrics.activeStreams - 1);
      this.telemetry.record(performance.now() - startAt);
      ctx._release();
    });

    stream.on('error', (err) => {
      this._metrics.totalErrors += 1;
      this.emit('streamError', err, stream);
    });

    const onFail = (err) => {
      this._metrics.totalErrors += 1;
      if (this.onError) {
        Promise.resolve(this.onError(err, ctx)).catch(() => {});
      } else {
        this._defaultErrorHandler(err, ctx);
      }
    };

    try {
      const result = this.router.handle(ctx);
      if (result && typeof result.then === 'function') {
        result.then(() => {
          if (!ctx._responded && !stream.destroyed && !stream.closed) {
            ctx.send('', 204);
          }
        }, onFail);
      } else if (!ctx._responded && !stream.destroyed && !stream.closed) {
        ctx.send('', 204);
      }
    } catch (err) {
      onFail(err);
    }
  }

  async _defaultErrorHandler(err, ctx) {
    if (ctx._responded || ctx.stream.destroyed || ctx.stream.closed) return;
    const isHttp = err instanceof HttpError;
    const status = isHttp ? err.statusCode : 500;
    const payload = {
      ok: false,
      void: 'error',
      error: isHttp ? err.code : 'VOID_INTERNAL_ERROR',
      message: isHttp && err.expose ? err.message : 'Internal Server Error',
      ...(isHttp && err.details !== undefined ? { details: err.details } : {})
    };
    try {
      await ctx.json(payload, status);
    } catch {
      if (!ctx.stream.destroyed) {
        ctx.stream.close(constants.NGHTTP2_INTERNAL_ERROR);
      }
    }
  }

  /**
   * Dynamically updates HTTP/2 SETTINGS on the server and all active sessions.
   * @param {import('../types/index.js').H2Settings} newSettings
   */
  updateSettings(newSettings) {
    const validated = validateSettings(newSettings);
    this.settings = { ...this.settings, ...validated };
    const serverPayload = { ...validated };
    if (serverPayload.enablePush === true) {
      delete serverPayload.enablePush;
    }
    for (const session of this.sessions) {
      if (!session.destroyed && !session.closed) {
        session.settings(serverPayload);
      }
    }
    return this.settings;
  }

  /**
   * Returns a live snapshot of server connection, stream, and throughput metrics.
   */
  metrics() {
    const rtts = [];
    for (const meta of this._sessionMeta.values()) {
      if (meta.pingRttMs !== null) rtts.push(meta.pingRttMs);
    }
    const avgPingRttMs = rtts.length
      ? Number((rtts.reduce((a, b) => a + b, 0) / rtts.length).toFixed(2))
      : null;

    return {
      ...this._metrics,
      avgPingRttMs,
      latency: this.telemetry.snapshot(),
      ...(this.shield ? { shield: { ...this.shield.stats } } : {})
    };
  }

  /**
   * Returns a structured health status for load balancers and Kubernetes probes.
   */
  health() {
    const m = this.metrics();
    const rssMb = Number((process.memoryUsage().rss / 1048576).toFixed(2));
    const errorRate = m.totalRequests > 0 ? Number((m.totalErrors / m.totalRequests).toFixed(4)) : 0;
    const status = errorRate > 0.25 ? 'degraded' : 'healthy';
    return {
      status,
      engine: 'voidh2',
      uptimeSec: Number(process.uptime().toFixed(1)),
      memoryRssMb: rssMb,
      activeSessions: m.activeSessions,
      activeStreams: m.activeStreams,
      errorRate,
      latency: m.latency
    };
  }

  /**
   * Starts listening on the given port and host.
   * @param {number} [port=0]
   * @param {string} [host='127.0.0.1']
   * @returns {Promise<{ port: number, address: string, family: string }>}
   */
  listen(port = 0, host = '127.0.0.1') {
    return new Promise((resolve, reject) => {
      const onErr = (err) => reject(err);
      this.raw.once('error', onErr);
      this.raw.listen(port, host, () => {
        this.raw.off('error', onErr);
        this.tuner?.start();
        const addr = this.raw.address();
        const info = typeof addr === 'string' ? { port: 0, address: addr, family: 'unix' } : addr;
        this.emit('listening', info);
        resolve(info);
      });
    });
  }

  /**
   * Gracefully shuts down the server: stops accepting new connections, sends `GOAWAY`
   * (`NGHTTP2_NO_ERROR`) to active sessions, and waits for streams to drain before closing.
   *
   * @param {number} [timeoutMs=5000]
   * @returns {Promise<void>}
   */
  close(timeoutMs = 5000) {
    this.tuner?.stop();
    if (this._ticketTimer) {
      clearInterval(this._ticketTimer);
      this._ticketTimer = null;
    }
    return new Promise((resolve) => {
      for (const session of this.sessions) {
        if (!session.destroyed && !session.closed) {
          session.goaway(constants.NGHTTP2_NO_ERROR);
          session.close();
        }
      }

      const forceTimer = setTimeout(() => {
        for (const session of this.sessions) {
          if (!session.destroyed) session.destroy();
        }
        resolve();
      }, timeoutMs);
      forceTimer.unref?.();

      this.raw.close(() => {
        clearTimeout(forceTimer);
        this.emit('close');
        resolve();
      });
    });
  }
}

/**
 * Creates a new VoidH2Server instance.
 * @param {ConstructorParameters<typeof VoidH2Server>[0]} [options]
 */
export function createServer(options) {
  return new VoidH2Server(options);
}

export const VoidServer = VoidH2Server;
