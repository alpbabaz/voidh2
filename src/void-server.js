import tls from 'node:tls';
import net from 'node:net';
import http from 'node:http';
import { EventEmitter } from 'node:events';
import { H2Constants as constants } from './void-constants.js';
import { VoidServerSession } from './void-h2.js';
import { config, resolveH2Config, validateSettings } from './void-core.js';
import { buildServerTlsOptions, createTicketKeys } from './void-tls.js';
import { HttpError, VoidH2Error } from './void-errors.js';
import { H2Context, Router } from './void-router.js';
import { VoidShield } from './void-shield.js';
import { VoidTelemetry } from './void-telemetry.js';
import { VoidAdaptiveTuner } from './void-tuner.js';

export class VoidH2Server extends EventEmitter {
  constructor(options = {}) {
    super();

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
    this._skipTelemetry = options.telemetry === false || (isFastest && options.telemetry !== true);
    this.settings = settings;
    this.sessionOptions = session;
    this.isSecure = Boolean(options.tls);
    this.allowHTTP1 = Boolean(options.allowHTTP1);
    this.router = options.router ?? new Router();
    this.pingInterval = options.pingInterval ?? (isFastest ? 0 : 30_000);
    this.pingTimeout = options.pingTimeout ?? 10_000;
    this.idleTimeout = options.idleTimeout ?? (isFastest ? 0 : 60_000);
    this.requestTimeout = options.requestTimeout ?? (isFastest ? 0 : 30_000);
    this.ticketRotationInterval = options.ticketRotationInterval ?? 1_800_000;
    this.maxBodySize = options.maxBodySize ?? 10 * 1024 * 1024;
    this.compression = { enabled: !isFastest, threshold: 16384, ...options.compression };
    this.poweredBy = options.poweredBy ?? !isFastest;
    this.onError = options.onError;
    this._serviceHandler = typeof options.service === 'function' ? options.service : null;
    this._ctxPool = [];
    this._ctxOpts = {
      stream: null,
      headers: null,
      compression: this.compression,
      maxBodySize: this.maxBodySize,
      poweredBy: this.poweredBy
    };

    this.telemetry = new VoidTelemetry();
    const shieldEnabled = options.shield === undefined ? !isFastest : Boolean(options.shield);
    this.shield = !shieldEnabled
      ? null
      : new VoidShield(typeof options.shield === 'object' ? options.shield : {});
    this.tuner = options.adaptive
      ? new VoidAdaptiveTuner(this, typeof options.adaptive === 'object' ? options.adaptive : {})
      : null;

    if (this.shield && options.shield) {
      this.router.use(this.shield.middleware());
    }

    this.sessions = new Set();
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

    const serverH2Settings = { ...this.settings };
    if (serverH2Settings.enablePush === true) {
      delete serverH2Settings.enablePush;
    }
    this._serverH2Settings = serverH2Settings;
    this._http1Server = null;

    if (this.isSecure) {
      const tlsOpts = buildServerTlsOptions(options.tls, this.allowHTTP1);
      if (this.allowHTTP1) {
        this._http1Server = http.createServer();
      }
      this.raw = tls.createServer(tlsOpts);
      if (this.ticketRotationInterval > 0 && typeof this.raw.setTicketKeys === 'function') {
        this._ticketTimer = setInterval(() => {
          try {
            this.raw.setTicketKeys(createTicketKeys());
          } catch {

          }
        }, this.ticketRotationInterval);
        this._ticketTimer.unref?.();
      }
    } else {
      this.raw = net.createServer();
    }

    this._onBytesIn = (n) => { this._metrics.bytesIn += n; };
    this._onBytesOut = (n) => { this._metrics.bytesOut += n; };

    this._bindServerEvents();
  }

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
    if (this.isSecure) {
      this.raw.on('secureConnection', (tlsSocket) => {
        if (this.allowHTTP1 && tlsSocket.alpnProtocol && tlsSocket.alpnProtocol !== 'h2') {
          this._http1Server.emit('connection', tlsSocket);
          return;
        }
        const session = new VoidServerSession(tlsSocket, this._serverH2Settings, this.sessionOptions);
        this._attachSession(session);
      });

      this.raw.on('tlsClientError', (err) => {
        this._metrics.totalErrors += 1;
        this.emit('tlsError', err);
      });

      if (this._http1Server) {
        this._http1Server.on('request', (req, res) => {
          this._handleHttp1Request(req, res);
        });
      }
    } else {
      this.raw.on('connection', (socket) => {
        const session = new VoidServerSession(socket, this._serverH2Settings, this.sessionOptions);
        this._attachSession(session);
      });
    }

    this.raw.on('error', (err) => {
      this._metrics.totalErrors += 1;
      this.emit('error', err);
    });
  }

  _attachSession(session) {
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

    session.on('stream', (stream, headers) => {
      this._handleStream(stream, headers);
    });

    if (this._fastest && !this.shield && this.requestTimeout === 0 && this._skipTelemetry) {
      session._fastServerHandler = (stream, headers) => this._handleStreamFast(stream, headers);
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

  service(handler) {
    this._serviceHandler = handler;
    return this;
  }

  enableFastest() {
    this._fastest = true;
    this._skipTelemetry = true;
    this.pingInterval = 0;
    this.idleTimeout = 0;
    this.requestTimeout = 0;
    this.poweredBy = false;
    this.compression.enabled = false;
    this._ctxOpts.poweredBy = false;
    this.shield = null;
    for (const session of this.sessions) {
      session._fastServerHandler = (stream, headers) => this._handleStreamFast(stream, headers);
    }
    return this;
  }

  _acquireCtx(stream, headers) {
    const pool = this._ctxPool;
    if (pool.length > 0) {
      const ctx = pool.pop();
      this._ctxOpts.stream = stream;
      this._ctxOpts.headers = headers;
      return ctx._reset(this._ctxOpts);
    }
    this._ctxOpts.stream = stream;
    this._ctxOpts.headers = headers;
    return new H2Context(this._ctxOpts);
  }

  _recycleCtx(ctx, stream) {
    ctx._release();
    ctx.stream = null;
    ctx.session = null;
    ctx.headers = null;
    if (stream) stream.session._recycleStream(stream);
    if (this._ctxPool.length < 256) {
      this._ctxPool.push(ctx);
    }
  }

  _handleStreamFast(stream, headers) {
    this._metrics.activeStreams += 1;
    this._metrics.totalRequests += 1;

    const ctx = this._acquireCtx(stream, headers);
    ctx._inHandler = true;
    ctx._streamFinalized = false;

    stream._onFastFinalize = () => {
      this._metrics.activeStreams = Math.max(0, this._metrics.activeStreams - 1);
      ctx._streamFinalized = true;
      if (!ctx._inHandler) {
        this._recycleCtx(ctx, stream);
      }
    };

    try {
      const result = this._serviceHandler !== null ? this._serviceHandler(ctx) : this.router.handle(ctx);
      if (result && typeof result.then === 'function') {
        result.then(() => {
          ctx._inHandler = false;
          if (!ctx._responded && !stream.destroyed && !stream.closed) {
            ctx.send('', 204);
          }
          if (ctx._streamFinalized) {
            this._recycleCtx(ctx, stream);
          }
        }, (err) => {
          ctx._inHandler = false;
          this._metrics.totalErrors += 1;
          if (this.onError) {
            Promise.resolve(this.onError(err, ctx)).catch(() => {}).finally(() => {
              if (ctx._streamFinalized) this._recycleCtx(ctx, stream);
            });
          } else {
            this._defaultErrorHandler(err, ctx);
            if (ctx._streamFinalized) this._recycleCtx(ctx, stream);
          }
        });
      } else {
        ctx._inHandler = false;
        if (!ctx._responded && !stream.destroyed && !stream.closed) {
          ctx.send('', 204);
        }
        if (ctx._streamFinalized) {
          this._recycleCtx(ctx, stream);
        }
      }
    } catch (err) {
      ctx._inHandler = false;
      this._metrics.totalErrors += 1;
      if (this.onError) {
        Promise.resolve(this.onError(err, ctx)).catch(() => {}).finally(() => {
          if (ctx._streamFinalized) this._recycleCtx(ctx, stream);
        });
      } else {
        this._defaultErrorHandler(err, ctx);
        if (ctx._streamFinalized) this._recycleCtx(ctx, stream);
      }
    }
  }

  _handleStream(stream, headers) {
    if (this._fastest && this._skipTelemetry && this.requestTimeout === 0) {
      this._handleStreamFast(stream, headers);
      return;
    }
    const startAt = this._skipTelemetry ? 0 : performance.now();
    this._metrics.activeStreams += 1;
    this._metrics.totalRequests += 1;

    const ctx = new H2Context({
      stream,
      headers,
      compression: this.compression,
      maxBodySize: this.maxBodySize,
      poweredBy: this.poweredBy,
      onBytesIn: this._skipTelemetry ? undefined : this._onBytesIn,
      onBytesOut: this._skipTelemetry ? undefined : this._onBytesOut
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
      if (!this._skipTelemetry) this.telemetry.record(performance.now() - startAt);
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
      const result = this._serviceHandler !== null ? this._serviceHandler(ctx) : this.router.handle(ctx);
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

      this._http1Server?.close();
      this.raw.close(() => {
        clearTimeout(forceTimer);
        this.emit('close');
        resolve();
      });
    });
  }
}

export function createServer(options) {
  return new VoidH2Server(options);
}

export function createService(handler, options = {}) {
  return new VoidH2Server({
    ...config.fastest(),
    ...options,
    service: handler
  });
}

export const VoidServer = VoidH2Server;
