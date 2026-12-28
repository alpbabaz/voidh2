import tls from 'node:tls';
import { EventEmitter } from 'node:events';
import { VOID_CIPHER_PROFILES, resolveVoidCiphers } from './void-tls.js';

const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'ascii');
const H2_SETTINGS_ACK = Buffer.from([0, 0, 0, 4, 1, 0, 0, 0, 0]);
const H2_PING_FRAME = Buffer.from([0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

const H2_STATUS_TABLE = {
  0x88: 200,
  0x89: 204,
  0x8a: 206,
  0x8b: 304,
  0x8c: 400,
  0x8d: 404,
  0x8e: 500
};

/**
 * Minimal zero-dependency HPACK & HTTP/2 binary frame encoder/decoder.
 */
export const VoidHpack = Object.freeze({
  encodeInt(prefix, tag, n) {
    const max = (1 << prefix) - 1;
    if (n < max) return Buffer.from([tag | n]);
    const out = [tag | max];
    for (n -= max; n >= 128; n >>>= 7) out.push((n & 127) | 128);
    out.push(n);
    return Buffer.from(out);
  },

  encodeStr(str) {
    const b = Buffer.isBuffer(str) ? str : Buffer.from(String(str), 'utf8');
    return Buffer.concat([VoidHpack.encodeInt(7, 0, b.length), b]);
  },

  encodeLiteral(nameOrIndex, value, indexed = false) {
    const prefix = typeof nameOrIndex === 'number'
      ? VoidHpack.encodeInt(indexed ? 6 : 4, indexed ? 0x40 : 0x00, nameOrIndex)
      : Buffer.concat([Buffer.from([indexed ? 0x40 : 0x00]), VoidHpack.encodeStr(nameOrIndex)]);
    return Buffer.concat([prefix, VoidHpack.encodeStr(value)]);
  },

  frameHeader(length, type, flags, sid) {
    const h = Buffer.allocUnsafe(9);
    h.writeUIntBE(length, 0, 3);
    h[3] = type;
    h[4] = flags;
    h.writeUInt32BE(sid >>> 0, 5);
    return h;
  },

  buildPreface(settingsPairs = [[1, 65536], [2, 0], [3, 4294967295], [4, 2147483647], [5, 16777215], [6, 262144]]) {
    const s = Buffer.allocUnsafe(9 + settingsPairs.length * 6);
    s.writeUIntBE(settingsPairs.length * 6, 0, 3);
    s[3] = 4;
    s[4] = 0;
    s.writeUInt32BE(0, 5);
    for (let i = 0; i < settingsPairs.length; i++) {
      const [k, v] = settingsPairs[i];
      s.writeUInt16BE(k, 9 + i * 6);
      s.writeUInt32BE(v >>> 0, 11 + i * 6);
    }
    return Buffer.concat([H2_PREFACE, s]);
  },

  decodeStatus(payload, flags) {
    let p = (flags & 0x08 ? 1 : 0) + (flags & 0x20 ? 5 : 0);
    while (p < payload.length && (payload[p] & 0xe0) === 0x20) {
      if ((payload[p++] & 0x1f) === 0x1f) {
        while (p < payload.length && (payload[p++] & 0x80)) {}
      }
    }
    const b0 = payload[p];
    if (H2_STATUS_TABLE[b0] !== undefined) return H2_STATUS_TABLE[b0];
    if (p + 4 < payload.length && (b0 & 0x0f) === 8 && payload[p + 1] === 3) {
      const code = Number.parseInt(payload.toString('ascii', p + 2, p + 5), 10);
      return Number.isNaN(code) ? 0 : code;
    }
    return 0;
  },

  /**
   * Encodes a request header block (`:method`, `:path`, `:scheme`, `:authority`, custom headers).
   */
  encodeHeaders({ method = 'GET', path = '/', scheme = 'https', authority = '', headers = {} }) {
    const parts = [];
    // :scheme
    parts.push(Buffer.from([scheme === 'http' ? 0x86 : 0x87]));
    // :method
    if (method === 'GET') parts.push(Buffer.from([0x82]));
    else if (method === 'POST') parts.push(Buffer.from([0x83]));
    else parts.push(VoidHpack.encodeLiteral(2, method, false));

    // :path
    if (path === '/') parts.push(Buffer.from([0x84]));
    else parts.push(VoidHpack.encodeLiteral(4, path, false));

    // :authority
    if (authority) {
      parts.push(VoidHpack.encodeLiteral(1, authority, true));
    }

    for (const [k, v] of Object.entries(headers)) {
      if (v === undefined || v === null) continue;
      parts.push(VoidHpack.encodeLiteral(k.toLowerCase(), String(v), true));
    }
    return Buffer.concat(parts);
  }
});

/**
 * Direct binary HTTP/2 wire client over raw `node:tls` (bypasses `nghttp2` completely).
 * Engineered for pre-encoded frame bursts, TLS session resumption, `setNoDelay(true)`,
 * and microsecond-level dispatch latency.
 */
export class VoidWire extends EventEmitter {
  /**
   * @param {object} options
   * @param {string} options.host - IP or hostname to connect to.
   * @param {number} [options.port=443]
   * @param {string} [options.servername] - TLS SNI hostname (defaults to `host`).
   * @param {'voidUltraFast'|'voidQuantumHardened'|'voidChaChaEdge'|'voidCompatible'} [options.cipherProfile='voidUltraFast']
   * @param {string|string[]} [options.ciphers] - Optional `VOID_*` or OpenSSL cipher list.
   * @param {boolean} [options.rejectUnauthorized=true]
   * @param {boolean} [options.noDelay=true]
   * @param {number} [options.keepAliveMs=3000]
   * @param {number} [options.pingIntervalMs=0]
   * @param {number} [options.reconnectDelayMs=50]
   * @param {Array<[number, number]>} [options.settingsPairs]
   */
  constructor(options) {
    super();
    this.host = options.host;
    this.port = options.port ?? 443;
    this.servername = options.servername ?? options.host;
    const profile = VOID_CIPHER_PROFILES[options.cipherProfile ?? 'fastmode'] ?? VOID_CIPHER_PROFILES.fastmode;

    this._tlsOptions = {
      host: this.host,
      port: this.port,
      servername: this.servername,
      ALPNProtocols: ['h2'],
      minVersion: profile.minVersion,
      ...(profile.maxVersion ? { maxVersion: profile.maxVersion } : {}),
      ciphers: options.ciphers ? resolveVoidCiphers(options.ciphers) : profile.ciphers(),
      ecdhCurve: options.ecdhCurve ?? 'X25519',
      rejectUnauthorized: options.rejectUnauthorized ?? true
    };

    this.noDelay = options.noDelay ?? true;
    this.keepAliveMs = options.keepAliveMs ?? 3000;
    this.pingIntervalMs = options.pingIntervalMs ?? 0;
    this.reconnectDelayMs = options.reconnectDelayMs ?? 50;
    this._initBuffer = VoidHpack.buildPreface(options.settingsPairs);

    this.socket = null;
    this._savedSession = null;
    this._sid = 1;
    this._closed = false;
    this._pingTimer = null;
    this._reconnectTimer = null;
    this._statuses = new Map();
  }

  /**
   * Connects the underlying TLS socket and sends the HTTP/2 preface + SETTINGS.
   * @returns {Promise<void>}
   */
  connect() {
    this._closed = false;
    return new Promise((resolve, reject) => {
      let settled = false;
      const s = tls.connect({
        ...this._tlsOptions,
        ...(this._savedSession ? { session: this._savedSession } : {})
      });

      if (this.noDelay) s.setNoDelay(true);
      if (this.keepAliveMs > 0) s.setKeepAlive(true, this.keepAliveMs);
      s.resume();

      s.on('session', (sess) => {
        this._savedSession = sess;
      });

      s.once('secureConnect', () => {
        this._sid = 1;
        this.socket = s;
        s.write(this._initBuffer);
        if (this.pingIntervalMs > 0 && !this._pingTimer) {
          this._pingTimer = setInterval(() => {
            if (this.socket?.writable) this.socket.write(H2_PING_FRAME);
          }, this.pingIntervalMs);
          this._pingTimer.unref?.();
        }
        settled = true;
        this.emit('connect', s);
        resolve();
      });

      let rx = Buffer.alloc(0);
      s.on('data', (chunk) => {
        rx = rx.length ? Buffer.concat([rx, chunk]) : chunk;
        let off = 0;
        while (off + 9 <= rx.length) {
          const len = rx.readUIntBE(off, 3);
          if (off + 9 + len > rx.length) break;
          const type = rx[off + 3];
          const flags = rx[off + 4];
          const sid = rx.readUInt32BE(off + 5) & 0x7fffffff;

          if (type === 4 && !(flags & 1)) {
            s.write(H2_SETTINGS_ACK);
          } else if (type === 6 && !(flags & 1) && len === 8) {
            const ack = Buffer.from(rx.subarray(off, off + 17));
            ack[4] = 1;
            s.write(ack);
          } else if (type === 7 && len >= 8) {
            const errCode = rx.readUInt32BE(off + 13);
            this.emit('goaway', errCode);
            s.destroy();
            break;
          } else if (type === 3 && len >= 4) {
            const errCode = rx.readUInt32BE(off + 9);
            this._statuses.delete(sid);
            this.emit('rst', { sid, errCode });
          } else if (sid > 0) {
            if (type === 1) {
              const status = VoidHpack.decodeStatus(rx.subarray(off + 9, off + 9 + len), flags);
              this._statuses.set(sid, status);
              if (flags & 1) {
                this._statuses.delete(sid);
                this.emit('response', { sid, status, body: Buffer.alloc(0), endStream: true });
              }
            } else if (type === 0) {
              const status = this._statuses.get(sid) ?? 0;
              const body = len > 0 ? Buffer.from(rx.subarray(off + 9, off + 9 + len)) : Buffer.alloc(0);
              const endStream = Boolean(flags & 1);
              if (endStream) this._statuses.delete(sid);
              this.emit('response', { sid, status, body, endStream });
            }
          }
          off += 9 + len;
        }
        rx = off < rx.length ? Buffer.from(rx.subarray(off)) : Buffer.alloc(0);
      });

      s.on('error', (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
        this.emit('error', err);
        s.destroy();
      });

      s.on('close', () => {
        if (this.socket === s) this.socket = null;
        this._statuses.clear();
        this.emit('close');
        if (!this._closed && this.reconnectDelayMs > 0) {
          this._reconnectTimer = setTimeout(() => {
            if (!this._closed) this.connect().catch(() => {});
          }, this.reconnectDelayMs);
          this._reconnectTimer.unref?.();
        }
      });
    });
  }

  /**
   * Pre-compiles a batch of `count` identical HTTP/2 `HEADERS` (+ optional `DATA`) frames
   * into a single contiguous Buffer for zero-allocation `fire()`.
   *
   * @param {object} spec
   * @param {string} [spec.method='GET']
   * @param {string} [spec.path='/']
   * @param {string} [spec.scheme='https']
   * @param {string} [spec.authority]
   * @param {Record<string, string>} [spec.headers]
   * @param {string|Buffer|null} [spec.body=null]
   * @param {number} [spec.count=1]
   */
  compile(spec) {
    const count = Math.max(1, spec.count ?? 1);
    const headerBlock = VoidHpack.encodeHeaders({
      method: spec.method ?? 'GET',
      path: spec.path ?? '/',
      scheme: spec.scheme ?? 'https',
      authority: spec.authority ?? this.servername,
      headers: spec.headers
    });

    const hasBody = spec.body !== undefined && spec.body !== null;
    const bodyBuf = hasBody
      ? (Buffer.isBuffer(spec.body) ? spec.body : Buffer.from(String(spec.body), 'utf8'))
      : null;

    // flags: END_HEADERS (4) | (END_STREAM (1) if no body)
    const headFrame = Buffer.concat([
      VoidHpack.frameHeader(headerBlock.length, 1, hasBody ? 4 : 5, 1),
      headerBlock
    ]);

    if (!hasBody) {
      const unitLen = headFrame.length;
      const buf = Buffer.allocUnsafe(unitLen * count);
      for (let i = 0; i < count; i++) {
        headFrame.copy(buf, i * unitLen);
      }
      return {
        buffer: buf,
        count,
        unitLen,
        dataOffset: -1
      };
    }

    const dataOffset = headFrame.length;
    const unitLen = dataOffset + 9 + bodyBuf.length;
    const buf = Buffer.allocUnsafe(unitLen * count);
    for (let i = 0; i < count; i++) {
      const base = i * unitLen;
      headFrame.copy(buf, base);
      buf.writeUIntBE(bodyBuf.length, base + dataOffset, 3);
      buf[base + dataOffset + 3] = 0; // DATA
      buf[base + dataOffset + 4] = 1; // END_STREAM
      bodyBuf.copy(buf, base + dataOffset + 9);
    }

    return {
      buffer: buf,
      count,
      unitLen,
      dataOffset
    };
  }

  /**
   * Patches stream IDs in-place and flushes the entire pre-compiled batch in a single `socket.write()`.
   * Returns `{ minSid, maxSid }` or `null` if socket is not writable.
   *
   * @param {ReturnType<VoidWire['compile']>} compiled
   * @returns {{ minSid: number, maxSid: number } | null}
   */
  fire(compiled) {
    const s = this.socket;
    if (!s || !s.writable) return null;

    const minSid = this._sid;
    const { buffer, count, unitLen, dataOffset } = compiled;

    for (let i = 0; i < count; i++) {
      const sid = this._sid;
      this._sid += 2;
      const base = i * unitLen;
      buffer.writeUInt32BE(sid, base + 5);
      if (dataOffset !== -1) {
        buffer.writeUInt32BE(sid, base + dataOffset + 5);
      }
    }

    s.write(buffer);
    return { minSid, maxSid: this._sid - 2 };
  }

  /**
   * Sends a single dynamic request directly over the TLS socket.
   */
  request(spec) {
    const compiled = this.compile({ ...spec, count: 1 });
    return this.fire(compiled);
  }

  close() {
    this._closed = true;
    if (this._pingTimer) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
  }
}
