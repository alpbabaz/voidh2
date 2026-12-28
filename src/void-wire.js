import tls from 'node:tls';
import { EventEmitter } from 'node:events';
import { VOID_CIPHER_PROFILES, resolveVoidCiphers } from './void-tls.js';
import { VoidH2Error } from './void-errors.js';

const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'ascii');
const H2_SETTINGS_ACK = Buffer.from([0, 0, 0, 4, 1, 0, 0, 0, 0]);
const H2_PING_FRAME = Buffer.from([0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
const EMPTY_BUF = Buffer.alloc(0);

const H2_STATUS_TABLE = {
  0x88: 200,
  0x89: 204,
  0x8a: 206,
  0x8b: 304,
  0x8c: 400,
  0x8d: 404,
  0x8e: 500
};

// RFC 7541 Static Table indices for common request headers
const HPACK_STATIC_INDEX = Object.freeze({
  'accept-charset': 15,
  'accept-encoding': 16,
  'accept-language': 17,
  accept: 19,
  authorization: 23,
  'cache-control': 24,
  'content-length': 28,
  'content-type': 31,
  cookie: 32,
  host: 38,
  'if-none-match': 41,
  origin: 45,
  referer: 51,
  'user-agent': 58
});

function decodeHuffmanDigits(buf) {
  let bitBuf = 0;
  let bitLen = 0;
  let out = '';

  for (let i = 0; i < buf.length; i++) {
    bitBuf = (bitBuf << 8) | buf[i];
    bitLen += 8;

    while (bitLen >= 5) {
      const top5 = (bitBuf >>> (bitLen - 5)) & 0x1f;
      if (top5 <= 2) {
        out += String(top5);
        bitLen -= 5;
      } else if (bitLen >= 6) {
        const top6 = (bitBuf >>> (bitLen - 6)) & 0x3f;
        if (top6 >= 0x18 && top6 <= 0x1e) {
          out += String(top6 - 0x18 + 3);
          bitLen -= 6;
        } else {
          // EOS padding (all 1s)
          bitLen = 0;
          break;
        }
      } else {
        break;
      }
      bitBuf &= (1 << bitLen) - 1;
    }
  }
  const code = Number.parseInt(out, 10);
  return out.length === 3 && !Number.isNaN(code) ? code : 0;
}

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

  buildWindowUpdate(sid, increment) {
    const f = Buffer.allocUnsafe(13);
    f.writeUIntBE(4, 0, 3);
    f[3] = 8; // WINDOW_UPDATE
    f[4] = 0;
    f.writeUInt32BE(sid >>> 0, 5);
    f.writeUInt32BE(increment & 0x7fffffff, 9);
    return f;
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
    // Literal :status (index 8) with 4-bit/6-bit prefix
    if (p + 1 < payload.length && (b0 === 0x48 || b0 === 0x08 || b0 === 0x18)) {
      const lenByte = payload[p + 1];
      const isHuffman = (lenByte & 0x80) !== 0;
      const strLen = lenByte & 0x7f;
      if (p + 2 + strLen <= payload.length) {
        const slice = payload.subarray(p + 2, p + 2 + strLen);
        if (isHuffman) {
          return decodeHuffmanDigits(slice);
        }
        const code = Number.parseInt(slice.toString('ascii'), 10);
        return Number.isNaN(code) ? 0 : code;
      }
    }
    return 0;
  },

  /**
   * Encodes a request header block (`:method`, `:path`, `:scheme`, `:authority`, custom headers).
   * Uses RFC 7541 static table indices for common headers to minimize frame size.
   */
  encodeHeaders({ method = 'GET', path = '/', scheme = 'https', authority = '', headers = {} }) {
    const parts = [];
    parts.push(Buffer.from([scheme === 'http' ? 0x86 : 0x87]));
    if (method === 'GET') parts.push(Buffer.from([0x82]));
    else if (method === 'POST') parts.push(Buffer.from([0x83]));
    else parts.push(VoidHpack.encodeLiteral(2, method, false));

    if (path === '/') parts.push(Buffer.from([0x84]));
    else parts.push(VoidHpack.encodeLiteral(4, path, false));

    if (authority) {
      parts.push(VoidHpack.encodeLiteral(1, authority, true));
    }

    for (const [k, v] of Object.entries(headers)) {
      if (v === undefined || v === null) continue;
      const lower = k.toLowerCase();
      const idx = HPACK_STATIC_INDEX[lower];
      parts.push(VoidHpack.encodeLiteral(idx ?? lower, String(v), true));
    }
    return Buffer.concat(parts);
  }
});

/**
 * Direct binary HTTP/2 wire client over raw `node:tls` (bypasses `nghttp2` completely).
 * Supports both pre-compiled zero-allocation `fire()` bursts and Promise-based `send()`,
 * automatic `WINDOW_UPDATE` flow control, TLS session resumption, and `setNoDelay(true)`.
 */
export class VoidWire extends EventEmitter {
  /**
   * @param {object} options
   * @param {string} options.host - IP or hostname to connect to.
   * @param {number} [options.port=443]
   * @param {string} [options.servername] - TLS SNI hostname (defaults to `host`).
   * @param {'fastmode'|'strict'|'chacha'|'compat'} [options.cipherProfile='fastmode']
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
    /** @type {Map<number, { resolve: Function, reject: Function, status: number, chunks: Buffer[] }>} */
    this._pending = new Map();
  }

  /**
   * Connects the underlying TLS socket, sends HTTP/2 preface + SETTINGS + initial connection WINDOW_UPDATE.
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
        // Send Preface + SETTINGS + 16 MiB connection-level WINDOW_UPDATE
        s.write(Buffer.concat([this._initBuffer, VoidHpack.buildWindowUpdate(0, 16 * 1024 * 1024)]));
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

      let rx = EMPTY_BUF;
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
            const pending = this._pending.get(sid);
            if (pending) {
              this._pending.delete(sid);
              pending.reject(new VoidH2Error(`Wire stream ${sid} reset (${errCode})`, { code: 'VOID_STREAM_RESET', http2Code: errCode }));
            }
            this.emit('rst', { sid, errCode });
          } else if (sid > 0) {
            if (type === 1) {
              const status = VoidHpack.decodeStatus(rx.subarray(off + 9, off + 9 + len), flags);
              this._statuses.set(sid, status);
              const pending = this._pending.get(sid);
              if (pending) pending.status = status;

              if (flags & 1) {
                this._statuses.delete(sid);
                if (pending) {
                  this._pending.delete(sid);
                  pending.resolve({
                    sid,
                    status,
                    ok: status >= 200 && status < 300,
                    body: EMPTY_BUF,
                    text: () => '',
                    json: () => null
                  });
                }
                this.emit('response', { sid, status, body: EMPTY_BUF, endStream: true });
              }
            } else if (type === 0) {
              const status = this._statuses.get(sid) ?? 0;
              const body = len > 0 ? Buffer.from(rx.subarray(off + 9, off + 9 + len)) : EMPTY_BUF;
              const endStream = Boolean(flags & 1);

              // Replenish flow-control window for large streaming payloads
              if (len > 0 && !endStream && s.writable) {
                s.write(Buffer.concat([
                  VoidHpack.buildWindowUpdate(0, len),
                  VoidHpack.buildWindowUpdate(sid, len)
                ]));
              }

              const pending = this._pending.get(sid);
              if (pending) {
                if (body.length > 0) pending.chunks.push(body);
                if (endStream) {
                  this._pending.delete(sid);
                  const full = pending.chunks.length === 1
                    ? pending.chunks[0]
                    : pending.chunks.length === 0
                      ? EMPTY_BUF
                      : Buffer.concat(pending.chunks);
                  pending.chunks.length = 0;
                  pending.resolve({
                    sid,
                    status: pending.status || status,
                    ok: (pending.status || status) >= 200 && (pending.status || status) < 300,
                    body: full,
                    text: () => full.toString('utf8'),
                    json: () => (full.length ? JSON.parse(full.toString('utf8')) : null)
                  });
                }
              }

              if (endStream) this._statuses.delete(sid);
              this.emit('response', { sid, status, body, endStream });
            }
          }
          off += 9 + len;
        }
        rx = off < rx.length ? rx.subarray(off) : EMPTY_BUF;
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
        for (const [sid, p] of this._pending) {
          p.reject(new VoidH2Error(`Wire connection closed before stream ${sid} completed`, { code: 'VOID_WIRE_CLOSED' }));
        }
        this._pending.clear();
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
      return { buffer: buf, count, unitLen, dataOffset: -1 };
    }

    const dataOffset = headFrame.length;
    const unitLen = dataOffset + 9 + bodyBuf.length;
    const buf = Buffer.allocUnsafe(unitLen * count);
    for (let i = 0; i < count; i++) {
      const base = i * unitLen;
      headFrame.copy(buf, base);
      buf.writeUIntBE(bodyBuf.length, base + dataOffset, 3);
      buf[base + dataOffset + 3] = 0;
      buf[base + dataOffset + 4] = 1;
      bodyBuf.copy(buf, base + dataOffset + 9);
    }

    return { buffer: buf, count, unitLen, dataOffset };
  }

  /**
   * Patches stream IDs in-place and flushes the entire pre-compiled batch in a single `socket.write()`.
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
   * Sends a single request over the raw binary wire and resolves with the full assembled response.
   */
  send(spec) {
    const s = this.socket;
    if (!s || !s.writable) {
      return Promise.reject(new VoidH2Error('VoidWire is not connected', { code: 'VOID_WIRE_NOT_CONNECTED' }));
    }
    const compiled = this.compile({ ...spec, count: 1 });
    return new Promise((resolve, reject) => {
      const sid = this._sid;
      this._pending.set(sid, { resolve, reject, status: 0, chunks: [] });
      this.fire(compiled);
    });
  }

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

/**
 * Multi-socket pool of `VoidWire` connections for parallel round-robin binary dispatch.
 */
export class VoidWirePool {
  /**
   * @param {ConstructorParameters<typeof VoidWire>[0] & { connections?: number }} options
   */
  constructor(options) {
    const count = Math.max(1, options.connections ?? 4);
    this.wires = Array.from({ length: count }, () => new VoidWire(options));
    this._rr = 0;
  }

  async connect() {
    await Promise.all(this.wires.map((w) => w.connect()));
  }

  next() {
    const w = this.wires[this._rr % this.wires.length];
    this._rr = (this._rr + 1) >>> 0;
    return w;
  }

  compile(spec) {
    return this.wires[0].compile(spec);
  }

  fire(compiled) {
    return this.next().fire(compiled);
  }

  send(spec) {
    return this.next().send(spec);
  }

  close() {
    for (const w of this.wires) w.close();
  }
}
