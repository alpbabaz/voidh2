import tls from 'node:tls';
import { EventEmitter } from 'node:events';
import { config } from './void-core.js';
import { VOID_CIPHER_PROFILES, resolveVoidCiphers } from './void-tls.js';
import { VoidH2Error } from './void-errors.js';
import { HpackDecoder, VoidHpack, VoidHpackTemplate } from './void-hpack.js';
import { decompressBuffer } from './void-codec.js';

export { VoidHpack };

const H2_SETTINGS_ACK = Buffer.from([0, 0, 0, 4, 1, 0, 0, 0, 0]);
const H2_PING_FRAME = Buffer.from([0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
const EMPTY_BUF = Buffer.alloc(0);
const WIRE_TX_SLAB_SIZE = 512 * 1024;
const WIRE_HDR_RING_SIZE = 4096 * 18;

function extractHeaderBlock(payload, flags) {
  let start = 0;
  let end = payload.length;
  if (flags & 0x08) {
    if (payload.length < 1) return EMPTY_BUF;
    start += 1;
    end -= payload[0];
  }
  if (flags & 0x20) {
    start += 5;
  }
  if (start >= end) return EMPTY_BUF;
  return payload.subarray(start, end);
}

export class VoidWire extends EventEmitter {
  constructor(options) {
    super();
    const isFastest = Boolean(options.fastest || options.preset === 'fastest' || config._fastestDefault);
    this._fastest = isFastest;
    this.host = options.host;
    this.port = options.port ?? 443;
    this.servername = options.servername ?? options.host;
    const profileName = options.cipherProfile ?? (isFastest ? 'fastmode' : 'chrome');
    const profile = VOID_CIPHER_PROFILES[profileName] ?? VOID_CIPHER_PROFILES.chrome;

    this._tlsOptions = {
      host: this.host,
      port: this.port,
      servername: this.servername,
      ALPNProtocols: options.ALPNProtocols ?? profile.ALPNProtocols ?? ['h2'],
      minVersion: options.minVersion ?? profile.minVersion,
      ...(options.maxVersion ?? profile.maxVersion ? { maxVersion: options.maxVersion ?? profile.maxVersion } : {}),
      ciphers: options.ciphers ? resolveVoidCiphers(options.ciphers) : profile.ciphers(),
      ecdhCurve: options.ecdhCurve ?? profile.ecdhCurve ?? 'auto',
      ...(options.sigalgs ? { sigalgs: options.sigalgs } : {}),
      ...(options.sessionTimeout !== undefined ? { sessionTimeout: options.sessionTimeout } : { sessionTimeout: profile.sessionTimeout }),
      rejectUnauthorized: options.rejectUnauthorized ?? true
    };

    this.noDelay = options.noDelay ?? true;
    this.keepAliveMs = options.keepAliveMs ?? 3000;
    this.pingIntervalMs = options.pingIntervalMs ?? 0;
    this.reconnectDelayMs = options.reconnectDelayMs ?? 50;
    this._settingsPairs = options.settingsPairs ?? (isFastest
      ? [[1, 65536], [2, 0], [3, 4096], [4, 8388608], [5, 131072], [6, 262144]]
      : [[1, 65536], [2, 0], [4, 6291456], [6, 262144]]);
    this._connectionWindowIncrement = options.connectionWindowIncrement ?? (isFastest ? 33488897 : 15663105);
    this._connWindowTarget = 65535 + this._connectionWindowIncrement;
    this._connConsumed = 0;
    this._initBuffer = VoidHpack.buildPreface(this._settingsPairs);

    const headerTableLimit = this._settingsPairs.find(([k]) => k === 1)?.[1] ?? 65536;
    const headerListLimit = this._settingsPairs.find(([k]) => k === 6)?.[1] ?? 262144;
    this._headerTableLimit = headerTableLimit;
    this._headerListLimit = headerListLimit;
    this._decoder = new HpackDecoder(headerTableLimit, headerListLimit);

    this.socket = null;
    this._savedSession = null;
    this._sid = 1;
    this._closed = false;
    this._pingTimer = null;
    this._reconnectTimer = null;
    this._statuses = new Map();
    this._headersMap = new Map();
    this._pending = new Map();
    this._txSlab = null;
    this._txSlabAlt = null;
    this._txOff = 0;
    this._hdrRing = Buffer.allocUnsafe(WIRE_HDR_RING_SIZE);
    this._hdrOff = 0;
    this._remoteMaxFrameSize = 16384;
    this._corked = false;
    this._uncorkScheduled = false;
  }

  _cork() {
    const s = this.socket;
    if (!this._corked && s && s.writable) {
      this._corked = true;
      s.cork?.();
      if (!this._uncorkScheduled) {
        this._uncorkScheduled = true;
        queueMicrotask(() => {
          this._uncorkScheduled = false;
          if (this._corked) {
            this._corked = false;
            if (this.socket === s && !s.destroyed) s.uncork?.();
          }
        });
      }
    }
  }

  _allocHdr(size) {
    if (this._hdrOff + size > WIRE_HDR_RING_SIZE) {
      this._hdrOff = 0;
    }
    const off = this._hdrOff;
    this._hdrOff = off + size;
    return this._hdrRing.subarray(off, off + size);
  }

  enableFastest() {
    this._fastest = true;
    this.pingIntervalMs = 0;
    if (this._pingTimer) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
    return this;
  }

  _allocTx(len) {
    if (len > WIRE_TX_SLAB_SIZE) {
      return Buffer.allocUnsafe(len);
    }
    if (this._txSlab === null) {
      this._txSlab = Buffer.allocUnsafe(WIRE_TX_SLAB_SIZE);
      this._txSlabAlt = Buffer.allocUnsafe(WIRE_TX_SLAB_SIZE);
      this._txOff = 0;
    } else if (this._txOff + len > WIRE_TX_SLAB_SIZE) {
      const tmp = this._txSlab;
      this._txSlab = this._txSlabAlt;
      this._txSlabAlt = tmp;
      this._txOff = 0;
    }
    const start = this._txOff;
    this._txOff = start + len;
    return this._txSlab.subarray(start, start + len);
  }

  _decodeHeaderBlock(block, flags) {
    try {
      const headers = this._decoder.decode(block);
      const status = Number(headers[':status'] ?? 0) || 0;
      return { status, headers };
    } catch {
      return { status: VoidHpack.decodeStatus(block, flags), headers: {} };
    }
  }

  _handleDecodedHeaders(sid, flags, block) {
    const { status, headers } = this._decodeHeaderBlock(block, flags);
    if (status >= 100 && status < 200) return;

    const endStream = Boolean(flags & 1);
    const pending = this._pending.get(sid);
    if (pending) {
      pending.status = status;
      pending.headers = headers;
      if (endStream) {
        this._pending.delete(sid);
        pending.resolve({
          sid,
          status,
          headers,
          ok: status >= 200 && status < 300,
          body: EMPTY_BUF,
          text: () => '',
          json: () => null
        });
      }
      if (this.listenerCount('response') > 0) {
        this.emit('response', { sid, status, headers, body: EMPTY_BUF, endStream });
      }
      return;
    }

    if (!endStream) {
      this._statuses.set(sid, status);
      this._headersMap.set(sid, headers);
    }

    if (endStream) {
      this._statuses.delete(sid);
      this._headersMap.delete(sid);
      if (this.listenerCount('response') > 0) {
        this.emit('response', { sid, status, headers, body: EMPTY_BUF, endStream: true });
      }
    }
  }

  connect() {
    this._closed = false;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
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
        this._connConsumed = 0;
        this._decoder = new HpackDecoder(this._headerTableLimit, this._headerListLimit);
        this.socket = s;

        s.write(Buffer.concat([this._initBuffer, VoidHpack.buildWindowUpdate(0, this._connectionWindowIncrement)]));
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
      let cont = null;
      s.on('data', (chunk) => {
        rx = rx.length ? Buffer.concat([rx, chunk]) : chunk;
        let off = 0;
        while (off + 9 <= rx.length) {
          const len = rx.readUIntBE(off, 3);
          if (off + 9 + len > rx.length) break;
          const type = rx[off + 3];
          const flags = rx[off + 4];
          const sid = rx.readUInt32BE(off + 5) & 0x7fffffff;
          const payload = rx.subarray(off + 9, off + 9 + len);

          if (cont !== null) {
            if (type === 9 && sid === cont.sid) {
              cont.chunks.push(Buffer.from(payload));
              if (flags & 4) {
                const full = Buffer.concat(cont.chunks);
                const hSid = cont.sid;
                const hFlags = cont.flags;
                cont = null;
                this._handleDecodedHeaders(hSid, hFlags, full);
              }
            } else {
              cont = null;
              s.destroy(new VoidH2Error('Expected CONTINUATION frame on wire', { code: 'VOID_PROTOCOL_ERROR', http2Code: 1 }));
              break;
            }
            off += 9 + len;
            continue;
          }

          if (type === 4 && !(flags & 1)) {
            for (let soff = 0; soff + 6 <= len; soff += 6) {
              if (payload.readUInt16BE(soff) === 5) {
                const v = payload.readUInt32BE(soff + 2);
                if (v >= 16384 && v <= 16777215) this._remoteMaxFrameSize = v;
              }
            }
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
            this._headersMap.delete(sid);
            const pending = this._pending.get(sid);
            if (pending) {
              this._pending.delete(sid);
              pending.reject(new VoidH2Error(`Wire stream ${sid} reset (${errCode})`, { code: 'VOID_STREAM_RESET', http2Code: errCode }));
            }
            this.emit('rst', { sid, errCode });
          } else if (sid > 0) {
            if (type === 1) {
              const fragment = extractHeaderBlock(payload, flags);
              if (!(flags & 4)) {
                cont = {
                  sid,
                  flags,
                  chunks: [fragment.length > 0 ? Buffer.from(fragment) : EMPTY_BUF]
                };
              } else {
                this._handleDecodedHeaders(sid, flags, fragment);
              }
            } else if (type === 0) {
              const pending = this._pending.get(sid);
              const hasRespListener = this.listenerCount('response') > 0;
              const status = pending ? pending.status : (this._statuses.get(sid) ?? 0);
              const resHeaders = pending ? pending.headers : (this._headersMap.get(sid) ?? {});
              let dataSlice = payload;
              if (flags & 8) {
                if (len < 1 || payload[0] >= len) {
                  s.destroy(new VoidH2Error('Invalid padded DATA frame on wire', { code: 'VOID_PROTOCOL_ERROR', http2Code: 1 }));
                  break;
                }
                dataSlice = payload.subarray(1, len - payload[0]);
              }
              const body = dataSlice.length > 0 ? dataSlice : EMPTY_BUF;
              const endStream = Boolean(flags & 1);

              if (len > 0 && s.writable) {
                this._connConsumed += len;
                const connThreshold = this._connWindowTarget >> 1;
                if (this._connConsumed >= connThreshold && !endStream) {
                  const inc = this._connConsumed;
                  this._connConsumed = 0;
                  const wu = this._allocTx(26);
                  wu.writeUIntBE(4, 0, 3);
                  wu[3] = 8;
                  wu[4] = 0;
                  wu.writeUInt32BE(0, 5);
                  wu.writeUInt32BE(inc & 0x7fffffff, 9);
                  wu.writeUIntBE(4, 13, 3);
                  wu[16] = 8;
                  wu[17] = 0;
                  wu.writeUInt32BE(sid >>> 0, 18);
                  wu.writeUInt32BE(len & 0x7fffffff, 22);
                  s.write(wu);
                } else if (this._connConsumed >= connThreshold) {
                  const inc = this._connConsumed;
                  this._connConsumed = 0;
                  const wu = this._allocTx(13);
                  wu.writeUIntBE(4, 0, 3);
                  wu[3] = 8;
                  wu[4] = 0;
                  wu.writeUInt32BE(0, 5);
                  wu.writeUInt32BE(inc & 0x7fffffff, 9);
                  s.write(wu);
                } else if (!endStream) {
                  const wu = this._allocTx(13);
                  wu.writeUIntBE(4, 0, 3);
                  wu[3] = 8;
                  wu[4] = 0;
                  wu.writeUInt32BE(sid >>> 0, 5);
                  wu.writeUInt32BE(len & 0x7fffffff, 9);
                  s.write(wu);
                }
              }

              if (pending) {
                if (body.length > 0) pending.chunks.push(body);
                if (endStream) {
                  this._pending.delete(sid);
                  const rawFull = pending.chunks.length === 1
                    ? pending.chunks[0]
                    : pending.chunks.length === 0
                      ? EMPTY_BUF
                      : Buffer.concat(pending.chunks);
                  pending.chunks.length = 0;

                  const finalStatus = pending.status || status;
                  const finalHeaders = pending.headers ?? resHeaders ?? {};
                  const enc = finalHeaders['content-encoding'];
                  const finalizePending = (finalBody) => {
                    pending.resolve({
                      sid,
                      status: finalStatus,
                      headers: finalHeaders,
                      ok: finalStatus >= 200 && finalStatus < 300,
                      body: finalBody,
                      text: () => finalBody.toString('utf8'),
                      json: () => (finalBody.length ? JSON.parse(finalBody.toString('utf8')) : null)
                    });
                  };
                  if (enc && enc !== 'identity' && rawFull.length > 0) {
                    decompressBuffer(rawFull, enc).then(finalizePending, pending.reject);
                  } else {
                    finalizePending(rawFull);
                  }
                }
              }

              if (endStream && !pending) {
                this._statuses.delete(sid);
                this._headersMap.delete(sid);
              }
              if (hasRespListener) {
                this.emit('response', { sid, status, headers: resHeaders ?? {}, body, endStream });
              }
            }
          }
          off += 9 + len;
        }
        rx = off < rx.length ? Buffer.from(rx.subarray(off)) : EMPTY_BUF;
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
        this._corked = false;
        this._uncorkScheduled = false;
        this._statuses.clear();
        this._headersMap.clear();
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

  prepare(spec = {}) {
    return new VoidHpackTemplate({
      authority: this.servername,
      ...spec
    });
  }

  compile(spec) {
    if (spec instanceof VoidHpackTemplate) {
      return spec;
    }
    return this.prepare(spec);
  }

  fire(compiled) {
    const s = this.socket;
    if (!s || !s.writable) return null;

    const count = compiled.count ?? 1;
    if (this._sid + count * 2 > 0x7ffffffd) {
      this._sid = 1;
      s.destroy();
      return null;
    }

    const minSid = this._sid;
    const hpack = compiled.hpackBlock;

    if (hpack !== undefined) {
      const body = compiled._bodyBuf;
      const hasBody = body !== null && body !== undefined && body.length > 0;
      const hLen = hpack.length;
      const bLen = hasBody ? body.length : 0;
      const maxFrame = this._remoteMaxFrameSize;

      this._cork();
      for (let i = 0; i < count; i++) {
        const sid = this._sid;
        this._sid += 2;

        if (hLen <= maxFrame) {
          const hdr = this._allocHdr(hasBody && bLen <= maxFrame ? 18 : 9);
          hdr[0] = (hLen >>> 16) & 0xff;
          hdr[1] = (hLen >>> 8) & 0xff;
          hdr[2] = hLen & 0xff;
          hdr[3] = 1;
          hdr[4] = hasBody ? 4 : 5;
          hdr.writeUInt32BE(sid, 5);
          s.write(hdr.subarray(0, 9));
          s.write(hpack);

          if (hasBody) {
            if (bLen <= maxFrame) {
              hdr[9] = (bLen >>> 16) & 0xff;
              hdr[10] = (bLen >>> 8) & 0xff;
              hdr[11] = bLen & 0xff;
              hdr[12] = 0;
              hdr[13] = 1;
              hdr.writeUInt32BE(sid, 14);
              s.write(hdr.subarray(9, 18));
              s.write(body);
            } else {
              let boff = 0;
              while (boff < bLen) {
                const clen = Math.min(maxFrame, bLen - boff);
                const dh = this._allocHdr(9);
                dh[0] = (clen >>> 16) & 0xff;
                dh[1] = (clen >>> 8) & 0xff;
                dh[2] = clen & 0xff;
                dh[3] = 0;
                dh[4] = boff + clen >= bLen ? 1 : 0;
                dh.writeUInt32BE(sid, 5);
                s.write(dh);
                s.write(body.subarray(boff, boff + clen));
                boff += clen;
              }
            }
          }
        } else {
          let hoff = 0;
          let first = true;
          while (hoff < hLen) {
            const clen = Math.min(maxFrame, hLen - hoff);
            const isLast = hoff + clen >= hLen;
            const hh = this._allocHdr(9);
            hh[0] = (clen >>> 16) & 0xff;
            hh[1] = (clen >>> 8) & 0xff;
            hh[2] = clen & 0xff;
            hh[3] = first ? 1 : 9;
            hh[4] = (first && !hasBody ? 1 : 0) | (isLast ? 4 : 0);
            hh.writeUInt32BE(sid, 5);
            s.write(hh);
            s.write(hpack.subarray(hoff, hoff + clen));
            first = false;
            hoff += clen;
          }
          if (hasBody) {
            let boff = 0;
            while (boff < bLen) {
              const clen = Math.min(maxFrame, bLen - boff);
              const dh = this._allocHdr(9);
              dh[0] = (clen >>> 16) & 0xff;
              dh[1] = (clen >>> 8) & 0xff;
              dh[2] = clen & 0xff;
              dh[3] = 0;
              dh[4] = boff + clen >= bLen ? 1 : 0;
              dh.writeUInt32BE(sid, 5);
              s.write(dh);
              s.write(body.subarray(boff, boff + clen));
              boff += clen;
            }
          }
        }
      }
      return { minSid, maxSid: this._sid - 2 };
    }

    const { buffer, unitLen, dataOffset } = compiled;
    this._cork();
    for (let i = 0; i < count; i++) {
      const sid = this._sid;
      this._sid += 2;
      const base = i * unitLen;
      const hdrEnd = dataOffset !== -1 ? dataOffset : base + unitLen;
      const hPayStart = base + 9;
      const hh = this._allocHdr(9);
      hh[0] = buffer[base];
      hh[1] = buffer[base + 1];
      hh[2] = buffer[base + 2];
      hh[3] = buffer[base + 3];
      hh[4] = buffer[base + 4];
      hh.writeUInt32BE(sid, 5);
      s.write(hh);
      s.write(buffer.subarray(hPayStart, hdrEnd));
      if (dataOffset !== -1) {
        const dBase = base + dataOffset;
        const dh = this._allocHdr(9);
        dh[0] = buffer[dBase];
        dh[1] = buffer[dBase + 1];
        dh[2] = buffer[dBase + 2];
        dh[3] = buffer[dBase + 3];
        dh[4] = buffer[dBase + 4];
        dh.writeUInt32BE(sid, 5);
        s.write(dh);
        s.write(buffer.subarray(dBase + 9, base + unitLen));
      }
    }
    return { minSid, maxSid: this._sid - 2 };
  }

  send(spec) {
    const s = this.socket;
    if (!s || !s.writable) {
      return Promise.reject(new VoidH2Error('VoidWire is not connected', { code: 'VOID_WIRE_NOT_CONNECTED' }));
    }
    const compiled = spec instanceof VoidHpackTemplate ? spec : this.compile({ ...spec, count: 1 });
    return new Promise((resolve, reject) => {
      const sid = this._sid;
      this._pending.set(sid, { resolve, reject, status: 0, headers: null, chunks: [] });
      if (!this.fire(compiled)) {
        this._pending.delete(sid);
        reject(new VoidH2Error('VoidWire failed to write stream', { code: 'VOID_WIRE_NOT_CONNECTED' }));
      }
    });
  }

  request(spec) {
    const compiled = spec instanceof VoidHpackTemplate ? spec : this.compile({ ...spec, count: 1 });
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

export class VoidWirePool {
  constructor(options) {
    const isFastest = Boolean(options.fastest || options.preset === 'fastest' || config._fastestDefault);
    const count = Math.max(1, options.connections ?? (isFastest ? 1 : 4));
    this.wires = Array.from({ length: count }, () => new VoidWire(options));
    this._rr = 0;
  }

  enableFastest() {
    for (let i = 0; i < this.wires.length; i++) {
      this.wires[i].enableFastest();
    }
    return this;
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
