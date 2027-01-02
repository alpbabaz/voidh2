import { EventEmitter } from 'node:events';
import { H2Constants, H2_FLAG, H2_FRAME, H2_PREFACE, H2_PREFACE_LEN } from './void-constants.js';
import { HpackDecoder, HpackEncoder, VoidHpack } from './void-hpack.js';
import { VoidH2Error } from './void-errors.js';

const EMPTY_BUF = Buffer.alloc(0);
const SETTINGS_ACK_FRAME = Buffer.from([0, 0, 0, H2_FRAME.SETTINGS, H2_FLAG.ACK, 0, 0, 0, 0]);
const MAX_WINDOW_LIMIT = 0x7fffffff;
const TX_SLAB_SIZE = 65536;
const HDR_RING_SIZE = 16384;

const SETTING_NAME_TO_ID = Object.freeze({
  headerTableSize: H2Constants.NGHTTP2_SETTINGS_HEADER_TABLE_SIZE,
  enablePush: H2Constants.NGHTTP2_SETTINGS_ENABLE_PUSH,
  maxConcurrentStreams: H2Constants.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS,
  initialWindowSize: H2Constants.NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE,
  maxFrameSize: H2Constants.NGHTTP2_SETTINGS_MAX_FRAME_SIZE,
  maxHeaderListSize: H2Constants.NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,
  enableConnectProtocol: H2Constants.NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL
});

function writeFrameHeader(buf, offset, length, type, flags, sid) {
  buf[offset] = (length >>> 16) & 0xff;
  buf[offset + 1] = (length >>> 8) & 0xff;
  buf[offset + 2] = length & 0xff;
  buf[offset + 3] = type;
  buf[offset + 4] = flags;
  const s = sid & 0x7fffffff;
  buf[offset + 5] = (s >>> 24) & 0xff;
  buf[offset + 6] = (s >>> 16) & 0xff;
  buf[offset + 7] = (s >>> 8) & 0xff;
  buf[offset + 8] = s & 0xff;
}

function buildFrameHeader(length, type, flags, sid) {
  const h = Buffer.allocUnsafe(9);
  writeFrameHeader(h, 0, length, type, flags, sid);
  return h;
}

function buildWindowUpdateFrame(sid, increment) {
  const f = Buffer.allocUnsafe(13);
  writeFrameHeader(f, 0, 4, H2_FRAME.WINDOW_UPDATE, 0, sid);
  f.writeUInt32BE(increment & 0x7fffffff, 9);
  return f;
}

function buildRstStreamFrame(sid, errCode) {
  const f = Buffer.allocUnsafe(13);
  writeFrameHeader(f, 0, 4, H2_FRAME.RST_STREAM, 0, sid);
  f.writeUInt32BE(errCode >>> 0, 9);
  return f;
}

function buildGoawayFrame(lastStreamId, errCode, opaqueData = EMPTY_BUF) {
  const extra = Buffer.isBuffer(opaqueData) ? opaqueData : Buffer.from(opaqueData);
  const f = Buffer.allocUnsafe(17 + extra.length);
  writeFrameHeader(f, 0, 8 + extra.length, H2_FRAME.GOAWAY, 0, 0);
  f.writeUInt32BE(lastStreamId & 0x7fffffff, 9);
  f.writeUInt32BE(errCode >>> 0, 13);
  if (extra.length > 0) extra.copy(f, 17);
  return f;
}

function buildPingFrame(payload, isAck) {
  const f = Buffer.allocUnsafe(17);
  writeFrameHeader(f, 0, 8, H2_FRAME.PING, isAck ? H2_FLAG.ACK : 0, 0);
  payload.copy(f, 9, 0, 8);
  return f;
}

export function encodeSettingsPayload(settings) {
  const pairs = [];
  for (const [key, id] of Object.entries(SETTING_NAME_TO_ID)) {
    const val = settings[key];
    if (val === undefined) continue;
    const num = typeof val === 'boolean' ? (val ? 1 : 0) : val;
    pairs.push([id, num >>> 0]);
  }
  const buf = Buffer.allocUnsafe(pairs.length * 6);
  for (let i = 0; i < pairs.length; i++) {
    buf.writeUInt16BE(pairs[i][0], i * 6);
    buf.writeUInt32BE(pairs[i][1], i * 6 + 2);
  }
  return buf;
}

export function decodeSettingsPayload(buf) {
  const out = {};
  for (let off = 0; off + 6 <= buf.length; off += 6) {
    const id = buf.readUInt16BE(off);
    const val = buf.readUInt32BE(off + 2);
    switch (id) {
      case H2Constants.NGHTTP2_SETTINGS_HEADER_TABLE_SIZE:
        out.headerTableSize = val;
        break;
      case H2Constants.NGHTTP2_SETTINGS_ENABLE_PUSH:
        out.enablePush = val !== 0;
        break;
      case H2Constants.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS:
        out.maxConcurrentStreams = val;
        break;
      case H2Constants.NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE:
        out.initialWindowSize = val;
        break;
      case H2Constants.NGHTTP2_SETTINGS_MAX_FRAME_SIZE:
        out.maxFrameSize = val;
        break;
      case H2Constants.NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE:
        out.maxHeaderListSize = val;
        break;
      case H2Constants.NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL:
        out.enableConnectProtocol = val !== 0;
        break;
      default:
        break;
    }
  }
  return out;
}

function buildSettingsFrame(settings) {
  const payload = encodeSettingsPayload(settings);
  const f = Buffer.allocUnsafe(9 + payload.length);
  writeFrameHeader(f, 0, payload.length, H2_FRAME.SETTINGS, 0, 0);
  payload.copy(f, 9);
  return f;
}

export class VoidH2Stream extends EventEmitter {
  constructor(id, session, options = {}) {
    super();
    this.id = id;
    this.session = session;
    this.rstCode = 0;
    this.writable = !options.localEnded;
    this.readable = !options.remoteEnded;
    this.writableEnded = Boolean(options.localEnded);
    this.readableEnded = Boolean(options.remoteEnded);
    this.destroyed = false;
    this._closed = false;
    this._aborted = false;

    this._localEnded = Boolean(options.localEnded);
    this._remoteEnded = Boolean(options.remoteEnded);
    this._responded = false;
    this._receivedResponse = false;

    this._sendWindow = session.remoteSettings.initialWindowSize ?? 65535;
    this._recvWindowTarget = session.localSettings.initialWindowSize ?? 65535;
    this._recvWindow = this._recvWindowTarget;
    this._recvConsumed = 0;

    this._firstRx = null;
    this._rxChunks = null;
    this._rxHead = 0;
    this._readWaiter = null;
    this._readAllWaiter = null;
    this._paused = false;
    this._flowing = false;

    this._writeQueue = null;
    this._pendingFinalCb = null;
    this._deadline = 0;
    this._timeoutCb = null;
    this._streamPool = null;
    this._smallTimeoutTimer = null;
    this._onFastFinalize = null;
  }

  _reset(id, options = {}) {
    this.id = id;
    this.rstCode = 0;
    this.writable = !options.localEnded;
    this.readable = !options.remoteEnded;
    this.writableEnded = Boolean(options.localEnded);
    this.readableEnded = Boolean(options.remoteEnded);
    this.destroyed = false;
    this._closed = false;
    this._aborted = false;
    this._localEnded = Boolean(options.localEnded);
    this._remoteEnded = Boolean(options.remoteEnded);
    this._responded = false;
    this._receivedResponse = false;
    this._sendWindow = this.session.remoteSettings.initialWindowSize ?? 65535;
    this._recvWindowTarget = this.session.localSettings.initialWindowSize ?? 65535;
    this._recvWindow = this._recvWindowTarget;
    this._recvConsumed = 0;
    this._firstRx = null;
    this._rxChunks = null;
    this._rxHead = 0;
    this._readWaiter = null;
    this._readAllWaiter = null;
    this._paused = false;
    this._flowing = false;
    this._writeQueue = null;
    this._pendingFinalCb = null;
    this._deadline = 0;
    this._timeoutCb = null;
    this._smallTimeoutTimer = null;
    this._onFastFinalize = null;
    return this;
  }

  get closed() {
    return this._closed;
  }

  get aborted() {
    return this._aborted;
  }

  get pushAllowed() {
    return (
      this.session._isServer &&
      this.session.remoteSettings.enablePush !== false &&
      (this.id & 1) === 1 &&
      !this._closed &&
      !this.destroyed &&
      !this.session.closed &&
      !this.session.destroyed
    );
  }

  on(event, fn) {
    super.on(event, fn);
    if (event === 'data') {
      this._flowing = true;
      this._paused = false;
      this._drainRx();
    }
    return this;
  }

  addListener(event, fn) {
    return this.on(event, fn);
  }

  pause() {
    this._paused = true;
    this._flowing = false;
    return this;
  }

  resume() {
    this._paused = false;
    this._flowing = true;
    this._drainRx();
    return this;
  }

  _drainRx() {
    if (this._paused) return;
    if (this._firstRx !== null) {
      const c = this._firstRx;
      this._firstRx = null;
      this.emit('data', c);
      if (this._paused) return;
    }
    if (this._rxChunks !== null) {
      while (!this._paused && this._rxHead < this._rxChunks.length) {
        const c = this._rxChunks[this._rxHead++];
        this.emit('data', c);
      }
      if (this._rxHead >= this._rxChunks.length) {
        this._rxChunks = null;
        this._rxHead = 0;
      }
    }
    if (this._remoteEnded && !this.readableEnded && this._firstRx === null && this._rxChunks === null) {
      this.readableEnded = true;
      this.readable = false;
      this.emit('end');
    }
  }

  _hasPendingRx() {
    return this._firstRx !== null || (this._rxChunks !== null && this._rxHead < this._rxChunks.length);
  }

  _popRx() {
    if (this._firstRx !== null) {
      const c = this._firstRx;
      this._firstRx = null;
      return c;
    }
    if (this._rxChunks !== null && this._rxHead < this._rxChunks.length) {
      const c = this._rxChunks[this._rxHead++];
      if (this._rxHead >= this._rxChunks.length) {
        this._rxChunks = null;
        this._rxHead = 0;
      }
      return c;
    }
    return null;
  }

  readAll(maxBytes = Infinity) {
    let total = 0;
    if (this._firstRx !== null) total += this._firstRx.length;
    if (this._rxChunks !== null) {
      for (let i = this._rxHead; i < this._rxChunks.length; i++) {
        total += this._rxChunks[i].length;
      }
    }
    if (total > maxBytes) {
      return Promise.reject(new VoidH2Error(`Body exceeds limit of ${maxBytes}`, { code: 'PAYLOAD_TOO_LARGE' }));
    }

    if (this._remoteEnded) {
      if (this._firstRx !== null && this._rxChunks === null) {
        const single = this._firstRx;
        this._firstRx = null;
        this.readableEnded = true;
        this.readable = false;
        return Promise.resolve(single);
      }
      if (this._firstRx === null && this._rxChunks === null) {
        this.readableEnded = true;
        this.readable = false;
        return Promise.resolve(EMPTY_BUF);
      }
      const list = [];
      if (this._firstRx !== null) {
        list.push(this._firstRx);
        this._firstRx = null;
      }
      if (this._rxChunks !== null) {
        for (let i = this._rxHead; i < this._rxChunks.length; i++) list.push(this._rxChunks[i]);
        this._rxChunks = null;
        this._rxHead = 0;
      }
      this.readableEnded = true;
      this.readable = false;
      return Promise.resolve(list.length === 1 ? list[0] : Buffer.concat(list));
    }

    return new Promise((resolve, reject) => {
      this._readAllWaiter = { resolve, reject, maxBytes, total };
    });
  }

  [Symbol.asyncIterator]() {
    const stream = this;
    return {
      next() {
        const chunk = stream._popRx();
        if (chunk !== null) {
          stream._replenishRecvWindow();
          return Promise.resolve({ value: chunk, done: false });
        }
        if (stream._remoteEnded) {
          stream.readableEnded = true;
          stream.readable = false;
          return Promise.resolve({ value: undefined, done: true });
        }
        if (stream.destroyed || stream._closed) {
          return Promise.resolve({ value: undefined, done: true });
        }
        return new Promise((resolve, reject) => {
          stream._readWaiter = { resolve, reject };
        });
      },
      return() {
        stream._readWaiter = null;
        return Promise.resolve({ value: undefined, done: true });
      }
    };
  }

  pipe(dest, options) {
    const endDest = !options || options.end !== false;
    const onData = (chunk) => {
      if (dest.write(chunk) === false) {
        this.pause();
      }
    };
    const onDrain = () => this.resume();
    const onEnd = () => {
      cleanup();
      if (endDest) dest.end();
    };
    const onError = (err) => {
      cleanup();
      dest.destroy?.(err);
    };
    const onClose = () => {
      cleanup();
    };
    const cleanup = () => {
      this.off('data', onData);
      this.off('end', onEnd);
      this.off('error', onError);
      dest.off?.('drain', onDrain);
      dest.off?.('close', onClose);
    };

    dest.on?.('drain', onDrain);
    dest.on?.('close', onClose);
    this.on('data', onData);
    this.on('end', onEnd);
    this.on('error', onError);
    dest.emit?.('pipe', this);
    return dest;
  }

  _touchTimer() {
    if (this._smallTimeoutTimer) {
      this._smallTimeoutTimer.refresh();
    } else if (this._deadline > 0) {
      this._deadline = Date.now() + this._timeoutMs;
    }
  }

  setTimeout(ms, callback) {
    this._clearTimers();
    this._timeoutMs = ms;
    this._timeoutCb = callback ?? null;
    if (ms > 0) {
      if (ms < 1000) {
        this._smallTimeoutTimer = setTimeout(() => {
          if (!this._closed && !this.destroyed) {
            this.emit('timeout');
            this._timeoutCb?.();
          }
        }, ms);
        this._smallTimeoutTimer.unref?.();
      } else {
        this._deadline = Date.now() + ms;
        this.session._armDeadlineSweep();
      }
    }
    return this;
  }

  respond(headers = {}, options = {}) {
    if (this._closed || this.destroyed || this._responded) return this;
    this._responded = true;
    this._touchTimer();

    const outHeaders = headers[':status'] === undefined
      ? { ':status': '200', ...headers }
      : headers;
    const endStream = Boolean(options.endStream);
    this.session._sendHeadersFrame(this.id, outHeaders, endStream);

    if (endStream) {
      this._localEnded = true;
      this.writableEnded = true;
      this.writable = false;
      this._checkComplete();
    }
    return this;
  }

  respondAndEnd(headers, body) {
    if (this._closed || this.destroyed || this._responded) return this;
    this._responded = true;
    this._touchTimer();

    const outHeaders = headers[':status'] === undefined
      ? { ':status': '200', ...headers }
      : headers;

    if (body === null || body === undefined) {
      this.session._sendHeadersFrame(this.id, outHeaders, true);
      this._localEnded = true;
      this.writableEnded = true;
      this.writable = false;
      this._checkComplete();
      return this;
    }

    const session = this.session;
    const isStr = typeof body === 'string';
    const isBuf = !isStr && Buffer.isBuffer(body);

    const maxFrame = session.remoteSettings.maxFrameSize ?? 16384;
    const maxStrBytes = isStr ? body.length * 3 : 0;
    if (isStr && maxStrBytes <= 4096 && maxStrBytes <= maxFrame) {
      const available = Math.min(this._sendWindow, session._remoteWindow);
      if (maxStrBytes <= available) {
        const tx = session._reserveTx(16384);
        if (tx !== null) {
          const { buf: slab, off } = tx;
          const hpackLen = session._encoder.encodeInto(outHeaders, slab, off + 9);
          if (hpackLen <= maxFrame) {
            writeFrameHeader(slab, off, hpackLen, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, this.id);
            const dataHdrOff = off + 9 + hpackLen;
            const bodyOff = dataHdrOff + 9;
            const bodyLen = slab.write(body, bodyOff, 'utf8');
            writeFrameHeader(slab, dataHdrOff, bodyLen, H2_FRAME.DATA, H2_FLAG.END_STREAM, this.id);
            const totalLen = (bodyOff - off) + bodyLen;
            session._commitTx(totalLen);
            this._sendWindow -= bodyLen;
            session._remoteWindow -= bodyLen;
            session._writeSlabDirect(slab, off, totalLen);
            this._localEnded = true;
            this.writableEnded = true;
            this.writable = false;
            this._checkComplete();
            return this;
          }
        }
      }
    }

    const buf = isBuf ? body : isStr ? Buffer.from(body, 'utf8') : Buffer.from(body);
    if (buf.length === 0) {
      session._sendHeadersFrame(this.id, outHeaders, true);
      this._localEnded = true;
      this.writableEnded = true;
      this.writable = false;
      this._checkComplete();
      return this;
    }

    const available = Math.min(this._sendWindow, session._remoteWindow);
    if (buf.length <= 4096 && buf.length <= available && buf.length <= maxFrame) {
      const tx = session._reserveTx(16384);
      if (tx !== null) {
        const { buf: slab, off } = tx;
        const hpackLen = session._encoder.encodeInto(outHeaders, slab, off + 9);
        if (hpackLen <= maxFrame && (9 + hpackLen + 9 + buf.length) <= 16384) {
          writeFrameHeader(slab, off, hpackLen, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, this.id);
          const dataHdrOff = off + 9 + hpackLen;
          writeFrameHeader(slab, dataHdrOff, buf.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, this.id);
          const bodyOff = dataHdrOff + 9;
          buf.copy(slab, bodyOff);
          const totalLen = 9 + hpackLen + 9 + buf.length;
          session._commitTx(totalLen);
          this._sendWindow -= buf.length;
          session._remoteWindow -= buf.length;
          session._writeSlabDirect(slab, off, totalLen);
          this._localEnded = true;
          this.writableEnded = true;
          this.writable = false;
          this._checkComplete();
          return this;
        }
      }
    }

    if (buf.length <= available && buf.length <= maxFrame) {
      const tx = session._reserveTx(16384);
      if (tx !== null) {
        const { buf: slab, off } = tx;
        const hpackLen = session._encoder.encodeInto(outHeaders, slab, off + 9);
        if (hpackLen <= maxFrame) {
          writeFrameHeader(slab, off, hpackLen, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, this.id);
          const dataHdrOff = off + 9 + hpackLen;
          writeFrameHeader(slab, dataHdrOff, buf.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, this.id);
          const hdrTotal = 9 + hpackLen + 9;
          session._flushTxBatch();
          session._markSlabUsed(hdrTotal);
          this._sendWindow -= buf.length;
          session._remoteWindow -= buf.length;
          session._writeScatter2(slab.subarray(off, off + hdrTotal), buf);
          this._localEnded = true;
          this.writableEnded = true;
          this.writable = false;
          this._checkComplete();
          return this;
        }
      }
    }

    session._cork();
    session._sendHeadersFrame(this.id, outHeaders, false);
    this.end(buf);
    return this;
  }

  respondPrepared(preRes) {
    if (this._closed || this.destroyed || this._responded) return this;
    this._responded = true;
    this._touchTimer();

    const session = this.session;
    const body = preRes._bodyBuf;
    const bodyLen = body !== null ? body.length : 0;
    const maxFrame = session.remoteSettings.maxFrameSize ?? 16384;
    const totalLen = preRes.buffer.length;
    const available = Math.min(this._sendWindow, session._remoteWindow);

    if (totalLen <= 16384 && bodyLen <= available && bodyLen <= maxFrame && preRes.hpackBlock.length <= maxFrame && session._connected && !session.socket.writableNeedDrain) {
      const tx = session._reserveTx(totalLen);
      if (tx !== null) {
        preRes.buffer.copy(tx.buf, tx.off);
        tx.buf.writeUInt32BE(this.id, tx.off + 5);
        if (preRes.dataOffset !== -1) {
          tx.buf.writeUInt32BE(this.id, tx.off + preRes.dataOffset + 5);
        }
        session._commitTx(totalLen);
        this._sendWindow -= bodyLen;
        session._remoteWindow -= bodyLen;
        session._writeSlabDirect(tx.buf, tx.off, totalLen);
        this._localEnded = true;
        this.writableEnded = true;
        this.writable = false;
        this._checkComplete();
        return this;
      }
    }

    const outHeaders = { ':status': String(preRes.status), ...preRes.headers };
    return this.respondAndEnd(outHeaders, body);
  }

  additionalHeaders(headers = {}) {
    if (this._closed || this.destroyed || this._responded) return this;
    this._touchTimer();
    const outHeaders = {
      ':status': String(headers[':status'] ?? 103),
      ...headers
    };
    this.session._sendHeadersFrame(this.id, outHeaders, false);
    return this;
  }

  pushStream(headers = {}, callback) {
    if (!this.pushAllowed) {
      queueMicrotask(() => {
        callback?.(new VoidH2Error('HTTP/2 Server Push is disabled on this session', {
          code: 'ERR_HTTP2_PUSH_DISABLED',
          http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
        }));
      });
      return;
    }

    try {
      const promised = this.session._createPushStream(this.id, headers);
      queueMicrotask(() => callback?.(null, promised));
    } catch (err) {
      queueMicrotask(() => callback?.(err));
    }
  }

  priority() {
    return this;
  }

  _replenishRecvWindow() {
    if (this._remoteEnded || this._closed || this.destroyed || this.session.closed || this.session.destroyed) {
      return;
    }
    const threshold = Math.max(1, Math.floor(this._recvWindowTarget / 2));
    if (this._recvConsumed >= threshold) {
      const inc = this._recvConsumed;
      this._recvConsumed = 0;
      this._recvWindow += inc;
      this.session._writeRaw(buildWindowUpdateFrame(this.id, inc));
    }
  }

  write(chunk, encoding, callback) {
    if (typeof encoding === 'function') {
      callback = encoding;
      encoding = undefined;
    }
    if (this._closed || this.destroyed || this._localEnded) {
      const err = new VoidH2Error('Cannot write to closed HTTP/2 stream', {
        code: 'ERR_HTTP2_INVALID_STREAM',
        http2Code: H2Constants.NGHTTP2_STREAM_CLOSED
      });
      callback?.(err);
      return false;
    }
    this._touchTimer();
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    if (buf.length === 0) {
      callback?.();
      return true;
    }

    const session = this.session;
    const maxFrame = session.remoteSettings.maxFrameSize ?? 16384;
    if (!this._writeQueue?.length) {
      const available = Math.min(this._sendWindow, session._remoteWindow);
      if (buf.length <= available) {
        this._sendWindow -= buf.length;
        session._remoteWindow -= buf.length;
        session._sendDataFrame(this.id, buf, false, maxFrame);
        callback?.();
        return true;
      }
    }

    if (this._writeQueue === null) this._writeQueue = [];
    this._writeQueue.push({ chunk: buf, offset: 0, cb: callback ?? null });
    this._flushWrites();
    return false;
  }

  end(chunk, encoding, callback) {
    if (typeof chunk === 'function') {
      callback = chunk;
      chunk = null;
      encoding = undefined;
    } else if (typeof encoding === 'function') {
      callback = encoding;
      encoding = undefined;
    }

    if (this._closed || this.destroyed || this._localEnded) {
      callback?.();
      return this;
    }

    if (chunk !== null && chunk !== undefined) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
      if (buf.length > 0 && (!this._writeQueue || this._writeQueue.length === 0)) {
        const session = this.session;
        const available = Math.min(this._sendWindow, session._remoteWindow);
        if (buf.length <= available) {
          this._sendWindow -= buf.length;
          session._remoteWindow -= buf.length;
          this._localEnded = true;
          this.writableEnded = true;
          this.writable = false;
          session._sendDataFrame(this.id, buf, true, session.remoteSettings.maxFrameSize ?? 16384);
          callback?.();
          this.emit('finish');
          this._checkComplete();
          return this;
        }
      }
      if (buf.length > 0) {
        if (this._writeQueue === null) this._writeQueue = [];
        this._writeQueue.push({ chunk: buf, offset: 0, cb: null });
      }
    }

    if (!this._writeQueue || this._writeQueue.length === 0) {
      this._localEnded = true;
      this.writableEnded = true;
      this.writable = false;
      this.session._sendDataFrame(this.id, EMPTY_BUF, true);
      callback?.();
      this.emit('finish');
      this._checkComplete();
    } else {
      this._pendingFinalCb = callback ?? (() => { });
      this._flushWrites();
    }
    return this;
  }

  _flushWrites() {
    if (!this._writeQueue || this._writeQueue.length === 0) return;
    if (this._closed || this.destroyed || this.session.closed || this.session.destroyed) {
      return;
    }

    const session = this.session;
    const maxFrame = session.remoteSettings.maxFrameSize ?? 16384;
    let wroteAny = false;
    while (this._writeQueue.length > 0) {
      const available = Math.min(this._sendWindow, session._remoteWindow);
      if (available <= 0) break;

      const item = this._writeQueue[0];
      const remaining = item.chunk.length - item.offset;
      const sendLen = Math.min(remaining, available, maxFrame);
      const slice = (item.offset === 0 && sendLen === item.chunk.length)
        ? item.chunk
        : item.chunk.subarray(item.offset, item.offset + sendLen);
      const isItemDone = item.offset + sendLen >= item.chunk.length;
      const isLastChunkAndFinal = isItemDone && this._writeQueue.length === 1 && this._pendingFinalCb !== null;

      this._sendWindow -= sendLen;
      session._remoteWindow -= sendLen;
      session._sendDataFrame(this.id, slice, isLastChunkAndFinal, maxFrame);
      wroteAny = true;

      if (isItemDone) {
        this._writeQueue.shift();
        item.cb?.();
      } else {
        item.offset += sendLen;
      }

      if (isLastChunkAndFinal) {
        this._localEnded = true;
        this.writableEnded = true;
        this.writable = false;
        const finCb = this._pendingFinalCb;
        this._pendingFinalCb = null;
        finCb();
        this.emit('finish');
        this._checkComplete();
        break;
      }
    }
    if (wroteAny && (!this._writeQueue || this._writeQueue.length === 0) && !this._localEnded) {
      this.emit('drain');
    }
  }

  _onData(data, endStream) {
    if (this._closed || this.destroyed) return;
    this._touchTimer();

    if (data.length > 0) {
      this._recvWindow -= data.length;
      if (this._recvWindow < 0) {
        this.close(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR);
        return;
      }
      this._recvConsumed += data.length;

      if (this._readAllWaiter !== null) {
        this._readAllWaiter.total += data.length;
        if (this._readAllWaiter.total > this._readAllWaiter.maxBytes) {
          const w = this._readAllWaiter;
          this._readAllWaiter = null;
          w.reject(new VoidH2Error(`Request body exceeds limit of ${w.maxBytes} bytes`, { code: 'PAYLOAD_TOO_LARGE' }));
          this.close(H2Constants.NGHTTP2_CANCEL);
          return;
        }
      }

      if (this._readWaiter !== null) {
        const w = this._readWaiter;
        this._readWaiter = null;
        w.resolve({ value: data, done: false });
      } else if (this._flowing && !this._paused && this._readAllWaiter === null) {
        this.emit('data', data);
      } else {
        if (this._firstRx === null && this._rxChunks === null) {
          this._firstRx = data;
        } else {
          if (this._rxChunks === null) {
            this._rxChunks = [this._firstRx, data];
            this._firstRx = null;
          } else {
            this._rxChunks.push(data);
          }
        }
      }

      if (!endStream) {
        this._replenishRecvWindow();
      }
    }

    if (endStream) {
      this._onRemoteEnd();
    }
  }

  _onRemoteEnd() {
    if (this._remoteEnded) return;
    this._remoteEnded = true;

    if (this._readAllWaiter !== null) {
      const w = this._readAllWaiter;
      this._readAllWaiter = null;
      if (this._firstRx !== null && this._rxChunks === null) {
        const single = this._firstRx;
        this._firstRx = null;
        this.readableEnded = true;
        this.readable = false;
        w.resolve(single);
      } else if (this._firstRx === null && this._rxChunks === null) {
        this.readableEnded = true;
        this.readable = false;
        w.resolve(EMPTY_BUF);
      } else {
        const list = [];
        if (this._firstRx !== null) {
          list.push(this._firstRx);
          this._firstRx = null;
        }
        if (this._rxChunks !== null) {
          for (let i = this._rxHead; i < this._rxChunks.length; i++) list.push(this._rxChunks[i]);
          this._rxChunks = null;
          this._rxHead = 0;
        }
        this.readableEnded = true;
        this.readable = false;
        w.resolve(list.length === 1 ? list[0] : Buffer.concat(list));
      }
    } else if (this._readWaiter !== null) {
      const w = this._readWaiter;
      this._readWaiter = null;
      this.readableEnded = true;
      this.readable = false;
      w.resolve({ value: undefined, done: true });
    } else if (this._flowing && !this._paused && !this._hasPendingRx()) {
      this.readableEnded = true;
      this.readable = false;
      this.emit('end');
    }

    this._checkComplete();
  }

  _checkComplete() {
    if (this._localEnded && this._remoteEnded && !this._closed) {
      this._finalizeClose(0);
    }
  }

  _onRemoteReset(errCode) {
    if (this._closed || this.destroyed) return;
    this.rstCode = errCode;
    this._aborted = true;
    this._clearTimers();
    const err = new VoidH2Error(`Stream ${this.id} reset with code ${errCode}`, {
      code: 'H2_STREAM_RESET',
      http2Code: errCode
    });
    this._failWaiters(err);
    this._failWriteQueue(err);
    this._closed = true;
    this.writable = false;
    this.readable = false;
    this.session._streams.delete(this.id);
    this.emit('aborted');
    this.destroy();
    this.session._checkIdleClose();
  }

  _failWaiters(err) {
    if (this._readWaiter !== null) {
      const w = this._readWaiter;
      this._readWaiter = null;
      w.reject(err);
    }
    if (this._readAllWaiter !== null) {
      const w = this._readAllWaiter;
      this._readAllWaiter = null;
      w.reject(err);
    }
  }

  _failWriteQueue(err) {
    if (this._writeQueue !== null) {
      while (this._writeQueue.length > 0) {
        const item = this._writeQueue.shift();
        item.cb?.(err);
      }
    }
    if (this._pendingFinalCb) {
      const cb = this._pendingFinalCb;
      this._pendingFinalCb = null;
      cb(err);
    }
  }

  _clearTimers() {
    this._deadline = 0;
    if (this._smallTimeoutTimer) {
      clearTimeout(this._smallTimeoutTimer);
      this._smallTimeoutTimer = null;
    }
  }

  _finalizeClose(code = 0) {
    if (this._closed) return;
    this._closed = true;
    this.rstCode = code;
    this._clearTimers();
    this.session._streams.delete(this.id);
    this.session._checkIdleClose();
    const hasFastHook = this._onFastFinalize !== null;
    if (hasFastHook) {
      const fn = this._onFastFinalize;
      this._onFastFinalize = null;
      fn();
    }
    if (!this.destroyed) {
      if (this.session._isServer || this.readableEnded || (!this._flowing && !this._hasPendingRx())) {
        this.destroyed = true;
        this.writable = false;
        this.readable = false;
        if (this._eventsCount > 0) this.emit('close');
        if (!hasFastHook) this.session._recycleStream(this);
      } else {
        this.once('end', () => {
          if (!this.destroyed) {
            this.destroyed = true;
            this.writable = false;
            this.readable = false;
            if (this._eventsCount > 0) this.emit('close');
          }
        });
      }
    }
  }

  destroy(err) {
    if (this.destroyed) return this;
    this.destroyed = true;
    this._closed = true;
    this.writable = false;
    this.readable = false;
    this._clearTimers();
    this._firstRx = null;
    this._rxChunks = null;
    this.session._streams.delete(this.id);
    if (err) {
      this._failWaiters(err);
      if (this.listenerCount('error') > 0) this.emit('error', err);
    }
    this.emit('close');
    this.session._checkIdleClose();
    return this;
  }

  close(code = H2Constants.NGHTTP2_NO_ERROR, callback) {
    if (typeof code === 'function') {
      callback = code;
      code = H2Constants.NGHTTP2_NO_ERROR;
    }
    if (this._closed || this.destroyed) {
      callback?.();
      return;
    }

    this.rstCode = code;
    if (!this._localEnded || !this._remoteEnded) {
      this.session._writeRaw(buildRstStreamFrame(this.id, code));
    }

    const err = new VoidH2Error(`Stream ${this.id} closed (${code})`, {
      code: 'ERR_HTTP2_STREAM_CANCEL',
      http2Code: code
    });
    this._failWaiters(err);
    this._failWriteQueue(err);

    this._finalizeClose(code);
    if (!this.destroyed) this.destroy();
    if (callback) {
      if (this.destroyed) callback();
      else this.once('close', callback);
    }
  }
}

export class VoidH2Session extends EventEmitter {
  constructor(socket, isServer, settings = {}, sessionOptions = {}) {
    super();
    this.socket = socket;
    this._isServer = isServer;
    this.encrypted = Boolean(socket.encrypted);
    this.alpnProtocol = socket.alpnProtocol || 'h2';

    const defaultSettings = isServer
      ? {
        headerTableSize: 4096,
        enablePush: false,
        initialWindowSize: 65535,
        maxFrameSize: 16384,
        maxConcurrentStreams: 1000,
        maxHeaderListSize: 65535,
        enableConnectProtocol: false
      }
      : {
        headerTableSize: 65536,
        enablePush: false,
        initialWindowSize: 6291456,
        maxHeaderListSize: 262144
      };

    this._wireSettings = { ...defaultSettings, ...settings };

    if (!isServer && this._wireSettings.enableConnectProtocol === false) {
      delete this._wireSettings.enableConnectProtocol;
    }

    this._prefacePairs = [];
    for (const [key, id] of Object.entries(SETTING_NAME_TO_ID)) {
      const val = this._wireSettings[key];
      if (val === undefined) continue;
      this._prefacePairs.push([id, (typeof val === 'boolean' ? (val ? 1 : 0) : val) >>> 0]);
    }

    this.localSettings = {
      headerTableSize: 4096,
      enablePush: !isServer,
      initialWindowSize: 65535,
      maxFrameSize: 16384,
      maxConcurrentStreams: 1000,
      maxHeaderListSize: 65535,
      enableConnectProtocol: false,
      ...settings
    };
    if (isServer && this.localSettings.enablePush) {
      this.localSettings.enablePush = false;
      this._wireSettings.enablePush = false;
    }

    this.remoteSettings = {
      headerTableSize: 4096,
      enablePush: true,
      initialWindowSize: 65535,
      maxFrameSize: 16384,
      maxConcurrentStreams: 4294967295,
      maxHeaderListSize: 65535,
      enableConnectProtocol: false
    };

    this.sessionOptions = sessionOptions;
    this.closed = false;
    this.destroyed = false;

    const encMax = sessionOptions.maxDeflateDynamicTableSize ?? 4096;
    this._encoder = new HpackEncoder(Math.min(4096, encMax));
    this._encoder.protocolMaxSize = encMax;
    if (encMax < 4096) {
      this._encoder.updateMaxTableSize(encMax);
    }
    this._decoder = new HpackDecoder(
      this.localSettings.headerTableSize ?? 4096,
      this.localSettings.maxHeaderListSize ?? 65535
    );

    this._streams = new Map();
    this._nextStreamId = isServer ? 2 : 1;
    this._lastRemoteStreamId = 0;

    this._localWindowTarget = sessionOptions.connectionWindowSize !== undefined
      ? Math.min(MAX_WINDOW_LIMIT, Math.max(65535, sessionOptions.connectionWindowSize))
      : Math.min(
        MAX_WINDOW_LIMIT,
        Math.max(1024 * 1024, (this.localSettings.initialWindowSize ?? 65535) * 4)
      );
    this._localWindow = 65535;
    this._localConsumed = 0;
    this._remoteWindow = 65535;

    this._continuing = null;
    this._invalidFrames = 0;
    this._maxInvalidFrames = sessionOptions.maxSessionInvalidFrames ?? 1000;
    this._rejectedStreams = 0;
    this._maxRejectedStreams = sessionOptions.maxSessionRejectedStreams ?? 100;
    this._goawaySent = false;
    this._goawayReceived = false;
    this._closing = false;
    this._closeCbs = [];

    this._rx = EMPTY_BUF;
    this._inData = null;
    this._prefaceReceived = !isServer;
    this._connected = false;
    this._preConnectWrites = [];
    this._corked = false;
    this._uncorkScheduled = false;
    this._pingPending = new Map();
    this._pingSeq = 0;

    this._idleMs = 0;
    this._idleTimer = null;
    this._idleCb = null;
    this._lastActivityAt = Date.now();
    this._deadlineSweepTimer = null;
    this._txSlab = null;
    this._txSlabAlt = null;
    this._txOff = 0;
    this._batchStart = 0;
    this._inDataBatch = false;
    this._batchFlushScheduled = false;
    this._hdrRing = null;
    this._hdrOff = 0;
    this._fastServerHandler = null;
    this._streamPool = [];

    this._prefaceSentEarly = false;
    this._bindSocket();
  }

  _acquireServerStream(sid, remoteEnded) {
    const pool = this._streamPool;
    if (pool.length > 0) {
      const s = pool.pop();
      return s._reset(sid, { remoteEnded });
    }
    return new VoidH2Stream(sid, this, { remoteEnded });
  }

  _recycleStream(stream) {
    if (stream._eventsCount === 0 && this._streamPool.length < 256 && !this.destroyed && !this.closed) {
      this._streamPool.push(stream);
    }
  }

  _allocHdr(size) {
    if (this._hdrRing === null) {
      this._hdrRing = Buffer.allocUnsafe(HDR_RING_SIZE);
      this._hdrOff = 0;
    } else if (this._hdrOff + size > HDR_RING_SIZE) {
      this._hdrOff = 0;
    }
    const off = this._hdrOff;
    this._hdrOff = off + size;
    return this._hdrRing.subarray(off, off + size);
  }

  _flushTxBatch() {
    this._batchFlushScheduled = false;
    if (this._txSlab !== null && this._txOff > this._batchStart && this._connected && !this.destroyed && !this.closed && this.socket.writable) {
      const slice = this._txSlab.subarray(this._batchStart, this._txOff);
      this._batchStart = this._txOff;
      this.socket.write(slice);
    }
  }

  _reserveTx(needed) {
    if (!this._connected || needed > TX_SLAB_SIZE) {
      return null;
    }
    if (this._txSlab === null) {
      this._txSlab = Buffer.allocUnsafe(TX_SLAB_SIZE);
      this._txSlabAlt = Buffer.allocUnsafe(TX_SLAB_SIZE);
      this._txOff = 0;
      this._batchStart = 0;
    } else if (this._txOff + needed > TX_SLAB_SIZE) {
      if (this._txOff > this._batchStart && !this.destroyed && !this.closed && this.socket.writable) {
        this.socket.write(this._txSlab.subarray(this._batchStart, this._txOff));
      }
      const tmp = this._txSlab;
      this._txSlab = this._txSlabAlt;
      this._txSlabAlt = tmp;
      this._txOff = 0;
      this._batchStart = 0;
    }
    return { buf: this._txSlab, off: this._txOff };
  }

  _commitTx(used) {
    this._txOff += used;
  }

  _markSlabUsed(used) {
    this._txOff += used;
    this._batchStart = this._txOff;
  }

  _allocTx(len) {
    if (!this._connected || len > TX_SLAB_SIZE) {
      return Buffer.allocUnsafe(len);
    }
    if (this._txSlab === null) {
      this._txSlab = Buffer.allocUnsafe(TX_SLAB_SIZE);
      this._txSlabAlt = Buffer.allocUnsafe(TX_SLAB_SIZE);
      this._txOff = 0;
      this._batchStart = 0;
    } else if (this._txOff + len > TX_SLAB_SIZE) {
      if (this._txOff > this._batchStart && !this.destroyed && !this.closed && this.socket.writable) {
        this.socket.write(this._txSlab.subarray(this._batchStart, this._txOff));
      }
      const tmp = this._txSlab;
      this._txSlab = this._txSlabAlt;
      this._txSlabAlt = tmp;
      this._txOff = 0;
      this._batchStart = 0;
    }
    const start = this._txOff;
    this._txOff = start + len;
    this._batchStart = this._txOff;
    return this._txSlab.subarray(start, start + len);
  }

  _writeSlabDirect(buf, off, len) {
    if (this.destroyed || this.closed || !this.socket.writable) return false;
    if (!this._connected) {
      this._preConnectWrites.push(buf.subarray(off, off + len));
      return true;
    }
    this._touchIdle();
    if (buf === this._txSlab && off + len === this._txOff && (this._inDataBatch || this._txOff - this._batchStart <= TX_SLAB_SIZE)) {
      if (!this._inDataBatch && !this._batchFlushScheduled) {
        this._batchFlushScheduled = true;
        queueMicrotask(() => this._flushTxBatch());
      }
      return true;
    }
    this._flushTxBatch();
    return this.socket.write(buf.subarray(off, off + len));
  }

  _writeScatter2(a, b) {
    if (this.destroyed || this.closed || !this.socket.writable) return false;
    if (!this._connected) {
      this._preConnectWrites.push(a, b);
      return true;
    }
    this._flushTxBatch();
    this._touchIdle();
    this._cork();
    this.socket.write(a);
    return this.socket.write(b);
  }

  _writeScatter4(a, b, c, d) {
    if (this.destroyed || this.closed || !this.socket.writable) return false;
    if (!this._connected) {
      this._preConnectWrites.push(a, b, c, d);
      return true;
    }
    this._flushTxBatch();
    this._touchIdle();
    this._cork();
    this.socket.write(a);
    this.socket.write(b);
    this.socket.write(c);
    return this.socket.write(d);
  }

  _bindSocket() {
    const s = this.socket;
    s.setNoDelay?.(true);

    if (this._isServer) {
      this._connected = true;
      this._sendPreface();

      if (this.sessionOptions.unknownProtocolTimeout > 0) {
        this._unknownProtoTimer = setTimeout(() => {
          if (!this._prefaceReceived && !this.destroyed) {
            this.destroy(new VoidH2Error('HTTP/2 unknown protocol timeout', {
              code: 'ERR_HTTP2_SESSION_ERROR',
              http2Code: H2Constants.NGHTTP2_PROTOCOL_ERROR
            }));
          }
        }, this.sessionOptions.unknownProtocolTimeout);
        this._unknownProtoTimer.unref?.();
      }
    } else {
      const readyNow = this.encrypted
        ? Boolean(s.getCipher?.())
        : !s.connecting;

      if (readyNow) {
        this._onClientReady();
      } else {
        if (this.encrypted && this.sessionOptions._earlyPreface) {
          this._sendPreface();
          this._prefaceSentEarly = true;
        }
        const readyEvent = this.encrypted ? 'secureConnect' : 'connect';
        s.once(readyEvent, () => this._onClientReady());
      }
    }

    s.on('data', (chunk) => this._onSocketData(chunk));

    s.on('error', (err) => {
      if (!this.destroyed) {
        this.destroy(err);
      }
    });

    s.on('close', () => {
      this._cleanupOnSocketClose();
    });
  }

  _armDeadlineSweep() {
    if (this._deadlineSweepTimer || this.destroyed || this.closed) return;
    this._deadlineSweepTimer = setInterval(() => {
      if (this.destroyed || this.closed || this._streams.size === 0) {
        clearInterval(this._deadlineSweepTimer);
        this._deadlineSweepTimer = null;
        return;
      }
      const now = Date.now();
      for (const stream of this._streams.values()) {
        if (stream._deadline > 0 && now >= stream._deadline) {
          stream._deadline = 0;
          if (stream.isFast) {
            this._failFastStream(stream, new VoidH2Error('HTTP/2 request timed out', {
              code: 'REQUEST_TIMEOUT',
              http2Code: H2Constants.NGHTTP2_CANCEL
            }), H2Constants.NGHTTP2_CANCEL);
          } else {
            stream.emit('timeout');
            stream._timeoutCb?.();
          }
        }
      }
    }, 500);
    this._deadlineSweepTimer.unref?.();
  }

  _cork() {
    this._flushTxBatch();
    if (!this._corked && this._connected && !this.destroyed && !this.closed && this.socket.writable) {
      this._corked = true;
      this.socket.cork?.();
      if (!this._uncorkScheduled) {
        this._uncorkScheduled = true;
        queueMicrotask(() => {
          this._uncorkScheduled = false;
          if (this._corked) {
            this._corked = false;
            if (!this.destroyed) this.socket.uncork?.();
          }
        });
      }
    }
  }

  _onClientReady() {
    if (this._connected || this.destroyed || this.closed) return;
    this._connected = true;
    this.alpnProtocol = this.socket.alpnProtocol || 'h2';
    if (!this._prefaceSentEarly) {
      this._sendPreface();
    }

    if (this._preConnectWrites.length > 0) {
      const queued = this._preConnectWrites;
      this._preConnectWrites = [];
      this.socket.write(queued.length === 1 ? queued[0] : Buffer.concat(queued));
    }

    this.emit('connect', this);
  }

  _sendPreface() {
    const delta = Math.max(0, this._localWindowTarget - 65535);
    if (delta > 0) {
      this._localWindow += delta;
    }
    const out = VoidHpack.getCachedPreface(this._isServer, this._prefacePairs, delta);
    this.socket.write(out);
  }

  _writeWindowUpdate(sid, inc) {
    if (this.destroyed || this.closed || !this.socket.writable) return;
    const tx = this._reserveTx(13);
    if (tx !== null) {
      const { buf, off } = tx;
      writeFrameHeader(buf, off, 4, H2_FRAME.WINDOW_UPDATE, 0, sid);
      buf.writeUInt32BE(inc & 0x7fffffff, off + 9);
      this._commitTx(13);
      this._writeSlabDirect(buf, off, 13);
      return;
    }
    this._writeRaw(buildWindowUpdateFrame(sid, inc));
  }

  _writeDirect(buf) {
    if (this.destroyed || this.closed || !this.socket.writable) return false;
    if (!this._connected) {
      this._preConnectWrites.push(buf);
      return true;
    }
    this._flushTxBatch();
    this._touchIdle();
    return this.socket.write(buf);
  }

  _writeRaw(buf) {
    if (this.destroyed || this.closed || !this.socket.writable) return false;
    if (!this._connected) {
      this._preConnectWrites.push(buf);
      return true;
    }
    this._flushTxBatch();
    this._touchIdle();
    this._cork();
    return this.socket.write(buf);
  }

  _touchIdle() {
    if (this._idleMs > 0) {
      this._lastActivityAt = Date.now();
    }
  }

  setTimeout(ms, callback) {
    if (this._idleTimer) {
      clearInterval(this._idleTimer);
      this._idleTimer = null;
    }
    this._idleMs = ms;
    this._idleCb = callback ?? null;
    if (ms > 0) {
      this._lastActivityAt = Date.now();
      const checkMs = Math.min(500, Math.max(20, Math.floor(ms / 4)));
      this._idleTimer = setInterval(() => {
        if (this.closed || this.destroyed) {
          clearInterval(this._idleTimer);
          this._idleTimer = null;
          return;
        }
        if (Date.now() - this._lastActivityAt >= this._idleMs) {
          clearInterval(this._idleTimer);
          this._idleTimer = null;
          this.emit('timeout');
          this._idleCb?.();
        }
      }, checkMs);
      this._idleTimer.unref?.();
    }
    return this;
  }

  _sendHeadersFrame(sid, headers, endStream) {
    const est = this._encoder.estimateSize(headers) + 16;
    const tx = this._reserveTx(est);
    let target;
    let off = 0;
    if (tx !== null) {
      target = tx.buf;
      off = tx.off;
    } else {
      target = Buffer.allocUnsafe(est);
    }
    const hpackLen = this._encoder.encodeInto(headers, target, off + 9);
    const maxFrame = this.remoteSettings.maxFrameSize ?? 16384;
    this._sendEncodedHeadersSlice(sid, target, off, hpackLen, endStream, maxFrame, tx !== null);
  }

  _sendEncodedHeadersSlice(sid, buf, off, hpackLen, endStream, maxFrame, isSlab = false) {
    if (hpackLen <= maxFrame) {
      const flags = H2_FLAG.END_HEADERS | (endStream ? H2_FLAG.END_STREAM : 0);
      writeFrameHeader(buf, off, hpackLen, H2_FRAME.HEADERS, flags, sid);
      if (isSlab && this._connected && buf === this._txSlab) {
        this._commitTx(9 + hpackLen);
        this._writeSlabDirect(buf, off, 9 + hpackLen);
        return;
      }
      if (isSlab) {
        this._flushTxBatch();
        this._markSlabUsed(9 + hpackLen);
      }
      const frame = buf.subarray(off, off + 9 + hpackLen);
      if (endStream) {
        this._writeDirect(frame);
      } else {
        this._writeRaw(frame);
      }
      return;
    }

    if (isSlab) {
      this._flushTxBatch();
      this._markSlabUsed(9 + hpackLen);
    }
    this._sendPreEncodedHeaders(sid, buf.subarray(off + 9, off + 9 + hpackLen), endStream, maxFrame);
  }

  _sendDataFrame(sid, data, endStream, maxFrame = this.remoteSettings.maxFrameSize ?? 16384) {
    const flags = endStream ? H2_FLAG.END_STREAM : 0;
    if (data.length === 0) {
      this._writeRaw(buildFrameHeader(0, H2_FRAME.DATA, flags, sid));
      return;
    }
    if (this.destroyed || this.closed || !this.socket.writable) return;
    this._touchIdle();

    if (!this._connected) {
      let offset = 0;
      while (offset < data.length) {
        const chunkLen = Math.min(maxFrame, data.length - offset);
        const isLast = offset + chunkLen >= data.length;
        const f = (isLast && endStream) ? H2_FLAG.END_STREAM : 0;
        this._preConnectWrites.push(buildFrameHeader(chunkLen, H2_FRAME.DATA, f, sid));
        this._preConnectWrites.push(offset === 0 && chunkLen === data.length ? data : data.subarray(offset, offset + chunkLen));
        offset += chunkLen;
      }
      return;
    }

    this._flushTxBatch();
    this._cork();
    if (data.length <= maxFrame) {
      const hdr = this._allocHdr(9);
      writeFrameHeader(hdr, 0, data.length, H2_FRAME.DATA, flags, sid);
      this.socket.write(hdr);
      this.socket.write(data);
      return;
    }
    let offset = 0;
    while (offset < data.length) {
      const chunkLen = Math.min(maxFrame, data.length - offset);
      const isLast = offset + chunkLen >= data.length;
      const f = (isLast && endStream) ? H2_FLAG.END_STREAM : 0;
      const hdr = this._allocHdr(9);
      writeFrameHeader(hdr, 0, chunkLen, H2_FRAME.DATA, f, sid);
      this.socket.write(hdr);
      this.socket.write(data.subarray(offset, offset + chunkLen));
      offset += chunkLen;
    }
  }

  _createPushStream(associatedSid, headers) {
    const sid = this._nextStreamId;
    if (sid > 0x7ffffffd) {
      this._goawayReceived = true;
      this.goaway(H2Constants.NGHTTP2_NO_ERROR);
      throw new VoidH2Error('HTTP/2 session stream ID limit reached', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }
    this._nextStreamId += 2;

    const pushHeaders = {
      ':method': 'GET',
      ':scheme': this.encrypted ? 'https' : 'http',
      ...headers
    };
    const encoded = this._encoder.encode(pushHeaders);
    const maxFrame = this.remoteSettings.maxFrameSize ?? 16384;

    if (4 + encoded.length <= maxFrame) {
      const payload = Buffer.allocUnsafe(4 + encoded.length);
      payload.writeUInt32BE(sid & 0x7fffffff, 0);
      encoded.copy(payload, 4);
      const hdr = buildFrameHeader(payload.length, H2_FRAME.PUSH_PROMISE, H2_FLAG.END_HEADERS, associatedSid);
      this._writeRaw(Buffer.concat([hdr, payload]));
    } else {
      const firstSliceLen = maxFrame - 4;
      const firstPayload = Buffer.allocUnsafe(4 + firstSliceLen);
      firstPayload.writeUInt32BE(sid & 0x7fffffff, 0);
      encoded.copy(firstPayload, 4, 0, firstSliceLen);
      const parts = [buildFrameHeader(firstPayload.length, H2_FRAME.PUSH_PROMISE, 0, associatedSid), firstPayload];

      let offset = firstSliceLen;
      while (offset < encoded.length) {
        const chunkLen = Math.min(maxFrame, encoded.length - offset);
        const isLast = offset + chunkLen >= encoded.length;
        parts.push(
          buildFrameHeader(chunkLen, H2_FRAME.CONTINUATION, isLast ? H2_FLAG.END_HEADERS : 0, associatedSid),
          encoded.subarray(offset, offset + chunkLen)
        );
        offset += chunkLen;
      }
      this._writeRaw(Buffer.concat(parts));
    }

    const pushed = new VoidH2Stream(sid, this, { remoteEnded: true });
    this._streams.set(sid, pushed);
    return pushed;
  }

  request(headers = {}, options = {}) {
    if (this._isServer) {
      throw new VoidH2Error('Cannot initiate request() on a server session', {
        code: 'ERR_HTTP2_INVALID_SESSION'
      });
    }
    if (this.destroyed || this.closed || this._goawayReceived || this.socket.destroyed || !this.socket.writable) {
      throw new VoidH2Error('HTTP/2 session is closed or draining', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }

    const sid = this._nextStreamId;
    if (sid > 0x7ffffffd) {
      this._goawayReceived = true;
      this.goaway(H2Constants.NGHTTP2_NO_ERROR);
      throw new VoidH2Error('HTTP/2 session stream ID limit reached', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }
    this._nextStreamId += 2;

    if (headers[':scheme'] === undefined) {
      headers[':scheme'] = this.encrypted ? 'https' : 'http';
    }

    const endStream = Boolean(options.endStream);
    const stream = new VoidH2Stream(sid, this, { localEnded: endStream });
    this._streams.set(sid, stream);
    this._sendHeadersFrame(sid, headers, endStream);
    return stream;
  }

  _fastRequest(headers, payload, timeoutMs, signal, onDone) {
    if (this.destroyed || this.closed || this._goawayReceived || this.socket.destroyed || !this.socket.writable) {
      throw new VoidH2Error('HTTP/2 session is closed or draining', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }

    const sid = this._nextStreamId;
    if (sid > 0x7ffffffd) {
      this._goawayReceived = true;
      this.goaway(H2Constants.NGHTTP2_NO_ERROR);
      throw new VoidH2Error('HTTP/2 session stream ID limit reached', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }
    this._nextStreamId += 2;

    if (headers[':scheme'] === undefined) {
      headers[':scheme'] = this.encrypted ? 'https' : 'http';
    }

    const hasBody = payload !== null && payload.length > 0;
    const entry = {
      id: sid,
      isFast: true,
      closed: false,
      _localEnded: true,
      _remoteEnded: false,
      _receivedResponse: false,
      _sendWindow: this.remoteSettings.initialWindowSize ?? 65535,
      _recvWindowTarget: this.localSettings.initialWindowSize ?? 65535,
      _recvWindow: this.localSettings.initialWindowSize ?? 65535,
      _recvConsumed: 0,
      _deadline: timeoutMs >= 1000 ? Date.now() + timeoutMs : 0,
      _smallTimer: null,
      _resHeaders: null,
      _firstChunk: null,
      _chunks: null,
      _writeQueue: null,
      _pendingFinalCb: null,
      _signal: signal ?? null,
      _onAbort: null,
      onDone
    };

    if (timeoutMs > 0) {
      if (timeoutMs < 1000) {
        entry._smallTimer = setTimeout(() => {
          this._failFastStream(entry, new VoidH2Error(`HTTP/2 request timed out after ${timeoutMs}ms`, {
            code: 'REQUEST_TIMEOUT',
            http2Code: H2Constants.NGHTTP2_CANCEL
          }), H2Constants.NGHTTP2_CANCEL);
        }, timeoutMs);
        entry._smallTimer.unref?.();
      } else {
        this._armDeadlineSweep();
      }
    }

    if (signal) {
      if (signal.aborted) {
        onDone(new VoidH2Error('Request aborted', { code: 'ABORT_ERR', http2Code: H2Constants.NGHTTP2_CANCEL }));
        return entry;
      }
      entry._onAbort = () => {
        this._failFastStream(entry, new VoidH2Error('Request aborted', {
          code: 'ABORT_ERR',
          http2Code: H2Constants.NGHTTP2_CANCEL
        }), H2Constants.NGHTTP2_CANCEL);
      };
      signal.addEventListener('abort', entry._onAbort, { once: true });
    }

    this._streams.set(sid, entry);

    if (!hasBody) {
      this._sendHeadersFrame(sid, headers, true);
    } else {
      const maxFrame = this.remoteSettings.maxFrameSize ?? 16384;
      const available = Math.min(entry._sendWindow, this._remoteWindow);
      const est = this._encoder.estimateSize(headers) + 32;
      const tx = this._reserveTx(est);
      let target;
      let off = 0;
      if (tx !== null) {
        target = tx.buf;
        off = tx.off;
      } else {
        target = Buffer.allocUnsafe(est);
      }
      const hpackLen = this._encoder.encodeInto(headers, target, off + 9);

      if (payload.length <= available && payload.length <= maxFrame && hpackLen <= maxFrame) {
        const totalBytes = 9 + hpackLen + 9 + payload.length;
        if (tx !== null && payload.length <= 4096 && off + totalBytes <= TX_SLAB_SIZE) {
          this._commitTx(totalBytes);
          writeFrameHeader(target, off, hpackLen, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, sid);
          const dataHdrOff = off + 9 + hpackLen;
          writeFrameHeader(target, dataHdrOff, payload.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, sid);
          payload.copy(target, dataHdrOff + 9);
          entry._sendWindow -= payload.length;
          this._remoteWindow -= payload.length;
          if (this._connected && target === this._txSlab) {
            this._writeSlabDirect(target, off, totalBytes);
          } else {
            this._writeDirect(target.subarray(off, off + totalBytes));
          }
          return entry;
        }
        if (tx !== null) {
          this._flushTxBatch();
          this._markSlabUsed(9 + hpackLen + 9);
        }
        writeFrameHeader(target, off, hpackLen, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, sid);
        const dataHdrOff = off + 9 + hpackLen;
        writeFrameHeader(target, dataHdrOff, payload.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, sid);
        entry._sendWindow -= payload.length;
        this._remoteWindow -= payload.length;
        this._writeScatter2(target.subarray(off, off + 9 + hpackLen + 9), payload);
        return entry;
      }

      this._cork();
      this._sendEncodedHeadersSlice(sid, target, off, hpackLen, false, maxFrame, tx !== null);
      if (payload.length <= available) {
        entry._sendWindow -= payload.length;
        this._remoteWindow -= payload.length;
        this._sendDataFrame(sid, payload, true, maxFrame);
      } else {
        entry._localEnded = false;
        entry._writeQueue = [{ chunk: payload, offset: 0, cb: null }];
        entry._pendingFinalCb = () => { };
        this._flushFastWrites(entry);
      }
    }

    return entry;
  }

  _fastPreparedFastest(prepared, bodyOverride, onDone) {
    if (this.destroyed || this.closed || this._goawayReceived || this.socket.destroyed || !this.socket.writable) {
      throw new VoidH2Error('HTTP/2 session is closed or draining', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }
    const sid = this._nextStreamId;
    if (sid > 0x7ffffffd) {
      this._goawayReceived = true;
      this.goaway(H2Constants.NGHTTP2_NO_ERROR);
      throw new VoidH2Error('HTTP/2 session stream ID limit reached', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }
    this._nextStreamId += 2;

    const entry = {
      id: sid,
      isFast: true,
      closed: false,
      _localEnded: true,
      _remoteEnded: false,
      _receivedResponse: false,
      _sendWindow: this.remoteSettings.initialWindowSize ?? 65535,
      _recvWindowTarget: this.localSettings.initialWindowSize ?? 65535,
      _recvWindow: this.localSettings.initialWindowSize ?? 65535,
      _recvConsumed: 0,
      _deadline: 0,
      _smallTimer: null,
      _resHeaders: null,
      _firstChunk: null,
      _chunks: null,
      _writeQueue: null,
      _pendingFinalCb: null,
      _signal: null,
      _onAbort: null,
      onDone
    };

    const payload = bodyOverride !== undefined ? bodyOverride : prepared._bodyBuf;
    const hasBody = payload !== null && payload.length > 0;
    const hpackBlock = prepared.hpackBlock;
    const maxFrame = this.remoteSettings.maxFrameSize ?? 16384;

    if (!hasBody && hpackBlock.length <= maxFrame) {
      this._streams.set(sid, entry);
      if (prepared.headersFrame.length <= 4096 && this._connected && !this.socket.writableNeedDrain) {
        const tx = this._reserveTx(prepared.headersFrame.length);
        if (tx !== null) {
          prepared.headersFrame.copy(tx.buf, tx.off);
          tx.buf[tx.off + 4] = H2_FLAG.END_HEADERS | H2_FLAG.END_STREAM;
          tx.buf.writeUInt32BE(sid, tx.off + 5);
          this._commitTx(prepared.headersFrame.length);
          this._writeSlabDirect(tx.buf, tx.off, prepared.headersFrame.length);
          return entry;
        }
      }
      const hdr9 = this._allocHdr(9);
      writeFrameHeader(hdr9, 0, hpackBlock.length, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS | H2_FLAG.END_STREAM, sid);
      this._writeScatter2(hdr9, hpackBlock);
      return entry;
    }

    const available = Math.min(entry._sendWindow, this._remoteWindow);
    if (hasBody && payload.length <= available && payload.length <= maxFrame && hpackBlock.length <= maxFrame) {
      this._streams.set(sid, entry);
      const totalBytes = 9 + hpackBlock.length + 9 + payload.length;
      if (totalBytes <= 4096 && this._connected && !this.socket.writableNeedDrain) {
        const tx = this._reserveTx(totalBytes);
        if (tx !== null) {
          const { buf, off } = tx;
          prepared.headersFrame.copy(buf, off);
          buf[off + 4] = H2_FLAG.END_HEADERS;
          buf.writeUInt32BE(sid, off + 5);
          const dataHdrOff = off + prepared.headersFrame.length;
          writeFrameHeader(buf, dataHdrOff, payload.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, sid);
          payload.copy(buf, dataHdrOff + 9);
          this._commitTx(totalBytes);
          entry._sendWindow -= payload.length;
          this._remoteWindow -= payload.length;
          this._writeSlabDirect(buf, off, totalBytes);
          return entry;
        }
      }
      const hdrs = this._allocHdr(18);
      writeFrameHeader(hdrs, 0, hpackBlock.length, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, sid);
      writeFrameHeader(hdrs, 9, payload.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, sid);
      entry._sendWindow -= payload.length;
      this._remoteWindow -= payload.length;
      this._writeScatter4(hdrs.subarray(0, 9), hpackBlock, hdrs.subarray(9, 18), payload);
      return entry;
    }

    this._nextStreamId -= 2;
    return this._fastPrepared(prepared, bodyOverride, 0, null, onDone);
  }

  _fastPrepared(prepared, bodyOverride, timeoutMs, signal, onDone) {
    if (this.destroyed || this.closed || this._goawayReceived || this.socket.destroyed || !this.socket.writable) {
      throw new VoidH2Error('HTTP/2 session is closed or draining', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }

    if (prepared.indexed) {
      const hdrs = prepared.getHeaders();
      const body = bodyOverride !== undefined ? bodyOverride : prepared._bodyBuf;
      return this._fastRequest(hdrs, body, timeoutMs, signal, onDone);
    }

    const sid = this._nextStreamId;
    if (sid > 0x7ffffffd) {
      this._goawayReceived = true;
      this.goaway(H2Constants.NGHTTP2_NO_ERROR);
      throw new VoidH2Error('HTTP/2 session stream ID limit reached', {
        code: 'ERR_HTTP2_GOAWAY_SESSION',
        http2Code: H2Constants.NGHTTP2_REFUSED_STREAM
      });
    }
    this._nextStreamId += 2;

    const payload = bodyOverride !== undefined ? bodyOverride : prepared._bodyBuf;
    const hasBody = payload !== null && payload.length > 0;

    const entry = {
      id: sid,
      isFast: true,
      closed: false,
      _localEnded: true,
      _remoteEnded: false,
      _receivedResponse: false,
      _sendWindow: this.remoteSettings.initialWindowSize ?? 65535,
      _recvWindowTarget: this.localSettings.initialWindowSize ?? 65535,
      _recvWindow: this.localSettings.initialWindowSize ?? 65535,
      _recvConsumed: 0,
      _deadline: timeoutMs >= 1000 ? Date.now() + timeoutMs : 0,
      _smallTimer: null,
      _resHeaders: null,
      _firstChunk: null,
      _chunks: null,
      _writeQueue: null,
      _pendingFinalCb: null,
      _signal: signal ?? null,
      _onAbort: null,
      onDone
    };

    if (timeoutMs > 0) {
      if (timeoutMs < 1000) {
        entry._smallTimer = setTimeout(() => {
          this._failFastStream(entry, new VoidH2Error(`HTTP/2 request timed out after ${timeoutMs}ms`, {
            code: 'REQUEST_TIMEOUT',
            http2Code: H2Constants.NGHTTP2_CANCEL
          }), H2Constants.NGHTTP2_CANCEL);
        }, timeoutMs);
        entry._smallTimer.unref?.();
      } else {
        this._armDeadlineSweep();
      }
    }

    if (signal) {
      if (signal.aborted) {
        onDone(new VoidH2Error('Request aborted', { code: 'ABORT_ERR', http2Code: H2Constants.NGHTTP2_CANCEL }));
        return entry;
      }
      entry._onAbort = () => {
        this._failFastStream(entry, new VoidH2Error('Request aborted', {
          code: 'ABORT_ERR',
          http2Code: H2Constants.NGHTTP2_CANCEL
        }), H2Constants.NGHTTP2_CANCEL);
      };
      signal.addEventListener('abort', entry._onAbort, { once: true });
    }

    this._streams.set(sid, entry);

    const hpackBlock = prepared.hpackBlock;
    const maxFrame = this.remoteSettings.maxFrameSize ?? 16384;

    if (hpackBlock.length > maxFrame) {
      this._cork();
      this._sendPreEncodedHeaders(sid, hpackBlock, !hasBody, maxFrame);
      if (hasBody) {
        const available = Math.min(entry._sendWindow, this._remoteWindow);
        if (payload.length <= available) {
          entry._sendWindow -= payload.length;
          this._remoteWindow -= payload.length;
          this._sendDataFrame(sid, payload, true, maxFrame);
        } else {
          entry._localEnded = false;
          entry._writeQueue = [{ chunk: payload, offset: 0, cb: null }];
          entry._pendingFinalCb = () => { };
          this._flushFastWrites(entry);
        }
      }
      return entry;
    }

    if (!hasBody) {
      if (prepared.headersFrame.length <= 4096 && this._connected && !this.socket.writableNeedDrain) {
        const tx = this._reserveTx(prepared.headersFrame.length);
        if (tx !== null) {
          prepared.headersFrame.copy(tx.buf, tx.off);
          tx.buf[tx.off + 4] = H2_FLAG.END_HEADERS | H2_FLAG.END_STREAM;
          tx.buf.writeUInt32BE(sid, tx.off + 5);
          this._commitTx(prepared.headersFrame.length);
          this._writeSlabDirect(tx.buf, tx.off, prepared.headersFrame.length);
          return entry;
        }
      }
      const hdr9 = this._allocHdr(9);
      writeFrameHeader(hdr9, 0, hpackBlock.length, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS | H2_FLAG.END_STREAM, sid);
      this._writeScatter2(hdr9, hpackBlock);
      return entry;
    }

    const available = Math.min(entry._sendWindow, this._remoteWindow);
    if (payload.length <= available && payload.length <= maxFrame) {
      const totalBytes = prepared.headersFrame.length + 9 + payload.length;
      if (totalBytes <= 4096 && this._connected && !this.socket.writableNeedDrain) {
        const tx = this._reserveTx(totalBytes);
        if (tx !== null) {
          const { buf, off } = tx;
          prepared.headersFrame.copy(buf, off);
          buf[off + 4] = H2_FLAG.END_HEADERS;
          buf.writeUInt32BE(sid, off + 5);
          const dataHdrOff = off + prepared.headersFrame.length;
          writeFrameHeader(buf, dataHdrOff, payload.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, sid);
          payload.copy(buf, dataHdrOff + 9);
          this._commitTx(totalBytes);
          entry._sendWindow -= payload.length;
          this._remoteWindow -= payload.length;
          this._writeSlabDirect(buf, off, totalBytes);
          return entry;
        }
      }
      const hdrs = this._allocHdr(18);
      writeFrameHeader(hdrs, 0, hpackBlock.length, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, sid);
      writeFrameHeader(hdrs, 9, payload.length, H2_FRAME.DATA, H2_FLAG.END_STREAM, sid);
      entry._sendWindow -= payload.length;
      this._remoteWindow -= payload.length;
      this._writeScatter4(hdrs.subarray(0, 9), hpackBlock, hdrs.subarray(9, 18), payload);
      return entry;
    }

    this._cork();
    const hdr9 = this._allocHdr(9);
    writeFrameHeader(hdr9, 0, hpackBlock.length, H2_FRAME.HEADERS, H2_FLAG.END_HEADERS, sid);
    this._writeRaw(hdr9);
    this._writeRaw(hpackBlock);
    entry._localEnded = false;
    entry._writeQueue = [{ chunk: payload, offset: 0, cb: null }];
    entry._pendingFinalCb = () => { };
    this._flushFastWrites(entry);
    return entry;
  }

  _sendPreEncodedHeaders(sid, encoded, endStream, maxFrame) {
    if (this.destroyed || this.closed || !this.socket.writable) return;
    if (!this._connected) {
      let offset = 0;
      let first = true;
      while (offset < encoded.length) {
        const chunkLen = Math.min(maxFrame, encoded.length - offset);
        const isLast = offset + chunkLen >= encoded.length;
        const slice = encoded.subarray(offset, offset + chunkLen);
        const flags = first
          ? ((endStream ? H2_FLAG.END_STREAM : 0) | (isLast ? H2_FLAG.END_HEADERS : 0))
          : (isLast ? H2_FLAG.END_HEADERS : 0);
        const hdr9 = this._allocHdr(9);
        writeFrameHeader(hdr9, 0, chunkLen, first ? H2_FRAME.HEADERS : H2_FRAME.CONTINUATION, flags, sid);
        this._preConnectWrites.push(hdr9, slice);
        first = false;
        offset += chunkLen;
      }
      return;
    }

    this._flushTxBatch();
    const s = this.socket;
    const needCork = !this._corked;
    if (needCork) s.cork?.();
    let offset = 0;
    let first = true;
    while (offset < encoded.length) {
      const chunkLen = Math.min(maxFrame, encoded.length - offset);
      const isLast = offset + chunkLen >= encoded.length;
      const slice = encoded.subarray(offset, offset + chunkLen);
      const flags = first
        ? ((endStream ? H2_FLAG.END_STREAM : 0) | (isLast ? H2_FLAG.END_HEADERS : 0))
        : (isLast ? H2_FLAG.END_HEADERS : 0);
      const hdr9 = this._allocHdr(9);
      writeFrameHeader(hdr9, 0, chunkLen, first ? H2_FRAME.HEADERS : H2_FRAME.CONTINUATION, flags, sid);
      s.write(hdr9);
      s.write(slice);
      first = false;
      offset += chunkLen;
    }
    if (needCork) s.uncork?.();
  }

  _flushFastWrites(entry) {
    if (!entry._writeQueue || entry._writeQueue.length === 0 || entry.closed || this.closed || this.destroyed) return;
    const maxFrame = this.remoteSettings.maxFrameSize ?? 16384;
    while (entry._writeQueue.length > 0) {
      const available = Math.min(entry._sendWindow, this._remoteWindow);
      if (available <= 0) break;
      const item = entry._writeQueue[0];
      const remaining = item.chunk.length - item.offset;
      const sendLen = Math.min(remaining, available, maxFrame);
      const slice = (item.offset === 0 && sendLen === item.chunk.length)
        ? item.chunk
        : item.chunk.subarray(item.offset, item.offset + sendLen);
      const isItemDone = item.offset + sendLen >= item.chunk.length;
      const isLast = isItemDone && entry._writeQueue.length === 1;
      entry._sendWindow -= sendLen;
      this._remoteWindow -= sendLen;
      this._sendDataFrame(entry.id, slice, isLast, maxFrame);
      if (isItemDone) {
        entry._writeQueue.shift();
        if (isLast) {
          entry._localEnded = true;
          entry._writeQueue = null;
          break;
        }
      } else {
        item.offset += sendLen;
      }
    }
  }

  _cleanupFastEntry(entry) {
    if (entry._smallTimer) {
      clearTimeout(entry._smallTimer);
      entry._smallTimer = null;
    }
    entry._deadline = 0;
    if (entry._signal && entry._onAbort) {
      entry._signal.removeEventListener('abort', entry._onAbort);
      entry._onAbort = null;
    }
  }

  _failFastStream(entry, err, rstCode) {
    if (entry.closed) return;
    entry.closed = true;
    this._cleanupFastEntry(entry);
    this._streams.delete(entry.id);
    if (rstCode !== undefined && !this.destroyed && !this.closed) {
      this._writeRaw(buildRstStreamFrame(entry.id, rstCode));
    }
    const cb = entry.onDone;
    entry.onDone = null;
    cb?.(err);
    this._checkIdleClose();
  }

  _completeFastStream(entry) {
    if (entry.closed) return;
    entry.closed = true;
    entry._remoteEnded = true;
    this._cleanupFastEntry(entry);
    this._streams.delete(entry.id);
    let body;
    if (entry._chunks === null) {
      body = entry._firstChunk ?? EMPTY_BUF;
    } else {
      body = Buffer.concat(entry._chunks);
      entry._chunks = null;
    }
    entry._firstChunk = null;
    const headers = entry._resHeaders;
    const cb = entry.onDone;
    entry.onDone = null;
    cb?.(null, headers, body);
    this._checkIdleClose();
  }

  ping(payloadOrCb, maybeCb) {
    let payload;
    let cb;
    if (typeof payloadOrCb === 'function') {
      cb = payloadOrCb;
      payload = Buffer.allocUnsafe(8);
      payload.writeUInt32BE(++this._pingSeq >>> 0, 0);
      payload.writeUInt32BE(Date.now() >>> 0, 4);
    } else {
      payload = Buffer.isBuffer(payloadOrCb) ? payloadOrCb : Buffer.alloc(8);
      cb = maybeCb;
    }

    if (this.destroyed || this.closed) {
      cb?.(new VoidH2Error('Session is closed', { code: 'ERR_HTTP2_SESSION_ERROR' }));
      return false;
    }

    const key = payload.subarray(0, 8).toString('hex');
    this._pingPending.set(key, { start: performance.now(), cb });
    this._writeRaw(buildPingFrame(payload, false));
    return true;
  }

  settings(newSettings = {}, callback) {
    if (this.destroyed || this.closed) {
      callback?.(new VoidH2Error('Session is closed', { code: 'ERR_HTTP2_SESSION_ERROR' }));
      return;
    }
    this.localSettings = { ...this.localSettings, ...newSettings };
    if (newSettings.headerTableSize !== undefined) {
      this._decoder.setProtocolMaxSize(newSettings.headerTableSize);
    }
    if (newSettings.maxHeaderListSize !== undefined) {
      this._decoder.maxHeaderListSize = newSettings.maxHeaderListSize;
    }
    this._writeRaw(buildSettingsFrame(newSettings));
    if (callback) queueMicrotask(() => callback(null));
  }

  goaway(code = H2Constants.NGHTTP2_NO_ERROR, lastStreamID = this._lastRemoteStreamId, opaqueData = EMPTY_BUF) {
    if (this.destroyed || this.closed || this._goawaySent) return;
    this._goawaySent = true;
    this._writeRaw(buildGoawayFrame(lastStreamID, code, opaqueData));
  }

  close(callback) {
    if (callback) this._closeCbs.push(callback);
    if (this.closed) {
      this._flushCloseCallbacks();
      return;
    }
    this._closing = true;
    if (!this._goawaySent) {
      this.goaway(H2Constants.NGHTTP2_NO_ERROR);
    }
    this._checkIdleClose();
  }

  _checkIdleClose() {
    if (this._closing && this._streams.size === 0 && !this.closed) {
      this.closed = true;
      this._clearTimers();
      if (!this.socket.destroyed) {
        this.socket.end();
      }
      this._flushCloseCallbacks();
      this.emit('close');
    }
  }

  _flushCloseCallbacks() {
    while (this._closeCbs.length > 0) {
      const cb = this._closeCbs.shift();
      cb?.();
    }
  }

  _clearTimers() {
    if (this._idleTimer) {
      clearInterval(this._idleTimer);
      this._idleTimer = null;
    }
    if (this._unknownProtoTimer) {
      clearTimeout(this._unknownProtoTimer);
      this._unknownProtoTimer = null;
    }
    if (this._deadlineSweepTimer) {
      clearInterval(this._deadlineSweepTimer);
      this._deadlineSweepTimer = null;
    }
  }

  destroy(err, code = H2Constants.NGHTTP2_NO_ERROR) {
    if (this.destroyed) return;
    this.destroyed = true;
    this.closed = true;
    this._clearTimers();

    if (err && !this._goawaySent && this.socket.writable) {
      try {
        this.goaway(err.http2Code ?? code);
      } catch {

      }
    }

    const streamErr = err ?? new VoidH2Error('HTTP/2 session destroyed', {
      code: 'ERR_HTTP2_SESSION_ERROR',
      http2Code: code
    });

    for (const [, pending] of this._pingPending) {
      pending.cb?.(streamErr);
    }
    this._pingPending.clear();

    for (const [, stream] of this._streams) {
      if (stream.isFast) {
        stream.closed = true;
        this._cleanupFastEntry(stream);
        const cb = stream.onDone;
        stream.onDone = null;
        cb?.(streamErr);
      } else {
        stream._clearTimers();
        stream._failWaiters(streamErr);
        stream._failWriteQueue(streamErr);
        stream._closed = true;
        stream.destroy(err ? streamErr : undefined);
      }
    }
    this._streams.clear();

    if (!this.socket.destroyed) {
      this.socket.destroy();
    }

    this._flushCloseCallbacks();
    if (err && this.listenerCount('error') > 0) {
      this.emit('error', err);
    }
    this.emit('close');
  }

  _cleanupOnSocketClose() {
    if (this.destroyed && this.closed) return;
    this.closed = true;
    this.destroyed = true;
    this._clearTimers();

    const err = new VoidH2Error('HTTP/2 socket closed', {
      code: 'ECONNRESET',
      http2Code: H2Constants.NGHTTP2_INTERNAL_ERROR
    });

    for (const [, pending] of this._pingPending) {
      pending.cb?.(err);
    }
    this._pingPending.clear();

    for (const [, stream] of this._streams) {
      if (stream.isFast) {
        stream.closed = true;
        this._cleanupFastEntry(stream);
        const cb = stream.onDone;
        stream.onDone = null;
        cb?.(err);
      } else {
        stream._clearTimers();
        stream._failWaiters(err);
        stream._failWriteQueue(err);
        stream._closed = true;
        if (!stream.destroyed) stream.destroy(err);
      }
    }
    this._streams.clear();

    this._flushCloseCallbacks();
    this.emit('close');
  }

  _connectionError(code, message) {
    this.destroy(
      new VoidH2Error(message, {
        code: 'ERR_HTTP2_SESSION_ERROR',
        http2Code: code
      }),
      code
    );
  }

  _onSocketData(chunk) {
    if (this.destroyed) return;
    this._touchIdle();
    const rx = this._rx.length > 0 ? Buffer.concat([this._rx, chunk]) : chunk;
    const rxLen = rx.length;

    let off = 0;
    if (!this._prefaceReceived) {
      if (rxLen < H2_PREFACE_LEN) {
        this._rx = rx;
        return;
      }
      if (!rx.subarray(0, H2_PREFACE_LEN).equals(H2_PREFACE)) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Invalid HTTP/2 connection preface');
        return;
      }
      this._prefaceReceived = true;
      if (this._unknownProtoTimer) {
        clearTimeout(this._unknownProtoTimer);
        this._unknownProtoTimer = null;
      }
      off = H2_PREFACE_LEN;
    }

    const maxRecvFrame = this.localSettings.maxFrameSize ?? 16384;
    const prevBatch = this._inDataBatch;
    this._inDataBatch = true;

    try {
      while (off < rxLen && !this.destroyed) {
        if (this._inData !== null) {
          off = this._consumePartialData(rx, off, rxLen);
          if (off === -1) return;
          continue;
        }

        if (off + 9 > rxLen) break;

        const len = (rx[off] << 16) | (rx[off + 1] << 8) | rx[off + 2];
        if (len > maxRecvFrame) {
          this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, `Frame size ${len} exceeds maxFrameSize ${maxRecvFrame}`);
          return;
        }

        const type = rx[off + 3];
        const flags = rx[off + 4];
        const sid = ((rx[off + 5] & 0x7f) * 0x1000000) + ((rx[off + 6] << 16) | (rx[off + 7] << 8) | rx[off + 8]);

        if (type === H2_FRAME.DATA && off + 9 + len > rxLen && this._continuing === null) {
          if (sid === 0) {
            this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'DATA frame on stream 0');
            return;
          }
          off += 9;
          const padded = (flags & H2_FLAG.PADDED) !== 0;
          const endStream = (flags & H2_FLAG.END_STREAM) !== 0;
          if (padded && len < 1) {
            this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Empty padded DATA frame');
            return;
          }
          this._inData = {
            sid,
            remaining: len,
            needPadLen: padded,
            dataRemaining: padded ? 0 : len,
            endStream
          };
          off = this._consumePartialData(rx, off, rxLen);
          if (off === -1) return;
          continue;
        }

        if (off + 9 + len > rxLen) break;

        const payload = rx.subarray(off + 9, off + 9 + len);
        off += 9 + len;

        this._handleFrame(type, flags, sid, payload);
      }
    } finally {
      this._inDataBatch = prevBatch;
      if (!prevBatch) {
        this._flushTxBatch();
        if (this._corked && !this._uncorkScheduled) {
          this._corked = false;
          if (!this.destroyed) this.socket.uncork?.();
        }
      }
    }

    this._rx = off < rxLen ? Buffer.from(rx.subarray(off)) : EMPTY_BUF;
  }

  _consumePartialData(rx, off, rxLen) {
    const st = this._inData;
    if (st.needPadLen) {
      if (off >= rxLen) return off;
      const padLen = rx[off++];
      st.needPadLen = false;
      st.remaining -= 1;
      this._localWindow -= 1;
      if (this._localWindow < 0) {
        this._connectionError(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR, 'Connection flow-control window exceeded');
        return -1;
      }
      this._localConsumed += 1;
      if (padLen > st.remaining) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'DATA padding exceeds payload length');
        return -1;
      }
      st.dataRemaining = st.remaining - padLen;
    }

    const avail = rxLen - off;
    const take = Math.min(avail, st.remaining);
    if (take > 0) {
      this._localWindow -= take;
      if (this._localWindow < 0) {
        this._connectionError(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR, 'Connection flow-control window exceeded');
        return -1;
      }
      this._localConsumed += take;
      if (this._localConsumed >= Math.floor(this._localWindowTarget / 2)) {
        const inc = this._localConsumed;
        this._localConsumed = 0;
        this._localWindow += inc;
        this._writeWindowUpdate(0, inc);
      }
    }

    const dataTake = Math.min(take, st.dataRemaining);
    const slice = dataTake > 0
      ? ((off === 0 && dataTake === rxLen) ? rx : rx.subarray(off, off + dataTake))
      : EMPTY_BUF;

    if (dataTake > 0) st.dataRemaining -= dataTake;
    st.remaining -= take;
    off += take;

    const isDone = st.remaining === 0;
    const endStream = isDone && st.endStream;
    const sid = st.sid;
    if (isDone) this._inData = null;

    this._deliverData(sid, slice, endStream);
    return off;
  }

  _deliverData(sid, data, endStream) {
    const stream = this._streams.get(sid);
    if (!stream) {
      if (this._isServer && ((sid & 1) === 0 || sid > this._lastRemoteStreamId)) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, `DATA frame on invalid or idle stream ${sid}`);
      }
      return;
    }

    if (stream.isFast) {
      if (data.length > 0) {
        stream._recvWindow -= data.length;
        if (stream._recvWindow < 0) {
          this._failFastStream(stream, new VoidH2Error('Stream flow-control error', {
            code: 'ERR_HTTP2_FLOW_CONTROL_ERROR',
            http2Code: H2Constants.NGHTTP2_FLOW_CONTROL_ERROR
          }), H2Constants.NGHTTP2_FLOW_CONTROL_ERROR);
          return;
        }
        stream._recvConsumed += data.length;
        if (stream._firstChunk === null && stream._chunks === null) {
          stream._firstChunk = data;
        } else {
          if (stream._chunks === null) {
            stream._chunks = [stream._firstChunk, data];
            stream._firstChunk = null;
          } else {
            stream._chunks.push(data);
          }
        }
        if (!endStream) {
          const threshold = Math.max(1, Math.floor(stream._recvWindowTarget / 2));
          if (stream._recvConsumed >= threshold) {
            const inc = stream._recvConsumed;
            stream._recvConsumed = 0;
            stream._recvWindow += inc;
            this._writeWindowUpdate(stream.id, inc);
          }
        }
      }
      if (endStream) {
        this._completeFastStream(stream);
      }
      return;
    }

    stream._onData(data, endStream);
  }

  _handleFrame(type, flags, sid, payload) {
    if (this._continuing !== null && (type !== H2_FRAME.CONTINUATION || sid !== this._continuing.sid)) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Expected CONTINUATION frame');
      return;
    }

    switch (type) {
      case H2_FRAME.DATA:
        this._handleDataFrame(flags, sid, payload);
        break;
      case H2_FRAME.HEADERS:
        this._handleHeadersFrame(flags, sid, payload);
        break;
      case H2_FRAME.PRIORITY:
        if (sid === 0 || payload.length !== 5) {
          this._recordInvalidFrame(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Invalid PRIORITY frame');
        } else if ((payload.readUInt32BE(0) & 0x7fffffff) === sid) {
          this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Stream cannot depend on itself');
        }
        break;
      case H2_FRAME.RST_STREAM:
        this._handleRstStreamFrame(sid, payload);
        break;
      case H2_FRAME.SETTINGS:
        this._handleSettingsFrame(flags, sid, payload);
        break;
      case H2_FRAME.PUSH_PROMISE:
        this._handlePushPromiseFrame(flags, sid, payload);
        break;
      case H2_FRAME.PING:
        this._handlePingFrame(flags, sid, payload);
        break;
      case H2_FRAME.GOAWAY:
        this._handleGoawayFrame(sid, payload);
        break;
      case H2_FRAME.WINDOW_UPDATE:
        this._handleWindowUpdateFrame(sid, payload);
        break;
      case H2_FRAME.CONTINUATION:
        this._handleContinuationFrame(flags, sid, payload);
        break;
      default:
        break;
    }
  }

  _recordInvalidFrame(code, msg) {
    this._invalidFrames += 1;
    if (this._invalidFrames >= this._maxInvalidFrames) {
      this._connectionError(H2Constants.NGHTTP2_ENHANCE_YOUR_CALM, msg);
    } else {
      this._connectionError(code, msg);
    }
  }

  _handleDataFrame(flags, sid, payload) {
    if (sid === 0) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'DATA frame on stream 0');
      return;
    }

    const flowLen = payload.length;
    this._localWindow -= flowLen;
    if (this._localWindow < 0) {
      this._connectionError(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR, 'Connection flow-control window exceeded');
      return;
    }
    this._localConsumed += flowLen;
    if (this._localConsumed >= Math.floor(this._localWindowTarget / 2)) {
      const inc = this._localConsumed;
      this._localConsumed = 0;
      this._localWindow += inc;
      this._writeWindowUpdate(0, inc);
    }

    let data = payload;
    if (flags & H2_FLAG.PADDED) {
      if (payload.length < 1) {
        this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Empty padded DATA frame');
        return;
      }
      const padLen = payload[0];
      if (padLen >= payload.length) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'DATA padding exceeds payload length');
        return;
      }
      data = payload.subarray(1, payload.length - padLen);
    }

    this._deliverData(sid, data, (flags & H2_FLAG.END_STREAM) !== 0);
  }

  _extractHeaderFragment(flags, payload, sid, extraPrefixLen = 0) {
    let start = extraPrefixLen;
    let end = payload.length;
    if (flags & H2_FLAG.PADDED) {
      if (payload.length < 1 + extraPrefixLen) {
        this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Invalid padded HEADERS frame');
        return null;
      }
      const padLen = payload[0];
      start += 1;
      end -= padLen;
    }
    if (flags & H2_FLAG.PRIORITY) {
      if (start + 5 > end) {
        this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Truncated PRIORITY section in HEADERS frame');
        return null;
      }
      const depSid = payload.readUInt32BE(start) & 0x7fffffff;
      if (depSid === sid) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'HEADERS stream cannot depend on itself');
        return null;
      }
      start += 5;
    }
    if (start > end) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'HEADERS frame offsets invalid');
      return null;
    }
    return payload.subarray(start, end);
  }

  _handleHeadersFrame(flags, sid, payload) {
    if (sid === 0) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'HEADERS frame on stream 0');
      return;
    }
    const fragment = this._extractHeaderFragment(flags, payload, sid, 0);
    if (!fragment) return;

    if (flags & H2_FLAG.END_HEADERS) {
      this._completeHeaderBlock(H2_FRAME.HEADERS, sid, flags, fragment);
    } else {
      const maxBlock = Math.max(65536, (this.localSettings.maxHeaderListSize ?? 65535) * 2);
      if (fragment.length > maxBlock) {
        this._connectionError(H2Constants.NGHTTP2_COMPRESSION_ERROR, 'Header block exceeds size limit');
        return;
      }
      this._continuing = {
        type: H2_FRAME.HEADERS,
        sid,
        flags,
        totalBytes: fragment.length,
        chunks: [fragment]
      };
    }
  }

  _handlePushPromiseFrame(flags, sid, payload) {
    if (this._isServer || sid === 0) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Invalid PUSH_PROMISE frame');
      return;
    }
    const padOffset = (flags & H2_FLAG.PADDED) ? 1 : 0;
    if (payload.length < padOffset + 4) {
      this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Truncated PUSH_PROMISE frame');
      return;
    }
    const padLen = padOffset ? payload[0] : 0;
    const promisedSid = payload.readUInt32BE(padOffset) & 0x7fffffff;
    if (promisedSid === 0 || (promisedSid & 1) !== 0) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, `Invalid promised stream ID ${promisedSid}`);
      return;
    }
    const end = payload.length - padLen;
    const start = padOffset + 4;
    if (start > end) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Invalid PUSH_PROMISE padding');
      return;
    }
    const fragment = payload.subarray(start, end);

    if (flags & H2_FLAG.END_HEADERS) {
      this._completeHeaderBlock(H2_FRAME.PUSH_PROMISE, sid, flags, fragment, promisedSid);
    } else {
      const maxBlock = Math.max(65536, (this.localSettings.maxHeaderListSize ?? 65535) * 2);
      if (fragment.length > maxBlock) {
        this._connectionError(H2Constants.NGHTTP2_COMPRESSION_ERROR, 'PUSH_PROMISE header block exceeds size limit');
        return;
      }
      this._continuing = {
        type: H2_FRAME.PUSH_PROMISE,
        sid,
        flags,
        promisedSid,
        totalBytes: fragment.length,
        chunks: [fragment]
      };
    }
  }

  _handleContinuationFrame(flags, sid, payload) {
    const cont = this._continuing;
    if (!cont || sid === 0 || sid !== cont.sid) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Unexpected CONTINUATION frame');
      return;
    }
    const maxBlock = Math.max(65536, (this.localSettings.maxHeaderListSize ?? 65535) * 2);
    cont.totalBytes += payload.length;
    if (cont.totalBytes > maxBlock) {
      this._continuing = null;
      this._connectionError(H2Constants.NGHTTP2_COMPRESSION_ERROR, 'CONTINUATION header block exceeds size limit');
      return;
    }
    cont.chunks.push(payload);
    if (flags & H2_FLAG.END_HEADERS) {
      this._continuing = null;
      const fullBlock = Buffer.concat(cont.chunks);
      this._completeHeaderBlock(cont.type, sid, cont.flags, fullBlock, cont.promisedSid);
    }
  }

  _completeHeaderBlock(type, sid, flags, block, promisedSid) {
    let headers;
    try {
      headers = this._decoder.decode(block);
    } catch (err) {
      this._connectionError(err.http2Code ?? H2Constants.NGHTTP2_COMPRESSION_ERROR, err.message);
      return;
    }

    if (type === H2_FRAME.PUSH_PROMISE) {
      const pushed = new VoidH2Stream(promisedSid, this, { localEnded: true });
      this._streams.set(promisedSid, pushed);
      this.emit('stream', pushed, headers, flags);
      return;
    }

    const endStream = (flags & H2_FLAG.END_STREAM) !== 0;

    if (this._isServer) {
      const existing = this._streams.get(sid);
      if (existing) {
        if (!endStream) {
          this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Second HEADERS frame without END_STREAM');
          return;
        }
        existing.emit('trailers', headers, flags);
        existing._onRemoteEnd();
        return;
      }

      if ((sid & 1) === 0 || sid <= this._lastRemoteStreamId) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, `Invalid client stream ID ${sid}`);
        return;
      }
      this._lastRemoteStreamId = sid;

      if (this._goawaySent || this._streams.size >= (this.localSettings.maxConcurrentStreams ?? 1000)) {
        this._rejectedStreams += 1;
        this._writeRaw(buildRstStreamFrame(sid, H2Constants.NGHTTP2_REFUSED_STREAM));
        if (this._rejectedStreams >= this._maxRejectedStreams) {
          this._connectionError(H2Constants.NGHTTP2_ENHANCE_YOUR_CALM, 'Too many rejected streams');
        }
        return;
      }

      const stream = this._acquireServerStream(sid, endStream);
      this._streams.set(sid, stream);
      if (this._fastServerHandler !== null) {
        this._fastServerHandler(stream, headers);
      } else {
        this.emit('stream', stream, headers, flags);
      }
      return;
    }

    const stream = this._streams.get(sid);
    if (!stream) return;

    const status = Number(headers[':status'] ?? 0);
    if (stream.isFast) {
      if (status >= 100 && status < 200) {
        return;
      }
      if (!stream._receivedResponse) {
        stream._receivedResponse = true;
        stream._resHeaders = headers;
      }
      if (endStream) {
        this._completeFastStream(stream);
      }
      return;
    }

    if (status >= 100 && status < 200) {
      stream.emit('headers', headers, flags);
    } else if (!stream._receivedResponse) {
      stream._receivedResponse = true;
      stream.emit('response', headers, flags);
    } else {
      stream.emit('trailers', headers, flags);
    }

    if (endStream) {
      stream._onRemoteEnd();
    }
  }

  _handleRstStreamFrame(sid, payload) {
    if (sid === 0 || payload.length !== 4) {
      this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Invalid RST_STREAM frame');
      return;
    }
    const errCode = payload.readUInt32BE(0);
    const stream = this._streams.get(sid);
    if (!stream) return;
    if (stream.isFast) {
      this._failFastStream(stream, new VoidH2Error(`Stream ${sid} reset with code ${errCode}`, {
        code: 'H2_STREAM_RESET',
        http2Code: errCode
      }));
      return;
    }
    stream._onRemoteReset(errCode);
  }

  _handleSettingsFrame(flags, sid, payload) {
    if (sid !== 0) {
      this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'SETTINGS frame on non-zero stream');
      return;
    }
    if (flags & H2_FLAG.ACK) {
      if (payload.length !== 0) {
        this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'SETTINGS ACK with non-zero payload');
      }
      return;
    }
    if (payload.length % 6 !== 0) {
      this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'SETTINGS payload length not multiple of 6');
      return;
    }

    const prevInitialWindow = this.remoteSettings.initialWindowSize ?? 65535;
    for (let off = 0; off + 6 <= payload.length; off += 6) {
      const id = payload.readUInt16BE(off);
      const val = payload.readUInt32BE(off + 2);
      if (id === H2Constants.NGHTTP2_SETTINGS_ENABLE_PUSH) {
        if (val !== 0 && val !== 1) {
          this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'SETTINGS_ENABLE_PUSH must be 0 or 1');
          return;
        }
        if (!this._isServer && val === 1) {
          this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'Server MUST NOT send SETTINGS_ENABLE_PUSH = 1');
          return;
        }
      } else if (id === H2Constants.NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE && val > MAX_WINDOW_LIMIT) {
        this._connectionError(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR, 'SETTINGS_INITIAL_WINDOW_SIZE overflow');
        return;
      } else if (id === H2Constants.NGHTTP2_SETTINGS_MAX_FRAME_SIZE && (val < 16384 || val > 16777215)) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'SETTINGS_MAX_FRAME_SIZE out of bounds');
        return;
      }
    }

    const incoming = decodeSettingsPayload(payload);
    Object.assign(this.remoteSettings, incoming);

    if (incoming.headerTableSize !== undefined) {
      this._encoder.updateMaxTableSize(incoming.headerTableSize);
    }

    if (incoming.initialWindowSize !== undefined) {
      const delta = incoming.initialWindowSize - prevInitialWindow;
      if (delta !== 0) {
        for (const stream of this._streams.values()) {
          stream._sendWindow += delta;
          if (stream._sendWindow > MAX_WINDOW_LIMIT) {
            this._connectionError(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR, 'Stream send window overflow');
            return;
          }
          if (delta > 0) {
            if (stream.isFast) this._flushFastWrites(stream);
            else stream._flushWrites();
          }
        }
      }
    }

    this._writeRaw(SETTINGS_ACK_FRAME);
    this.emit('remoteSettings', this.remoteSettings);
  }

  _handlePingFrame(flags, sid, payload) {
    if (sid !== 0 || payload.length !== 8) {
      this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Invalid PING frame');
      return;
    }
    if (flags & H2_FLAG.ACK) {
      const key = payload.toString('hex');
      const pending = this._pingPending.get(key);
      if (pending) {
        this._pingPending.delete(key);
        const rtt = Number((performance.now() - pending.start).toFixed(3));
        pending.cb?.(null, rtt, Buffer.from(payload));
      }
    } else {
      this._writeRaw(buildPingFrame(payload, true));
    }
  }

  _handleGoawayFrame(sid, payload) {
    if (sid !== 0 || payload.length < 8) {
      this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Invalid GOAWAY frame');
      return;
    }
    const lastStreamId = payload.readUInt32BE(0) & 0x7fffffff;
    const errorCode = payload.readUInt32BE(4);
    const opaqueData = payload.subarray(8);
    this._goawayReceived = true;

    this.emit('goaway', errorCode, lastStreamId, opaqueData);

    for (const [streamId, stream] of this._streams) {
      if (streamId > lastStreamId) {
        const err = new VoidH2Error(`Session received GOAWAY (code=${errorCode})`, {
          code: 'ERR_HTTP2_GOAWAY_SESSION',
          http2Code: errorCode || H2Constants.NGHTTP2_REFUSED_STREAM
        });
        if (stream.isFast) {
          this._failFastStream(stream, err);
        } else {
          stream._clearTimers();
          stream._failWaiters(err);
          stream._failWriteQueue(err);
          stream._closed = true;
          this._streams.delete(streamId);
          stream.destroy(err);
        }
      }
    }
  }

  _handleWindowUpdateFrame(sid, payload) {
    if (payload.length !== 4) {
      this._connectionError(H2Constants.NGHTTP2_FRAME_SIZE_ERROR, 'Invalid WINDOW_UPDATE frame');
      return;
    }
    const inc = payload.readUInt32BE(0) & 0x7fffffff;
    if (inc === 0) {
      if (sid === 0) {
        this._connectionError(H2Constants.NGHTTP2_PROTOCOL_ERROR, 'WINDOW_UPDATE increment 0 on stream 0');
      } else {
        const s = this._streams.get(sid);
        if (s?.isFast) {
          this._failFastStream(s, new VoidH2Error('Invalid WINDOW_UPDATE 0', {
            code: 'ERR_HTTP2_PROTOCOL_ERROR',
            http2Code: H2Constants.NGHTTP2_PROTOCOL_ERROR
          }), H2Constants.NGHTTP2_PROTOCOL_ERROR);
        } else {
          s?.close(H2Constants.NGHTTP2_PROTOCOL_ERROR);
        }
      }
      return;
    }

    if (sid === 0) {
      this._remoteWindow += inc;
      if (this._remoteWindow > MAX_WINDOW_LIMIT) {
        this._connectionError(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR, 'Connection send window overflow');
        return;
      }
      for (const stream of this._streams.values()) {
        if (stream.isFast) this._flushFastWrites(stream);
        else stream._flushWrites();
      }
    } else {
      const stream = this._streams.get(sid);
      if (!stream) return;
      stream._sendWindow += inc;
      if (stream._sendWindow > MAX_WINDOW_LIMIT) {
        if (stream.isFast) {
          this._failFastStream(stream, new VoidH2Error('Stream flow-control error', {
            code: 'ERR_HTTP2_FLOW_CONTROL_ERROR',
            http2Code: H2Constants.NGHTTP2_FLOW_CONTROL_ERROR
          }), H2Constants.NGHTTP2_FLOW_CONTROL_ERROR);
        } else {
          stream.close(H2Constants.NGHTTP2_FLOW_CONTROL_ERROR);
        }
        return;
      }
      if (stream.isFast) this._flushFastWrites(stream);
      else stream._flushWrites();
    }
  }
}

export class VoidServerSession extends VoidH2Session {
  constructor(socket, settings, sessionOptions) {
    super(socket, true, settings, sessionOptions);
  }
}

export class VoidClientSession extends VoidH2Session {
  constructor(socket, settings, sessionOptions) {
    super(socket, false, settings, sessionOptions);
  }
}
