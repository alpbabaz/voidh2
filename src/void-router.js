import http2 from 'node:http2';
import fs from 'node:fs';
import path from 'node:path';
import { HttpError } from './void-errors.js';
import { compressBuffer, isCompressibleType, negotiateEncoding } from './void-codec.js';

const VOID_MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.cjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.ico': 'image/x-icon',
  '.wasm': 'application/wasm',
  '.pdf': 'application/pdf',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm'
});

const { constants, sensitiveHeaders } = http2;

const PSEUDO_HEADERS = new Set([
  constants.HTTP2_HEADER_STATUS,
  constants.HTTP2_HEADER_METHOD,
  constants.HTTP2_HEADER_AUTHORITY,
  constants.HTTP2_HEADER_SCHEME,
  constants.HTTP2_HEADER_PATH,
  constants.HTTP2_HEADER_PROTOCOL
]);

/**
 * Compiles a route pattern like `/users/:id/files/*path` into a RegExp and parameter names.
 * @param {string} pattern
 */
function compilePattern(pattern) {
  const normalized = pattern === '/' ? '/' : pattern.replace(/\/+$/, '') || '/';
  if (!normalized.includes(':') && !normalized.includes('*')) {
    return { exact: normalized, regex: null, keys: [] };
  }

  const keys = [];
  const segments = normalized.split('/').filter(Boolean);
  const parts = segments.map((seg) => {
    if (seg.startsWith(':')) {
      keys.push(seg.slice(1));
      return '([^/]+)';
    }
    if (seg.startsWith('*')) {
      keys.push(seg.slice(1) || 'wildcard');
      return '(.*)';
    }
    return seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  });

  const regex = new RegExp(`^/${parts.join('/')}$`);
  return { exact: null, regex, keys };
}

const STATIC_JSON_200_VOID = Object.freeze({
  [constants.HTTP2_HEADER_STATUS]: 200,
  'content-type': 'application/json; charset=utf-8',
  server: 'voidh2',
  'x-void-powered': 'voidsociety'
});

const STATIC_JSON_200_PLAIN = Object.freeze({
  [constants.HTTP2_HEADER_STATUS]: 200,
  'content-type': 'application/json; charset=utf-8'
});

const STATIC_TEXT_200_VOID = Object.freeze({
  [constants.HTTP2_HEADER_STATUS]: 200,
  'content-type': 'text/plain; charset=utf-8',
  server: 'voidh2',
  'x-void-powered': 'voidsociety'
});

const STATIC_TEXT_200_PLAIN = Object.freeze({
  [constants.HTTP2_HEADER_STATUS]: 200,
  'content-type': 'text/plain; charset=utf-8'
});

/**
 * Request/response context passed to voidh2 route handlers and middleware.
 */
export class H2Context {
  /**
   * @param {object} opts
   * @param {import('node:http2').ServerHttp2Stream} opts.stream
   * @param {import('node:http2').IncomingHttpHeaders} opts.headers
   * @param {object} [opts.compression]
   * @param {number} [opts.maxBodySize]
   * @param {boolean} [opts.poweredBy]
   * @param {(bytes: number) => void} [opts.onBytesOut]
   * @param {(bytes: number) => void} [opts.onBytesIn]
   */
  constructor(opts) {
    this.stream = opts.stream;
    this.session = opts.stream.session;
    this.headers = opts.headers;
    this.method = opts.headers[constants.HTTP2_HEADER_METHOD] ?? 'GET';
    this.rawPath = opts.headers[constants.HTTP2_HEADER_PATH] ?? '/';

    const qIdx = this.rawPath.indexOf('?');
    this.path = qIdx === -1 ? this.rawPath : (this.rawPath.slice(0, qIdx) || '/');
    this._rawQuery = qIdx === -1 ? '' : this.rawPath.slice(qIdx + 1);
    this._query = null;
    this._params = null;
    this._state = null;

    this._statusCode = 200;
    this._resHeaders = null;
    this._sensitiveHeaderNames = null;
    this._responded = false;
    this._poweredBy = opts.poweredBy ?? true;
    this._compression = opts.compression ?? { enabled: true, threshold: 16384 };
    this._maxBodySize = opts.maxBodySize ?? 10 * 1024 * 1024;
    this._onBytesOut = opts.onBytesOut;
    this._onBytesIn = opts.onBytesIn;
    this._bodyBuffer = null;
  }

  get authority() {
    return this.headers[constants.HTTP2_HEADER_AUTHORITY] ?? this.headers.host ?? '';
  }

  get scheme() {
    return this.headers[constants.HTTP2_HEADER_SCHEME] ?? 'https';
  }

  /** @returns {Record<string, string>} */
  get params() {
    if (this._params === null) this._params = {};
    return this._params;
  }

  /** @returns {Record<string, unknown>} */
  get state() {
    if (this._state === null) this._state = {};
    return this._state;
  }

  /** @returns {URLSearchParams} */
  get query() {
    if (this._query === null) {
      this._query = new URLSearchParams(this._rawQuery);
    }
    return this._query;
  }

  /**
   * Returns a request header value (case-insensitive).
   * @param {string} name
   */
  get(name) {
    return this.headers[name.toLowerCase()];
  }

  /**
   * Sets a response header.
   * @param {string} name
   * @param {string|number|string[]} value
   * @returns {this}
   */
  set(name, value) {
    const key = name.toLowerCase();
    if (!PSEUDO_HEADERS.has(key)) {
      if (this._resHeaders === null) this._resHeaders = {};
      this._resHeaders[key] = value;
    }
    return this;
  }

  /**
   * Marks response headers as HPACK sensitive (never-indexed) per RFC 7541 Section 7.1.3.
   * @param {...string} headerNames
   * @returns {this}
   */
  sensitive(...headerNames) {
    if (this._sensitiveHeaderNames === null) {
      this._sensitiveHeaderNames = new Set();
    }
    for (const name of headerNames.flat()) {
      this._sensitiveHeaderNames.add(String(name).toLowerCase());
    }
    return this;
  }

  /**
   * Sets the HTTP status code.
   * @param {number} code
   * @returns {this}
   */
  status(code) {
    this._statusCode = code;
    return this;
  }

  /**
   * Reads the entire request body as a Buffer (cached after first read).
   * @param {number} [maxBytes=this._maxBodySize]
   * @returns {Promise<Buffer>}
   */
  async readBuffer(maxBytes = this._maxBodySize) {
    if (this._bodyBuffer !== null) return this._bodyBuffer;
    if (this.method === 'GET' || this.method === 'HEAD') {
      this._bodyBuffer = Buffer.alloc(0);
      return this._bodyBuffer;
    }

    const chunks = [];
    let total = 0;

    for await (const chunk of this.stream) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        throw HttpError.payloadTooLarge(`Request body exceeds limit of ${maxBytes} bytes`);
      }
      chunks.push(buf);
    }

    if (this._onBytesIn) this._onBytesIn(total);
    this._bodyBuffer = Buffer.concat(chunks);
    return this._bodyBuffer;
  }

  /**
   * Reads the request body as a UTF-8 string.
   * @param {number} [maxBytes]
   * @returns {Promise<string>}
   */
  async readText(maxBytes) {
    const buf = await this.readBuffer(maxBytes);
    return buf.toString('utf8');
  }

  /**
   * Reads and parses the request body as JSON, with optional zero-dependency schema validation.
   * @param {number|{ required?: string[], types?: Record<string, 'string'|'number'|'boolean'|'object'|'array'>, maxBytes?: number }} [optionsOrMaxBytes]
   * @returns {Promise<any>}
   */
  async readJson(optionsOrMaxBytes) {
    const isSchema = optionsOrMaxBytes !== null && typeof optionsOrMaxBytes === 'object';
    const maxBytes = isSchema ? optionsOrMaxBytes.maxBytes : optionsOrMaxBytes;
    const raw = await this.readText(maxBytes);
    if (!raw) {
      if (isSchema && optionsOrMaxBytes.required?.length) {
        throw HttpError.badRequest('Request body is required', { missing: optionsOrMaxBytes.required });
      }
      return null;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw HttpError.badRequest('Invalid JSON payload', { reason: err.message });
    }

    if (isSchema && parsed !== null && typeof parsed === 'object') {
      if (Array.isArray(optionsOrMaxBytes.required)) {
        for (const field of optionsOrMaxBytes.required) {
          if (parsed[field] === undefined || parsed[field] === null || parsed[field] === '') {
            throw new HttpError(400, `Missing required field "${field}"`, {
              code: 'VOID_VALIDATION_ERROR',
              details: { field, rule: 'required' }
            });
          }
        }
      }
      if (optionsOrMaxBytes.types) {
        for (const [field, expected] of Object.entries(optionsOrMaxBytes.types)) {
          if (parsed[field] === undefined) continue;
          const actual = Array.isArray(parsed[field]) ? 'array' : typeof parsed[field];
          if (actual !== expected) {
            throw new HttpError(400, `Field "${field}" expected ${expected}, got ${actual}`, {
              code: 'VOID_VALIDATION_ERROR',
              details: { field, expected, actual }
            });
          }
        }
      }
    }

    return parsed;
  }

  /**
   * Reads and parses `application/x-www-form-urlencoded` body into an object.
   * @param {number} [maxBytes]
   * @returns {Promise<Record<string, string>>}
   */
  async readForm(maxBytes) {
    const raw = await this.readText(maxBytes);
    return Object.fromEntries(new URLSearchParams(raw));
  }

  /**
   * Reads and parses `multipart/form-data` payloads into `{ fields, files }` with zero dependencies.
   * @param {number} [maxBytes]
   * @returns {Promise<{ fields: Record<string, string>, files: Array<{ fieldname: string, filename: string, contentType: string, data: Buffer }> }>}
   */
  async readMultipart(maxBytes) {
    const ct = String(this.get('content-type') ?? '');
    const match = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(ct);
    if (!match) {
      throw HttpError.badRequest('Missing multipart/form-data boundary');
    }
    const boundary = `--${match[1] ?? match[2]}`;
    const body = await this.readBuffer(maxBytes);
    const boundaryBuf = Buffer.from(boundary, 'latin1');
    const headerSep = Buffer.from('\r\n\r\n', 'latin1');

    const fields = {};
    const files = [];

    let pos = body.indexOf(boundaryBuf);
    while (pos !== -1) {
      const partStart = pos + boundaryBuf.length;
      if (body[partStart] === 0x2d && body[partStart + 1] === 0x2d) break; // -- closing boundary

      const contentStart = body[partStart] === 0x0d && body[partStart + 1] === 0x0a
        ? partStart + 2
        : partStart;

      const nextBoundary = body.indexOf(boundaryBuf, contentStart);
      if (nextBoundary === -1) break;

      const partEnd = body[nextBoundary - 2] === 0x0d && body[nextBoundary - 1] === 0x0a
        ? nextBoundary - 2
        : nextBoundary;

      const part = body.subarray(contentStart, partEnd);
      const sepIdx = part.indexOf(headerSep);
      if (sepIdx !== -1) {
        const rawHeaders = part.subarray(0, sepIdx).toString('utf8');
        const data = part.subarray(sepIdx + 4);
        const dispMatch = /name="([^"]+)"/i.exec(rawHeaders);
        const fileMatch = /filename="([^"]*)"/i.exec(rawHeaders);
        const typeMatch = /content-type:\s*([^\r\n]+)/i.exec(rawHeaders);
        const fieldname = dispMatch?.[1] ?? 'field';

        if (fileMatch) {
          files.push({
            fieldname,
            filename: fileMatch[1],
            contentType: typeMatch?.[1]?.trim() ?? 'application/octet-stream',
            data: Buffer.from(data)
          });
        } else {
          fields[fieldname] = data.toString('utf8');
        }
      }
      pos = nextBoundary;
    }

    return { fields, files };
  }

  /**
   * Accepts an RFC 8441 Extended CONNECT stream (`:method: CONNECT`, `:protocol: ...`)
   * and returns the bidirectional HTTP/2 stream.
   * @param {Record<string, string|number|string[]>} [headers={}]
   * @returns {import('node:http2').ServerHttp2Stream}
   */
  acceptExtendedConnect(headers = {}) {
    if (!this._responded && !this.stream.destroyed && !this.stream.closed) {
      this._responded = true;
      this.stream.respond({
        [constants.HTTP2_HEADER_STATUS]: 200,
        ...this._resHeaders,
        ...headers
      });
    }
    return this.stream;
  }

  /**
   * Sends RFC 8297 `103 Early Hints` informational headers before the final response.
   * @param {Record<string, string|string[]>} headers
   */
  earlyHints(headers) {
    if (this.stream.destroyed || this.stream.closed || this._responded) return;
    if (typeof this.stream.additionalHeaders === 'function') {
      this.stream.additionalHeaders({
        [constants.HTTP2_HEADER_STATUS]: 103,
        ...headers
      });
    }
  }

  /**
   * Initiates an HTTP/2 Server Push stream if supported by the client (`enablePush`).
   * Resolves with the pushed stream or `null` if push is disabled/rejected.
   *
   * @param {string} path
   * @param {Record<string, string|number|string[]>} [headers={}]
   * @returns {Promise<import('node:http2').ServerHttp2Stream|null>}
   */
  push(path, headers = {}) {
    if (!this.stream.pushAllowed || this.stream.destroyed || this.stream.closed) {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      this.stream.pushStream(
        {
          [constants.HTTP2_HEADER_METHOD]: 'GET',
          [constants.HTTP2_HEADER_PATH]: path,
          ...headers
        },
        (err, pushStream) => {
          if (err || !pushStream) {
            resolve(null);
            return;
          }
          resolve(pushStream);
        }
      );
    });
  }

  /**
   * Pushes an asset/payload over HTTP/2 Server Push in a single call.
   * @param {string} assetPath
   * @param {string|Buffer} content
   * @param {string} [contentType='application/octet-stream']
   * @param {Record<string, string|number|string[]>} [headers={}]
   * @returns {Promise<boolean>}
   */
  async pushAsset(assetPath, content, contentType = 'application/octet-stream', headers = {}) {
    const ps = await this.push(assetPath, headers);
    if (!ps || ps.destroyed || ps.closed) return false;
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    ps.respond({
      [constants.HTTP2_HEADER_STATUS]: 200,
      'content-type': contentType,
      'content-length': String(buf.length),
      ...headers
    });
    ps.end(buf);
    return true;
  }

  /**
   * Pushes a JSON payload over HTTP/2 Server Push.
   * @param {string} assetPath
   * @param {unknown} data
   * @param {Record<string, string|number|string[]>} [headers={}]
   * @returns {Promise<boolean>}
   */
  pushJson(assetPath, data, headers = {}) {
    return this.pushAsset(assetPath, JSON.stringify(data), 'application/json; charset=utf-8', headers);
  }

  /**
   * Opens a Server-Sent Events (SSE) stream over HTTP/2.
   * @returns {{ send: (data: unknown, event?: string, id?: string) => void, comment: (text: string) => void, close: () => void }}
   */
  sse() {
    const stream = this.stream;
    const onBytesOut = this._onBytesOut;
    if (this._responded || stream.destroyed || stream.closed) {
      return { send: () => {}, comment: () => {}, close: () => {} };
    }
    this._responded = true;
    stream.respond({
      [constants.HTTP2_HEADER_STATUS]: 200,
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform'
    });

    const writeLine = (chunk) => {
      if (!stream.destroyed && !stream.closed) {
        stream.write(chunk);
        if (onBytesOut) onBytesOut(Buffer.byteLength(chunk));
      }
    };

    return {
      send(data, event, id) {
        let payload = '';
        if (id !== undefined) payload += `id: ${id}\n`;
        if (event !== undefined) payload += `event: ${event}\n`;
        const serialized = typeof data === 'string' ? data : JSON.stringify(data);
        for (const line of serialized.split('\n')) {
          payload += `data: ${line}\n`;
        }
        payload += '\n';
        writeLine(payload);
      },
      comment(text) {
        writeLine(`: ${text}\n\n`);
      },
      close() {
        if (!stream.destroyed && !stream.closed) {
          stream.end();
        }
      }
    };
  }

  /**
   * Sends a response with automatic compression negotiation and HEAD handling.
   * @param {string|Buffer|Uint8Array|null} [body='']
   * @param {number} [statusCode]
   */
  send(body = '', statusCode) {
    if (this._responded || this.stream.destroyed || this.stream.closed) return;
    this._responded = true;

    const status = statusCode ?? this._statusCode;

    // Ultra-fast zero-allocation path for plain 200 text/json without custom headers
    if (
      this._resHeaders === null &&
      this._sensitiveHeaderNames === null &&
      status === 200 &&
      this.method !== 'HEAD' &&
      typeof body === 'string' &&
      (!this._compression?.enabled || body.length < (this._compression.threshold ?? 16384))
    ) {
      this.stream.respond(this._poweredBy ? STATIC_TEXT_200_VOID : STATIC_TEXT_200_PLAIN);
      this.stream.end(body);
      if (this._onBytesOut) this._onBytesOut(body.length);
      return;
    }

    const headers = this._resHeaders ?? {};
    headers[constants.HTTP2_HEADER_STATUS] = status;
    if (this._poweredBy) {
      if (headers.server === undefined) headers.server = 'voidh2';
      if (headers['x-void-powered'] === undefined) headers['x-void-powered'] = 'voidsociety';
    }

    if (this._sensitiveHeaderNames !== null && this._sensitiveHeaderNames.size > 0) {
      headers[sensitiveHeaders] = [...this._sensitiveHeaderNames];
    }

    if (body === null || body === undefined || status === 204 || status === 304) {
      this.stream.respond(headers, { endStream: true });
      return;
    }

    const buf = Buffer.isBuffer(body)
      ? body
      : body instanceof Uint8Array
        ? Buffer.from(body)
        : Buffer.from(String(body), 'utf8');

    const contentType = String(headers['content-type'] ?? 'text/plain; charset=utf-8');
    if (!headers['content-type']) {
      headers['content-type'] = contentType;
    }

    const comp = this._compression;
    if (
      comp?.enabled &&
      !headers['content-encoding'] &&
      buf.length >= (comp.threshold ?? 16384) &&
      isCompressibleType(contentType)
    ) {
      const enc = negotiateEncoding(this.get('accept-encoding'));
      if (enc) {
        return compressBuffer(buf, enc, { level: comp.level }).then((compressed) => {
          if (this.stream.destroyed || this.stream.closed) return;
          headers['content-encoding'] = enc;
          headers['vary'] = headers['vary'] ? `${headers['vary']}, accept-encoding` : 'accept-encoding';
          headers['content-length'] = String(compressed.length);
          if (this.method === 'HEAD') {
            this.stream.respond(headers, { endStream: true });
            return;
          }
          this.stream.respond(headers);
          this.stream.end(compressed);
          if (this._onBytesOut) this._onBytesOut(compressed.length);
        });
      }
    }

    if (this.method === 'HEAD') {
      headers['content-length'] = String(buf.length);
      this.stream.respond(headers, { endStream: true });
      return;
    }

    this.stream.respond(headers);
    this.stream.end(buf);
    if (this._onBytesOut) this._onBytesOut(buf.length);
  }

  /**
   * Sends a JSON response.
   * @param {unknown} data
   * @param {number} [statusCode]
   */
  json(data, statusCode) {
    const str = JSON.stringify(data);
    const status = statusCode ?? this._statusCode;

    // Ultra-fast zero-allocation path for standard 200 JSON responses
    if (
      !this._responded &&
      !this.stream.destroyed &&
      !this.stream.closed &&
      this._resHeaders === null &&
      this._sensitiveHeaderNames === null &&
      status === 200 &&
      this.method !== 'HEAD' &&
      (!this._compression?.enabled || str.length < (this._compression.threshold ?? 16384))
    ) {
      this._responded = true;
      this.stream.respond(this._poweredBy ? STATIC_JSON_200_VOID : STATIC_JSON_200_PLAIN);
      this.stream.end(str);
      if (this._onBytesOut) this._onBytesOut(str.length);
      return;
    }

    if (this._resHeaders === null) this._resHeaders = {};
    if (!this._resHeaders['content-type']) {
      this._resHeaders['content-type'] = 'application/json; charset=utf-8';
    }
    return this.send(str, statusCode);
  }

  /**
   * Sends a standardized `voidh2` OK JSON envelope (`{ ok: true, void: 'ok', ... }`).
   * @param {unknown} [data]
   * @param {number} [statusCode=200]
   */
  voidOk(data, statusCode = 200) {
    const payload = data === undefined
      ? { ok: true, void: 'ok' }
      : { ok: true, void: 'ok', data };
    return this.json(payload, statusCode);
  }

  /**
   * Releases internal references after stream completion to prevent memory retention.
   */
  _release() {
    this._bodyBuffer = null;
    this._resHeaders = null;
    this._query = null;
    this._params = null;
    this._state = null;
    this._sensitiveHeaderNames = null;
  }

  /**
   * Sends a plain text response.
   * @param {string} content
   * @param {number} [statusCode]
   */
  async text(content, statusCode) {
    if (this._resHeaders === null && (statusCode ?? this._statusCode) === 200) {
      return this.send(String(content), 200);
    }
    if (this._resHeaders === null) this._resHeaders = {};
    if (!this._resHeaders['content-type']) {
      this._resHeaders['content-type'] = 'text/plain; charset=utf-8';
    }
    return this.send(String(content), statusCode);
  }

  /**
   * Sends an HTML response.
   * @param {string} content
   * @param {number} [statusCode]
   */
  async html(content, statusCode) {
    if (this._resHeaders === null) this._resHeaders = {};
    if (!this._resHeaders['content-type']) {
      this._resHeaders['content-type'] = 'text/html; charset=utf-8';
    }
    return this.send(String(content), statusCode);
  }

  /**
   * Sends an HTTP redirect response.
   * @param {string} location
   * @param {number} [statusCode=302]
   */
  async redirect(location, statusCode = 302) {
    this.set('location', location);
    await this.send('', statusCode);
  }

  /**
   * Pipes a Node.js Readable stream directly to the HTTP/2 stream.
   * @param {import('node:stream').Readable} readable
   * @param {number} [statusCode]
   */
  pipe(readable, statusCode) {
    if (this._responded || this.stream.destroyed || this.stream.closed) return;
    this._responded = true;
    if (this.pipe) {
      const headers = this._resHeaders ?? {};
      headers[constants.HTTP2_HEADER_STATUS] = statusCode ?? this._statusCode;
      if (this._poweredBy) {
        if (headers.server === undefined) headers.server = 'voidh2';
        if (headers['x-void-powered'] === undefined) headers['x-void-powered'] = 'voidsociety';
      }
      this.stream.respond(headers);
    }
    if (this._onBytesOut) {
      readable.on('data', (chunk) => this._onBytesOut(chunk.length));
    }
    readable.on('error', (err) => {
      if (!this.stream.destroyed) this.stream.destroy(err);
    });
    readable.pipe(this.stream);
  }

  /**
   * Streams a static file with automatic MIME detection, weak ETag, `304 Not Modified`,
   * and `206 Partial Content` byte-range support.
   *
   * @param {string} filePath
   * @param {{ cacheControl?: string, root?: string }} [options={}]
   */
  async sendFile(filePath, options = {}) {
    if (this._responded || this.stream.destroyed || this.stream.closed) return;

    const resolved = options.root ? path.resolve(options.root, filePath) : path.resolve(filePath);
    if (options.root) {
      const rootDir = path.resolve(options.root);
      if (!resolved.startsWith(rootDir + path.sep) && resolved !== rootDir) {
        throw HttpError.forbidden('Path traversal blocked');
      }
    }

    let stat;
    try {
      stat = await fs.promises.stat(resolved);
    } catch {
      throw HttpError.notFound('File not found');
    }
    if (!stat.isFile()) {
      throw HttpError.notFound('Not a file');
    }

    const etag = `W/"${stat.size.toString(16)}-${Math.floor(stat.mtimeMs).toString(16)}"`;
    const ext = path.extname(resolved).toLowerCase();
    const contentType = VOID_MIME_TYPES[ext] ?? 'application/octet-stream';

    this.set('etag', etag);
    this.set('last-modified', stat.mtime.toUTCString());
    this.set('accept-ranges', 'bytes');
    this.set('content-type', contentType);
    if (options.cacheControl) {
      this.set('cache-control', options.cacheControl);
    }

    if (this.get('if-none-match') === etag) {
      await this.send(null, 304);
      return;
    }

    const rangeHeader = this.get('range');
    if (typeof rangeHeader === 'string' && rangeHeader.startsWith('bytes=')) {
      const [rawStart, rawEnd] = rangeHeader.slice(6).split('-');
      let start = rawStart === '' ? 0 : Number.parseInt(rawStart, 10);
      let end = rawEnd === '' ? stat.size - 1 : Number.parseInt(rawEnd, 10);

      if (rawStart === '' && rawEnd !== '') {
        start = Math.max(0, stat.size - end);
        end = stat.size - 1;
      }

      if (Number.isNaN(start) || Number.isNaN(end) || start < 0 || end >= stat.size || start > end) {
        this.set('content-range', `bytes */${stat.size}`);
        await this.send('', 416);
        return;
      }

      this.set('content-range', `bytes ${start}-${end}/${stat.size}`);
      this.set('content-length', String(end - start + 1));
      if (this.method === 'HEAD') {
        await this.send(null, 206);
        return;
      }
      this.pipe(fs.createReadStream(resolved, { start, end }), 206);
      return;
    }

    this.set('content-length', String(stat.size));
    if (this.method === 'HEAD') {
      this._responded = true;
      this.stream.respond({ [constants.HTTP2_HEADER_STATUS]: 200, ...this._resHeaders }, { endStream: true });
      return;
    }
    this.pipe(fs.createReadStream(resolved), 200);
  }
}

/**
 * Composable HTTP/2 router supporting middleware, route groups, and parametric paths.
 */
export class Router {
  /**
   * @param {string} [prefix='']
   */
  constructor(prefix = '') {
    this.prefix = prefix === '/' ? '' : prefix.replace(/\/+$/, '');
    /** @type {Array<{ prefix: string, handler: Function }>} */
    this.middlewares = [];
    /** @type {Array<{ method: string, exact: string|null, regex: RegExp|null, keys: string[], handlers: Function[] }>} */
    this.routes = [];
    /** @type {Map<string, Function>} */
    this._exactMap = new Map();
    /** @type {Map<string, Function[]>} */
    this._compiledExact = new Map();
    this._dirty = false;
  }

  /**
   * Registers middleware globally or scoped to a path prefix.
   * @param {string|Function} prefixOrHandler
   * @param {...Function} handlers
   * @returns {this}
   */
  use(prefixOrHandler, ...handlers) {
    this._dirty = true;
    if (typeof prefixOrHandler === 'function') {
      this.middlewares.push({ prefix: this.prefix || '/', handler: prefixOrHandler });
      for (const fn of handlers) {
        this.middlewares.push({ prefix: this.prefix || '/', handler: fn });
      }
    } else {
      const fullPrefix = this._joinPath(prefixOrHandler);
      for (const fn of handlers) {
        this.middlewares.push({ prefix: fullPrefix, handler: fn });
      }
    }
    return this;
  }

  /**
   * Mounts a child router or group callback under a path prefix.
   * @param {string} prefix
   * @param {(router: Router) => void} builder
   * @returns {this}
   */
  group(prefix, builder) {
    this._dirty = true;
    const child = new Router(this._joinPath(prefix));
    builder(child);
    this.middlewares.push(...child.middlewares);
    this.routes.push(...child.routes);
    for (const [k, v] of child._exactMap) {
      this._exactMap.set(k, v);
    }
    return this;
  }

  _joinPath(pathStr) {
    const clean = pathStr.startsWith('/') ? pathStr : `/${pathStr}`;
    const joined = `${this.prefix}${clean}`;
    return joined === '/' ? '/' : joined.replace(/\/+$/, '') || '/';
  }

  /**
   * Registers a route for a specific HTTP method (or `*` for all methods).
   * @param {string} method
   * @param {string} routePath
   * @param {...Function} handlers
   * @returns {this}
   */
  on(method, routePath, ...handlers) {
    this._dirty = true;
    const upper = method.toUpperCase();
    const fullPath = this._joinPath(routePath);
    const compiled = compilePattern(fullPath);
    this.routes.push({
      method: upper,
      ...compiled,
      handlers
    });
    if (compiled.exact !== null && handlers.length === 1 && upper !== '*') {
      this._exactMap.set(`${upper}:${compiled.exact}`, handlers[0]);
      if (upper === 'GET' && !this._exactMap.has(`HEAD:${compiled.exact}`)) {
        this._exactMap.set(`HEAD:${compiled.exact}`, handlers[0]);
      }
    }
    return this;
  }

  get(p, ...handlers) { return this.on('GET', p, ...handlers); }
  post(p, ...handlers) { return this.on('POST', p, ...handlers); }
  put(p, ...handlers) { return this.on('PUT', p, ...handlers); }
  patch(p, ...handlers) { return this.on('PATCH', p, ...handlers); }
  delete(p, ...handlers) { return this.on('DELETE', p, ...handlers); }
  head(p, ...handlers) { return this.on('HEAD', p, ...handlers); }
  options(p, ...handlers) { return this.on('OPTIONS', p, ...handlers); }
  all(p, ...handlers) { return this.on('*', p, ...handlers); }

  _compile() {
    this._compiledExact.clear();
    for (const route of this.routes) {
      if (route.exact === null || route.method === '*') continue;
      const mws = [];
      for (const m of this.middlewares) {
        if (m.prefix === '/' || route.exact === m.prefix || route.exact.startsWith(`${m.prefix}/`)) {
          mws.push(m.handler);
        }
      }
      const pipeline = [...mws, ...route.handlers];
      const key = `${route.method}:${route.exact}`;
      if (!this._compiledExact.has(key)) {
        this._compiledExact.set(key, pipeline);
      }
      if (route.method === 'GET' && !this._compiledExact.has(`HEAD:${route.exact}`)) {
        this._compiledExact.set(`HEAD:${route.exact}`, pipeline);
      }
    }
    this._dirty = false;
  }

  /**
   * Dispatches an H2Context through pre-compiled middleware and route handlers.
   * @param {H2Context} ctx
   */
  handle(ctx) {
    if (this._dirty) this._compile();
    const reqPath = ctx.path;

    // Fast path 1: zero middleware + single exact handler
    if (this.middlewares.length === 0) {
      const fastHandler = this._exactMap.get(`${ctx.method}:${reqPath}`);
      if (fastHandler !== undefined) {
        return fastHandler(ctx);
      }
    } else {
      // Fast path 2: pre-compiled exact route + middleware pipeline (zero filter/array alloc)
      const compiled = this._compiledExact.get(`${ctx.method}:${reqPath}`);
      if (compiled !== undefined) {
        if (compiled.length === 1) return compiled[0](ctx);
        return this._runPipeline(ctx, compiled);
      }
    }

    return this._handleDynamic(ctx, reqPath);
  }

  _runPipeline(ctx, pipeline) {
    let index = -1;
    const dispatch = (i) => {
      if (i <= index) {
        return Promise.reject(new Error('next() called multiple times in the same middleware'));
      }
      index = i;
      const fn = pipeline[i];
      if (!fn) return Promise.resolve();
      try {
        const res = fn(ctx, () => dispatch(i + 1));
        return res && typeof res.then === 'function' ? res : Promise.resolve(res);
      } catch (err) {
        return Promise.reject(err);
      }
    };
    return dispatch(0);
  }

  async _handleDynamic(ctx, reqPath) {
    const matchedMiddlewares = this.middlewares
      .filter((m) => m.prefix === '/' || reqPath === m.prefix || reqPath.startsWith(`${m.prefix}/`))
      .map((m) => m.handler);

    let matchedRoute = null;
    for (const route of this.routes) {
      if (route.method !== '*' && route.method !== ctx.method) {
        if (!(route.method === 'GET' && ctx.method === 'HEAD')) continue;
      }
      if (route.exact !== null) {
        if (route.exact === reqPath) {
          matchedRoute = route;
          break;
        }
      } else if (route.regex) {
        const match = route.regex.exec(reqPath);
        if (match) {
          for (let i = 0; i < route.keys.length; i++) {
            ctx.params[route.keys[i]] = decodeURIComponent(match[i + 1] ?? '');
          }
          matchedRoute = route;
          break;
        }
      }
    }

    const pipeline = [
      ...matchedMiddlewares,
      ...(matchedRoute ? matchedRoute.handlers : [() => { throw HttpError.notFound(`Route not found: ${ctx.method} ${reqPath}`); }])
    ];

    await this._runPipeline(ctx, pipeline);
  }
}

export const VoidContext = H2Context;
export const VoidRouter = Router;

/**
 * Built-in zero-dependency CORS middleware with automatic `OPTIONS` preflight handling.
 * @param {object} [options]
 * @param {string|string[]} [options.origin='*']
 * @param {string} [options.methods='GET,POST,PUT,PATCH,DELETE,OPTIONS']
 * @param {string} [options.headers='Content-Type,Authorization,X-Requested-With']
 * @param {boolean} [options.credentials=false]
 * @param {number} [options.maxAge=86400]
 */
export function voidCors(options = {}) {
  const allowOrigin = options.origin ?? '*';
  const methods = options.methods ?? 'GET,POST,PUT,PATCH,DELETE,OPTIONS';
  const headers = options.headers ?? 'Content-Type,Authorization,X-Requested-With';
  const credentials = Boolean(options.credentials);
  const maxAge = String(options.maxAge ?? 86400);

  return async (ctx, next) => {
    const reqOrigin = ctx.get('origin');
    const resolvedOrigin = Array.isArray(allowOrigin)
      ? (reqOrigin && allowOrigin.includes(reqOrigin) ? reqOrigin : allowOrigin[0])
      : allowOrigin;

    ctx.set('access-control-allow-origin', resolvedOrigin);
    ctx.set('access-control-allow-methods', methods);
    ctx.set('access-control-allow-headers', headers);
    if (credentials) ctx.set('access-control-allow-credentials', 'true');
    if (resolvedOrigin !== '*') ctx.set('vary', 'origin');

    if (ctx.method === 'OPTIONS') {
      ctx.set('access-control-max-age', maxAge);
      await ctx.send(null, 204);
      return;
    }
    await next();
  };
}

/**
 * Built-in zero-dependency HTTP security headers middleware.
 */
export function voidSecurityHeaders(options = {}) {
  const hsts = options.hsts ?? 'max-age=31536000; includeSubDomains';
  const frameOptions = options.frameOptions ?? 'DENY';
  const referrerPolicy = options.referrerPolicy ?? 'strict-origin-when-cross-origin';

  return async (ctx, next) => {
    ctx.set('x-content-type-options', 'nosniff');
    ctx.set('x-frame-options', frameOptions);
    ctx.set('referrer-policy', referrerPolicy);
    if (ctx.scheme === 'https' && hsts) {
      ctx.set('strict-transport-security', hsts);
    }
    await next();
  };
}
