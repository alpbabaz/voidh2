import crypto from 'node:crypto';
import { compressBuffer, isCompressibleType, negotiateEncoding } from './void-codec.js';

/**
 * voidsociety Zero-Copy In-Memory Response & ETag Cache.
 * Pre-compresses cacheable payloads (br/gzip) once and serves subsequent hits with zero CPU overhead.
 */
export class VoidCache {
  /**
   * @param {object} [options]
   * @param {number} [options.maxEntries=500] - Maximum cached routes/variants.
   * @param {number} [options.ttlMs=30000] - Default cache entry TTL in ms.
   * @param {number} [options.minCompressBytes=512] - Minimum payload size to pre-compress.
   */
  constructor(options = {}) {
    this.maxEntries = options.maxEntries ?? 500;
    this.maxTotalBytes = options.maxTotalBytes ?? 32 * 1024 * 1024; // 32 MiB cap
    this.ttlMs = options.ttlMs ?? 30_000;
    this.minCompressBytes = options.minCompressBytes ?? 512;

    /** @type {Map<string, { status: number, contentType: string, etag: string, raw: Buffer, br?: Buffer, gzip?: Buffer, sizeBytes: number, expiresAt: number }>} */
    this._store = new Map();
    this.currentBytes = 0;
    this.stats = { hits: 0, misses: 0, notModified: 0, evictions: 0 };
  }

  _evictKey(key) {
    const existing = this._store.get(key);
    if (existing) {
      this.currentBytes = Math.max(0, this.currentBytes - existing.sizeBytes);
      this._store.delete(key);
      this.stats.evictions += 1;
    }
  }

  /**
   * Stores a response buffer in the cache and computes its weak ETag + compressed variants.
   * @param {string} key
   * @param {Buffer} raw
   * @param {object} [opts]
   * @param {number} [opts.status=200]
   * @param {string} [opts.contentType='application/json; charset=utf-8']
   * @param {number} [opts.ttlMs]
   */
  async set(key, raw, opts = {}) {
    if (this._store.has(key)) {
      this._evictKey(key);
    }

    const contentType = opts.contentType ?? 'application/json; charset=utf-8';
    const hash = crypto.createHash('sha256').update(raw).digest('base64url').slice(0, 16);
    const etag = `W/"${hash}"`;

    let br;
    let gzip;
    if (raw.length >= this.minCompressBytes && isCompressibleType(contentType)) {
      [br, gzip] = await Promise.all([
        compressBuffer(raw, 'br', { level: 4 }),
        compressBuffer(raw, 'gzip', { level: 6 })
      ]);
    }

    const sizeBytes = raw.length + (br?.length ?? 0) + (gzip?.length ?? 0);

    while (
      this._store.size > 0 &&
      (this._store.size >= this.maxEntries || this.currentBytes + sizeBytes > this.maxTotalBytes)
    ) {
      const oldestKey = this._store.keys().next().value;
      if (oldestKey === undefined) break;
      this._evictKey(oldestKey);
    }

    const entry = {
      status: opts.status ?? 200,
      contentType,
      etag,
      raw,
      br,
      gzip,
      sizeBytes,
      expiresAt: Date.now() + (opts.ttlMs ?? this.ttlMs)
    };
    this._store.set(key, entry);
    this.currentBytes += sizeBytes;
    return entry;
  }

  /**
   * Retrieves a valid (non-expired) cache entry and refreshes its LRU position.
   * @param {string} key
   */
  get(key) {
    const entry = this._store.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this._evictKey(key);
      return null;
    }
    this._store.delete(key);
    this._store.set(key, entry);
    return entry;
  }

  clear() {
    this._store.clear();
    this.currentBytes = 0;
  }

  /**
   * Middleware that caches GET/HEAD JSON/text responses automatically.
   * @param {{ ttlMs?: number }} [options]
   */
  middleware(options = {}) {
    return async (ctx, next) => {
      if (ctx.method !== 'GET' && ctx.method !== 'HEAD') {
        await next();
        return;
      }

      const key = ctx.rawPath;
      const hit = this.get(key);
      if (hit) {
        const ifNoneMatch = ctx.get('if-none-match');
        if (ifNoneMatch === hit.etag) {
          this.stats.notModified += 1;
          ctx.set('etag', hit.etag);
          ctx.set('x-void-cache', 'HIT-304');
          await ctx.send(null, 304);
          return;
        }

        this.stats.hits += 1;
        ctx.set('etag', hit.etag);
        ctx.set('content-type', hit.contentType);
        ctx.set('x-void-cache', 'HIT');

        const enc = negotiateEncoding(ctx.get('accept-encoding'));
        if (enc === 'br' && hit.br) {
          ctx.set('content-encoding', 'br');
          ctx.set('vary', 'accept-encoding');
          await ctx.send(hit.br, hit.status);
          return;
        }
        if (enc === 'gzip' && hit.gzip) {
          ctx.set('content-encoding', 'gzip');
          ctx.set('vary', 'accept-encoding');
          await ctx.send(hit.gzip, hit.status);
          return;
        }
        await ctx.send(hit.raw, hit.status);
        return;
      }

      this.stats.misses += 1;
      ctx.set('x-void-cache', 'MISS');

      // Intercept ctx.send once to populate cache
      const origSend = ctx.send.bind(ctx);
      ctx.send = async (body = '', statusCode) => {
        const status = statusCode ?? ctx._statusCode;
        if (status >= 200 && status < 300 && body !== null && body !== undefined) {
          const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
          const ct = String(ctx._resHeaders?.['content-type'] ?? 'text/plain; charset=utf-8');
          const created = await this.set(key, buf, {
            status,
            contentType: ct,
            ttlMs: options.ttlMs
          });
          ctx.set('etag', created.etag);
        }
        return origSend(body, statusCode);
      };

      await next();
    };
  }
}
