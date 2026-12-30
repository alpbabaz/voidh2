import { H2Constants as constants } from './void-constants.js';
import { HttpError } from './void-errors.js';

export class VoidShield {
  constructor(options = {}) {
    this.rateLimit = options.rateLimit ?? 200;
    this.windowMs = options.windowMs ?? 10_000;
    this.maxResetsPerWindow = options.maxResetsPerWindow ?? 50;
    this.maxHeadersCount = options.maxHeadersCount ?? 100;
    this.maxBuckets = options.maxBuckets ?? 10_000;
    this.keyGenerator = options.keyGenerator ?? ((ctx) => {
      const fwd = ctx.get('x-forwarded-for');
      if (typeof fwd === 'string' && fwd.length) return fwd.split(',')[0].trim();
      return ctx.session?.socket?.remoteAddress ?? 'local';
    });

    this._buckets = new Map();
    this._sessionResets = new WeakMap();

    this.stats = {
      blockedRequests: 0,
      blockedSessions: 0,
      headerFloods: 0
    };
  }

  attachSession(session, onTrip) {
    this._sessionResets.set(session, { count: 0, resetAt: Date.now() + this.windowMs });

    session.on('stream', (stream) => {
      stream.on('aborted', () => {
        this._recordReset(session, onTrip);
      });
      stream.on('close', () => {
        if (stream.rstCode === constants.NGHTTP2_CANCEL) {
          this._recordReset(session, onTrip);
        }
      });
    });
  }

  _recordReset(session, onTrip) {
    const rec = this._sessionResets.get(session);
    if (!rec) return;
    const now = Date.now();
    if (now > rec.resetAt) {
      rec.count = 0;
      rec.resetAt = now + this.windowMs;
    }
    rec.count += 1;
    if (rec.count > this.maxResetsPerWindow && !session.destroyed && !session.closed) {
      this.stats.blockedSessions += 1;
      try {
        session.goaway(constants.NGHTTP2_ENHANCE_YOUR_CALM);
        session.destroy();
      } catch {

      }
      if (onTrip) onTrip('RAPID_RESET_FLOOD');
    }
  }

  consume(key) {
    const now = Date.now();
    let bucket = this._buckets.get(key);
    if (!bucket) {
      if (this._buckets.size >= this.maxBuckets) {
        this.prune(now);
        if (this._buckets.size >= this.maxBuckets) {
          const oldest = this._buckets.keys().next().value;
          if (oldest !== undefined) this._buckets.delete(oldest);
        }
      }
      bucket = { tokens: this.rateLimit, lastRefill: now };
      this._buckets.set(key, bucket);
    } else {
      const elapsed = now - bucket.lastRefill;
      if (elapsed > 0) {
        const refill = (elapsed / this.windowMs) * this.rateLimit;
        bucket.tokens = Math.min(this.rateLimit, bucket.tokens + refill);
        bucket.lastRefill = now;
      }

      this._buckets.delete(key);
      this._buckets.set(key, bucket);
    }

    if (bucket.tokens < 1) {
      this.stats.blockedRequests += 1;
      return -1;
    }
    bucket.tokens -= 1;
    return Math.floor(bucket.tokens);
  }

  prune(now = Date.now()) {
    for (const [k, b] of this._buckets) {
      if (now - b.lastRefill > this.windowMs * 2) {
        this._buckets.delete(k);
      }
    }
  }

  middleware() {
    return async (ctx, next) => {
      const headerCount = Object.keys(ctx.headers).length;
      if (headerCount > this.maxHeadersCount) {
        this.stats.headerFloods += 1;
        throw new HttpError(431, 'Request Header Fields Too Large', {
          code: 'HEADER_FLOOD_PROTECTED'
        });
      }

      const key = this.keyGenerator(ctx);
      const remaining = this.consume(key);
      ctx.set('x-ratelimit-limit', String(this.rateLimit));
      ctx.set('x-ratelimit-remaining', String(Math.max(0, remaining)));

      if (remaining < 0) {
        ctx.set('retry-after', String(Math.ceil(this.windowMs / 1000)));
        throw HttpError.tooManyRequests('Rate limit exceeded by VoidShield');
      }

      await next();
    };
  }
}
