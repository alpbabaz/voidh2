import zlib from 'node:zlib';
import { promisify } from 'node:util';

const brotliCompress = promisify(zlib.brotliCompress);
const brotliDecompress = promisify(zlib.brotliDecompress);
const gzip = promisify(zlib.gzip);
const gunzip = promisify(zlib.gunzip);
const deflate = promisify(zlib.deflate);
const inflate = promisify(zlib.inflate);

const SUPPORTED_ENCODINGS = ['gzip', 'br', 'deflate'];

/**
 * Negotiates the best supported content encoding from an `accept-encoding` header.
 *
 * @param {string|string[]|undefined} acceptEncoding
 * @param {string[]} [preferred=SUPPORTED_ENCODINGS]
 * @returns {'br'|'gzip'|'deflate'|null}
 */
export function negotiateEncoding(acceptEncoding, preferred = SUPPORTED_ENCODINGS) {
  if (!acceptEncoding) return null;
  const header = Array.isArray(acceptEncoding) ? acceptEncoding.join(',') : acceptEncoding;
  const accepted = new Map();

  for (const part of header.split(',')) {
    const [rawName, ...params] = part.trim().toLowerCase().split(';');
    if (!rawName) continue;
    let q = 1;
    for (const p of params) {
      const match = /^q\s*=\s*([0-9.]+)$/.exec(p.trim());
      if (match) q = Number.parseFloat(match[1]);
    }
    if (q > 0) {
      accepted.set(rawName, q);
    }
  }

  let best = null;
  let bestQ = -1;
  for (const enc of preferred) {
    const q = accepted.get(enc) ?? accepted.get('*') ?? -1;
    if (q > bestQ) {
      bestQ = q;
      best = enc;
    }
  }
  return best;
}

/**
 * Compresses a Buffer using the chosen encoding.
 *
 * @param {Buffer} buffer
 * @param {'br'|'gzip'|'deflate'} encoding
 * @param {{ level?: number }} [options]
 * @returns {Promise<Buffer>}
 */
export async function compressBuffer(buffer, encoding, options = {}) {
  if (encoding === 'br') {
    const quality = options.level ?? 1;
    return brotliCompress(buffer, {
      params: { [zlib.constants.BROTLI_PARAM_QUALITY]: quality }
    });
  }
  if (encoding === 'gzip') {
    return gzip(buffer, { level: options.level ?? 1 });
  }
  if (encoding === 'deflate') {
    return deflate(buffer, { level: options.level ?? 1 });
  }
  return buffer;
}

/**
 * Decompresses a Buffer based on `content-encoding`.
 *
 * @param {Buffer} buffer
 * @param {string|undefined} encoding
 * @returns {Promise<Buffer>}
 */
export async function decompressBuffer(buffer, encoding) {
  if (!encoding || encoding === 'identity') return buffer;
  const enc = encoding.toLowerCase().trim();
  if (enc === 'br') return brotliDecompress(buffer);
  if (enc === 'gzip' || enc === 'x-gzip') return gunzip(buffer);
  if (enc === 'deflate') return inflate(buffer);
  return buffer;
}

/**
 * Checks whether a content-type is worth compressing.
 * @param {string} contentType
 * @returns {boolean}
 */
export function isCompressibleType(contentType = '') {
  const ct = contentType.toLowerCase();
  return (
    ct.startsWith('text/') ||
    ct.includes('json') ||
    ct.includes('javascript') ||
    ct.includes('xml') ||
    ct.includes('svg') ||
    ct.includes('wasm')
  );
}
