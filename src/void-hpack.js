import { H2Constants, sensitiveHeaders } from './void-constants.js';
import { VoidH2Error } from './void-errors.js';

export const HPACK_STATIC_TABLE = Object.freeze([
  null,
  [':authority', ''],
  [':method', 'GET'],
  [':method', 'POST'],
  [':path', '/'],
  [':path', '/index.html'],
  [':scheme', 'http'],
  [':scheme', 'https'],
  [':status', '200'],
  [':status', '204'],
  [':status', '206'],
  [':status', '304'],
  [':status', '400'],
  [':status', '404'],
  [':status', '500'],
  ['accept-charset', ''],
  ['accept-encoding', 'gzip, deflate'],
  ['accept-language', ''],
  ['accept-ranges', ''],
  ['accept', ''],
  ['access-control-allow-origin', ''],
  ['age', ''],
  ['allow', ''],
  ['authorization', ''],
  ['cache-control', ''],
  ['content-disposition', ''],
  ['content-encoding', ''],
  ['content-language', ''],
  ['content-length', ''],
  ['content-location', ''],
  ['content-range', ''],
  ['content-type', ''],
  ['cookie', ''],
  ['date', ''],
  ['etag', ''],
  ['expect', ''],
  ['expires', ''],
  ['from', ''],
  ['host', ''],
  ['if-match', ''],
  ['if-modified-since', ''],
  ['if-none-match', ''],
  ['if-range', ''],
  ['if-unmodified-since', ''],
  ['last-modified', ''],
  ['link', ''],
  ['location', ''],
  ['max-forwards', ''],
  ['proxy-authenticate', ''],
  ['proxy-authorization', ''],
  ['range', ''],
  ['referer', ''],
  ['refresh', ''],
  ['retry-after', ''],
  ['server', ''],
  ['set-cookie', ''],
  ['strict-transport-security', ''],
  ['transfer-encoding', ''],
  ['user-agent', ''],
  ['vary', ''],
  ['via', ''],
  ['www-authenticate', '']
]);

const PSEUDO_ORDER = Object.freeze({
  ':method': 0,
  ':authority': 1,
  ':scheme': 2,
  ':path': 3,
  ':protocol': 4,
  ':status': 0
});
const STATIC_NAME_INDEX = new Map();
const STATIC_PAIR_INDEX = new Map();
for (let i = 1; i < HPACK_STATIC_TABLE.length; i++) {
  const [name, val] = HPACK_STATIC_TABLE[i];
  if (!STATIC_NAME_INDEX.has(name)) STATIC_NAME_INDEX.set(name, i);
  if (val !== '') STATIC_PAIR_INDEX.set(`${name}\0${val}`, i);
}

const HUFFMAN_TABLE = [
  [0x1ff8, 13], [0x7fffd8, 23], [0xfffffe2, 28], [0xfffffe3, 28],
  [0xfffffe4, 28], [0xfffffe5, 28], [0xfffffe6, 28], [0xfffffe7, 28],
  [0xfffffe8, 28], [0xffffea, 24], [0x3ffffffc, 30], [0xfffffe9, 28],
  [0xfffffea, 28], [0x3ffffffd, 30], [0xfffffeb, 28], [0xfffffec, 28],
  [0xfffffed, 28], [0xfffffee, 28], [0xfffffef, 28], [0xffffff0, 28],
  [0xffffff1, 28], [0xffffff2, 28], [0x3ffffffe, 30], [0xffffff3, 28],
  [0xffffff4, 28], [0xffffff5, 28], [0xffffff6, 28], [0xffffff7, 28],
  [0xffffff8, 28], [0xffffff9, 28], [0xffffffa, 28], [0xffffffb, 28],
  [0x14, 6], [0x3f8, 10], [0x3f9, 10], [0xffa, 12],
  [0x1ff9, 13], [0x15, 6], [0xf8, 8], [0x7fa, 11],
  [0x3fa, 10], [0x3fb, 10], [0xf9, 8], [0x7fb, 11],
  [0xfa, 8], [0x16, 6], [0x17, 6], [0x18, 6],
  [0x0, 5], [0x1, 5], [0x2, 5], [0x19, 6],
  [0x1a, 6], [0x1b, 6], [0x1c, 6], [0x1d, 6],
  [0x1e, 6], [0x1f, 6], [0x5c, 7], [0xfb, 8],
  [0x7ffc, 15], [0x20, 6], [0xffb, 12], [0x3fc, 10],
  [0x1ffa, 13], [0x21, 6], [0x5d, 7], [0x5e, 7],
  [0x5f, 7], [0x60, 7], [0x61, 7], [0x62, 7],
  [0x63, 7], [0x64, 7], [0x65, 7], [0x66, 7],
  [0x67, 7], [0x68, 7], [0x69, 7], [0x6a, 7],
  [0x6b, 7], [0x6c, 7], [0x6d, 7], [0x6e, 7],
  [0x6f, 7], [0x70, 7], [0x71, 7], [0x72, 7],
  [0xfc, 8], [0x73, 7], [0xfd, 8], [0x1ffb, 13],
  [0x7fff0, 19], [0x1ffc, 13], [0x3ffc, 14], [0x22, 6],
  [0x7ffd, 15], [0x3, 5], [0x23, 6], [0x4, 5],
  [0x24, 6], [0x5, 5], [0x25, 6], [0x26, 6],
  [0x27, 6], [0x6, 5], [0x74, 7], [0x75, 7],
  [0x28, 6], [0x29, 6], [0x2a, 6], [0x7, 5],
  [0x2b, 6], [0x76, 7], [0x2c, 6], [0x8, 5],
  [0x9, 5], [0x2d, 6], [0x77, 7], [0x78, 7],
  [0x79, 7], [0x7a, 7], [0x7b, 7], [0x7ffe, 15],
  [0x7fc, 11], [0x3ffd, 14], [0x1ffd, 13], [0xffffffc, 28],
  [0xfffe6, 20], [0x3fffd2, 22], [0xfffe7, 20], [0xfffe8, 20],
  [0x3fffd3, 22], [0x3fffd4, 22], [0x3fffd5, 22], [0x7fffd9, 23],
  [0x3fffd6, 22], [0x7fffda, 23], [0x7fffdb, 23], [0x7fffdc, 23],
  [0x7fffdd, 23], [0x7fffde, 23], [0xffffeb, 24], [0x7fffdf, 23],
  [0xffffec, 24], [0xffffed, 24], [0x3fffd7, 22], [0x7fffe0, 23],
  [0xffffee, 24], [0x7fffe1, 23], [0x7fffe2, 23], [0x7fffe3, 23],
  [0x7fffe4, 23], [0x1fffdc, 21], [0x3fffd8, 22], [0x7fffe5, 23],
  [0x3fffd9, 22], [0x7fffe6, 23], [0x7fffe7, 23], [0xffffef, 24],
  [0x3fffda, 22], [0x1fffdd, 21], [0xfffe9, 20], [0x3fffdb, 22],
  [0x3fffdc, 22], [0x7fffe8, 23], [0x7fffe9, 23], [0x1fffde, 21],
  [0x7fffea, 23], [0x3fffdd, 22], [0x3fffde, 22], [0xfffff0, 24],
  [0x1fffdf, 21], [0x3fffdf, 22], [0x7fffeb, 23], [0x7fffec, 23],
  [0x1fffe0, 21], [0x1fffe1, 21], [0x3fffe0, 22], [0x1fffe2, 21],
  [0x7fffed, 23], [0x3fffe1, 22], [0x7fffee, 23], [0x7fffef, 23],
  [0xfffea, 20], [0x3fffe2, 22], [0x3fffe3, 22], [0x3fffe4, 22],
  [0x7ffff0, 23], [0x3fffe5, 22], [0x3fffe6, 22], [0x7ffff1, 23],
  [0x3ffffe0, 26], [0x3ffffe1, 26], [0xfffeb, 20], [0x7fff1, 19],
  [0x3fffe7, 22], [0x7ffff2, 23], [0x3fffe8, 22], [0x1ffffec, 25],
  [0x3ffffe2, 26], [0x3ffffe3, 26], [0x3ffffe4, 26], [0x7ffffde, 27],
  [0x7ffffdf, 27], [0x3ffffe5, 26], [0xfffff1, 24], [0x1ffffed, 25],
  [0x7fff2, 19], [0x1fffe3, 21], [0x3ffffe6, 26], [0x7ffffe0, 27],
  [0x7ffffe1, 27], [0x3ffffe7, 26], [0x7ffffe2, 27], [0xfffff2, 24],
  [0x1fffe4, 21], [0x1fffe5, 21], [0x3ffffe8, 26], [0x3ffffe9, 26],
  [0xffffffd, 28], [0x7ffffe3, 27], [0x7ffffe4, 27], [0x7ffffe5, 27],
  [0xfffec, 20], [0xfffff3, 24], [0xfffed, 20], [0x1fffe6, 21],
  [0x3fffe9, 22], [0x1fffe7, 21], [0x1fffe8, 21], [0x7ffff3, 23],
  [0x3fffea, 22], [0x3fffeb, 22], [0x1ffffee, 25], [0x1ffffef, 25],
  [0xfffff4, 24], [0xfffff5, 24], [0x3ffffea, 26], [0x7ffff4, 23],
  [0x3ffffeb, 26], [0x7ffffe6, 27], [0x3ffffec, 26], [0x3ffffed, 26],
  [0x7ffffe7, 27], [0x7ffffe8, 27], [0x7ffffe9, 27], [0x7ffffea, 27],
  [0x7ffffeb, 27], [0xffffffe, 28], [0x7ffffec, 27], [0x7ffffed, 27],
  [0x7ffffee, 27], [0x7ffffef, 27], [0x7fffff0, 27], [0x3ffffee, 26],
  [0x3fffffff, 30]
];

const HUFFMAN_CODE = new Int32Array(257);
const HUFFMAN_LEN = new Uint8Array(257);
for (let i = 0; i < 257; i++) {
  HUFFMAN_CODE[i] = HUFFMAN_TABLE[i][0];
  HUFFMAN_LEN[i] = HUFFMAN_TABLE[i][1];
}

const { HUFFMAN_NIBBLE, HUFFMAN_EOS_OK, HUFFMAN_SYM_MASK, HUFFMAN_STATE_MASK } = (() => {
  const nodes = [-1, -1];
  for (let sym = 0; sym < HUFFMAN_TABLE.length; sym++) {
    const [code, len] = HUFFMAN_TABLE[sym];
    let nodeIdx = 0;
    for (let bit = len - 1; bit > 0; bit--) {
      const b = (code >>> bit) & 1;
      const slot = nodeIdx + b;
      let next = nodes[slot];
      if (next === -1) {
        next = nodes.length;
        nodes.push(-1, -1);
        nodes[slot] = -next;
      } else {
        next = -next;
      }
      nodeIdx = next;
    }
    nodes[nodeIdx + (code & 1)] = sym;
  }

  const numStates = nodes.length >>> 1;
  const nibbleTbl = new Int32Array(numStates * 16);
  const eosOk = new Uint8Array(numStates);

  let cur = 0;
  eosOk[0] = 1;
  for (let k = 1; k <= 7; k++) {
    const next = nodes[cur * 2 + 1];
    if (next < 0) {
      cur = (-next) >>> 1;
      eosOk[cur] = 1;
    } else {
      break;
    }
  }

  for (let state = 0; state < numStates; state++) {
    for (let nib = 0; nib < 16; nib++) {
      let s = state;
      let emitted = 511;
      let err = false;
      for (let b = 3; b >= 0; b--) {
        const bit = (nib >>> b) & 1;
        const entry = nodes[s * 2 + bit];
        if (entry === -1) {
          err = true;
          break;
        }
        if (entry >= 0) {
          if (entry === 256) {
            err = true;
            break;
          }
          emitted = entry;
          s = 0;
        } else {
          s = (-entry) >>> 1;
        }
      }
      nibbleTbl[state * 16 + nib] = err ? -1 : ((emitted << 12) | s);
    }
  }

  return {
    HUFFMAN_NIBBLE: nibbleTbl,
    HUFFMAN_EOS_OK: eosOk,
    HUFFMAN_SYM_MASK: 511,
    HUFFMAN_STATE_MASK: 0xfff
  };
})();

const DEC_SCRATCH = Buffer.allocUnsafe(65536);
const ENC_SCRATCH = Buffer.allocUnsafe(65536);
const STR_SCRATCH = Buffer.allocUnsafe(16384);

export function huffmanDecodeSliceTo(src, start, len, dst) {
  let outLen = 0;
  let state = 0;
  const tbl = HUFFMAN_NIBBLE;
  const end = start + len;

  for (let i = start; i < end; i++) {
    const byte = src[i];

    const hi = tbl[(state << 4) | (byte >>> 4)];
    if (hi === -1) {
      throw new VoidH2Error('Invalid HPACK Huffman sequence', {
        code: 'HPACK_HUFFMAN_ERROR',
        http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
      });
    }
    const sym1 = (hi >>> 12) & HUFFMAN_SYM_MASK;
    if (sym1 !== 511) dst[outLen++] = sym1;
    state = hi & HUFFMAN_STATE_MASK;

    const lo = tbl[(state << 4) | (byte & 0x0f)];
    if (lo === -1) {
      throw new VoidH2Error('Invalid HPACK Huffman sequence', {
        code: 'HPACK_HUFFMAN_ERROR',
        http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
      });
    }
    const sym2 = (lo >>> 12) & HUFFMAN_SYM_MASK;
    if (sym2 !== 511) dst[outLen++] = sym2;
    state = lo & HUFFMAN_STATE_MASK;
  }

  if (!HUFFMAN_EOS_OK[state]) {
    throw new VoidH2Error('Invalid HPACK Huffman padding', {
      code: 'HPACK_HUFFMAN_ERROR',
      http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
    });
  }

  return outLen;
}

export function huffmanDecodeTo(src, dst) {
  return huffmanDecodeSliceTo(src, 0, src.length, dst);
}

export function huffmanDecode(src) {
  const needed = src.length * 2;
  const dst = needed <= DEC_SCRATCH.length ? DEC_SCRATCH : Buffer.allocUnsafe(needed);
  const outLen = huffmanDecodeSliceTo(src, 0, src.length, dst);
  return Buffer.from(dst.subarray(0, outLen));
}

export function huffmanEncodedLength(buf, len = buf.length) {
  let totalBits = 0;
  for (let i = 0; i < len; i++) {
    totalBits += HUFFMAN_LEN[buf[i]];
  }
  return (totalBits + 7) >>> 3;
}

function huffmanAsciiLength(str, len) {
  let totalBits = 0;
  for (let i = 0; i < len; i++) {
    const ch = str.charCodeAt(i);
    if (ch > 0x7f) return -1;
    totalBits += HUFFMAN_LEN[ch];
  }
  return (totalBits + 7) >>> 3;
}

function huffmanEncodeAsciiInto(str, len, dst, dstOffset) {
  let pos = dstOffset;
  let acc = 0;
  let accBits = 0;

  for (let i = 0; i < len; i++) {
    const ch = str.charCodeAt(i);
    const code = HUFFMAN_CODE[ch];
    const clen = HUFFMAN_LEN[ch];

    if (clen <= 24) {
      acc = (acc << clen) | code;
      accBits += clen;
      while (accBits >= 8) {
        accBits -= 8;
        dst[pos++] = (acc >>> accBits) & 0xff;
      }
      if (accBits === 0) acc = 0;
      else acc &= (1 << accBits) - 1;
    } else {
      const hiLen = clen - 16;
      acc = (acc << hiLen) | (code >>> 16);
      accBits += hiLen;
      while (accBits >= 8) {
        accBits -= 8;
        dst[pos++] = (acc >>> accBits) & 0xff;
      }
      acc &= (1 << accBits) - 1;

      acc = (acc << 16) | (code & 0xffff);
      accBits += 16;
      while (accBits >= 8) {
        accBits -= 8;
        dst[pos++] = (acc >>> accBits) & 0xff;
      }
      if (accBits === 0) acc = 0;
      else acc &= (1 << accBits) - 1;
    }
  }

  if (accBits > 0) {
    const padBits = 8 - accBits;
    dst[pos++] = ((acc << padBits) | ((1 << padBits) - 1)) & 0xff;
  }

  return pos - dstOffset;
}

export function huffmanEncodeInto(src, srcLen, dst, dstOffset) {
  let pos = dstOffset;
  let acc = 0;
  let accBits = 0;

  for (let i = 0; i < srcLen; i++) {
    const ch = src[i];
    const code = HUFFMAN_CODE[ch];
    const len = HUFFMAN_LEN[ch];

    if (len <= 24) {
      acc = (acc << len) | code;
      accBits += len;
      while (accBits >= 8) {
        accBits -= 8;
        dst[pos++] = (acc >>> accBits) & 0xff;
      }
      if (accBits === 0) acc = 0;
      else acc &= (1 << accBits) - 1;
    } else {
      const hiLen = len - 16;
      acc = (acc << hiLen) | (code >>> 16);
      accBits += hiLen;
      while (accBits >= 8) {
        accBits -= 8;
        dst[pos++] = (acc >>> accBits) & 0xff;
      }
      acc &= (1 << accBits) - 1;

      acc = (acc << 16) | (code & 0xffff);
      accBits += 16;
      while (accBits >= 8) {
        accBits -= 8;
        dst[pos++] = (acc >>> accBits) & 0xff;
      }
      if (accBits === 0) acc = 0;
      else acc &= (1 << accBits) - 1;
    }
  }

  if (accBits > 0) {
    const padBits = 8 - accBits;
    dst[pos++] = ((acc << padBits) | ((1 << padBits) - 1)) & 0xff;
  }

  return pos - dstOffset;
}

export function huffmanEncode(buf) {
  const byteLen = huffmanEncodedLength(buf, buf.length);
  const out = Buffer.allocUnsafe(byteLen);
  huffmanEncodeInto(buf, buf.length, out, 0);
  return out;
}

function writeHpackInt(dst, offset, prefixBits, tagBits, value) {
  const maxPrefix = (1 << prefixBits) - 1;
  if (value < maxPrefix) {
    dst[offset] = tagBits | value;
    return offset + 1;
  }
  dst[offset++] = tagBits | maxPrefix;
  let n = value - maxPrefix;
  while (n >= 128) {
    dst[offset++] = (n & 0x7f) | 0x80;
    n >>>= 7;
  }
  dst[offset++] = n;
  return offset;
}

export function encodeHpackInt(prefixBits, tagBits, value) {
  const maxPrefix = (1 << prefixBits) - 1;
  if (value < maxPrefix) {
    return Buffer.from([tagBits | value]);
  }
  const out = [tagBits | maxPrefix];
  let n = value - maxPrefix;
  while (n >= 128) {
    out.push((n & 0x7f) | 0x80);
    n = Math.floor(n / 128);
  }
  out.push(n);
  return Buffer.from(out);
}

let _intVal = 0;
let _intNext = 0;

function readHpackIntInto(buf, offset, prefixBits) {
  if (offset >= buf.length) {
    throw new VoidH2Error('Unexpected end of HPACK integer', {
      code: 'HPACK_DECODE_ERROR',
      http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
    });
  }
  const mask = (1 << prefixBits) - 1;
  let value = buf[offset++] & mask;
  if (value < mask) {
    _intVal = value;
    _intNext = offset;
    return;
  }
  let m = 0;
  while (offset < buf.length) {
    const b = buf[offset++];
    value += (b & 0x7f) * (2 ** m);
    if (value > 0xffffffff) {
      throw new VoidH2Error('HPACK integer overflow', {
        code: 'HPACK_DECODE_ERROR',
        http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
      });
    }
    if ((b & 0x80) === 0) {
      _intVal = value;
      _intNext = offset;
      return;
    }
    m += 7;
    if (m > 28) {
      throw new VoidH2Error('HPACK integer too large', {
        code: 'HPACK_DECODE_ERROR',
        http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
      });
    }
  }
  throw new VoidH2Error('Truncated HPACK integer', {
    code: 'HPACK_DECODE_ERROR',
    http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
  });
}

export function decodeHpackInt(buf, offset, prefixBits) {
  readHpackIntInto(buf, offset, prefixBits);
  return { value: _intVal, nextOffset: _intNext };
}

let _strText = '';
let _strNext = 0;

function readHpackStringInto(buf, offset) {
  if (offset >= buf.length) {
    throw new VoidH2Error('Unexpected end of HPACK string', {
      code: 'HPACK_DECODE_ERROR',
      http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
    });
  }
  const isHuffman = (buf[offset] & 0x80) !== 0;
  readHpackIntInto(buf, offset, 7);
  const len = _intVal;
  const nextOffset = _intNext;
  const endOffset = nextOffset + len;
  if (endOffset > buf.length) {
    throw new VoidH2Error('Truncated HPACK string', {
      code: 'HPACK_DECODE_ERROR',
      http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
    });
  }
  if (!isHuffman) {
    _strText = buf.toString('utf8', nextOffset, endOffset);
    _strNext = endOffset;
    return;
  }
  const dst = len * 2 <= DEC_SCRATCH.length ? DEC_SCRATCH : Buffer.allocUnsafe(len * 2);
  const outLen = huffmanDecodeSliceTo(buf, nextOffset, len, dst);
  _strText = dst.toString('utf8', 0, outLen);
  _strNext = endOffset;
}

function decodeHpackString(buf, offset) {
  readHpackStringInto(buf, offset);
  return { text: _strText, nextOffset: _strNext };
}

function writeHpackString(dst, offset, str, useHuffman) {
  if (!Buffer.isBuffer(str)) {
    const s = String(str);
    const len = s.length;
    if (len < 2) {
      if (len === 0) {
        dst[offset] = 0;
        return offset + 1;
      }
      const c0 = s.charCodeAt(0);
      if (c0 <= 0x7f) {
        dst[offset] = 1;
        dst[offset + 1] = c0;
        return offset + 2;
      }
    } else {
      const hufLen = useHuffman ? huffmanAsciiLength(s, len) : -2;
      if (hufLen >= 0) {
        if (hufLen < len) {
          offset = writeHpackInt(dst, offset, 7, 0x80, hufLen);
          huffmanEncodeAsciiInto(s, len, dst, offset);
          return offset + hufLen;
        }
        offset = writeHpackInt(dst, offset, 7, 0x00, len);
        dst.write(s, offset, len, 'latin1');
        return offset + len;
      }
    }
    const maxBytes = len * 3;
    const srcBuf = maxBytes <= STR_SCRATCH.length ? STR_SCRATCH : Buffer.allocUnsafe(maxBytes);
    const srcLen = srcBuf.write(s, 0, 'utf8');
    if (useHuffman && srcLen >= 2) {
      const hufLen = huffmanEncodedLength(srcBuf, srcLen);
      if (hufLen < srcLen) {
        offset = writeHpackInt(dst, offset, 7, 0x80, hufLen);
        huffmanEncodeInto(srcBuf, srcLen, dst, offset);
        return offset + hufLen;
      }
    }
    offset = writeHpackInt(dst, offset, 7, 0x00, srcLen);
    srcBuf.copy(dst, offset, 0, srcLen);
    return offset + srcLen;
  }

  const srcLen = str.length;
  if (useHuffman && srcLen >= 2) {
    const hufLen = huffmanEncodedLength(str, srcLen);
    if (hufLen < srcLen) {
      offset = writeHpackInt(dst, offset, 7, 0x80, hufLen);
      huffmanEncodeInto(str, srcLen, dst, offset);
      return offset + hufLen;
    }
  }
  offset = writeHpackInt(dst, offset, 7, 0x00, srcLen);
  str.copy(dst, offset, 0, srcLen);
  return offset + srcLen;
}

class DynamicTable {
  constructor(maxSize = 4096) {
    this.maxSize = maxSize;
    this.size = 0;
    this._ring = [];
    this._head = 0;
    this._seq = 0;
    this._pairSeq = new Map();
    this._nameSeq = new Map();
  }

  get entries() {
    const out = [];
    for (let i = this._ring.length - 1; i >= this._head; i--) {
      const e = this._ring[i];
      out.push([e[0], e[1], e[2]]);
    }
    return out;
  }

  setMaxSize(newMaxSize) {
    this.maxSize = Math.max(0, newMaxSize);
    this._evict(this._pairSeq.size > 0 || this._nameSeq.size > 0);
  }

  add(name, value, trackMaps = false) {
    const entrySize = Buffer.byteLength(name) + Buffer.byteLength(value) + 32;
    if (entrySize > this.maxSize) {
      this._ring.length = 0;
      this._head = 0;
      this.size = 0;
      if (trackMaps) {
        this._pairSeq.clear();
        this._nameSeq.clear();
      }
      return;
    }
    const seq = this._seq++;
    const pairKey = trackMaps ? `${name}\0${value}` : '';
    this._ring.push([name, value, entrySize, seq, pairKey]);
    this.size += entrySize;
    if (trackMaps) {
      this._pairSeq.set(pairKey, seq);
      this._nameSeq.set(name, seq);
    }
    this._evict(trackMaps);
  }

  get(dynIndex) {
    const pos = this._ring.length - 1 - dynIndex;
    if (pos < this._head || pos >= this._ring.length) return null;
    const entry = this._ring[pos];
    return [entry[0], entry[1]];
  }

  lookup(name, value) {
    const count = this._ring.length - this._head;
    if (count === 0) return { index: 0, exact: false };
    const pSeq = this._pairSeq.get(`${name}\0${value}`);
    if (pSeq !== undefined) {
      const idx = this._seq - 1 - pSeq;
      if (idx >= 0 && idx < count) {
        return { index: 62 + idx, exact: true };
      }
    }
    const nSeq = this._nameSeq.get(name);
    if (nSeq !== undefined) {
      const idx = this._seq - 1 - nSeq;
      if (idx >= 0 && idx < count) {
        return { index: 62 + idx, exact: false };
      }
    }
    return { index: 0, exact: false };
  }

  _evict(trackMaps = false) {
    while (this.size > this.maxSize && this._head < this._ring.length) {
      const removed = this._ring[this._head];
      this._ring[this._head] = undefined;
      this._head += 1;
      this.size -= removed[2];
      if (trackMaps) {
        const seq = removed[3];
        if (this._pairSeq.get(removed[4]) === seq) {
          this._pairSeq.delete(removed[4]);
        }
        if (this._nameSeq.get(removed[0]) === seq) {
          this._nameSeq.delete(removed[0]);
        }
      }
    }
    if (this._head === this._ring.length) {
      this._ring.length = 0;
      this._head = 0;
      if (trackMaps && (this._pairSeq.size > 0 || this._nameSeq.size > 0)) {
        this._pairSeq.clear();
        this._nameSeq.clear();
      }
    } else if (this._head >= 64 && this._head * 2 >= this._ring.length) {
      this._ring = this._ring.slice(this._head);
      this._head = 0;
    }
  }
}

export class HpackEncoder {
  constructor(maxTableSize = 4096, options = {}) {
    this.table = new DynamicTable(maxTableSize);
    this.protocolMaxSize = maxTableSize;
    this.pendingSizeUpdate = null;
    this.useHuffman = options.huffman ?? true;
    this._frozenCache = null;
  }

  updateMaxTableSize(newMax) {
    const clamped = Math.min(newMax, this.protocolMaxSize);
    this.table.setMaxSize(clamped);
    this.pendingSizeUpdate = clamped;
    if (this._frozenCache !== null) this._frozenCache = new WeakMap();
  }

  _lookup(name, value) {
    const pairKey = `${name}\0${value}`;
    const staticExact = STATIC_PAIR_INDEX.get(pairKey);
    if (staticExact !== undefined) return { index: staticExact, exact: true };

    const dynExact = this.table.lookup(name, value);
    if (dynExact.exact) return dynExact;

    const staticName = STATIC_NAME_INDEX.get(name);
    if (staticName !== undefined) return { index: staticName, exact: false };

    return dynExact;
  }

  encodeInto(headers, dst, startOffset = 0) {
    const canFreezeCache = this.pendingSizeUpdate === null && this.table.maxSize > 0 && headers[sensitiveHeaders] === undefined && Object.isFrozen(headers);
    if (canFreezeCache && this._frozenCache !== null) {
      const cached = this._frozenCache.get(headers);
      if (cached !== undefined && cached.seq === this.table._seq) {
        cached.bytes.copy(dst, startOffset);
        return cached.bytes.length;
      }
    }
    const seqBefore = this.table._seq;
    let pos = startOffset;

    if (this.pendingSizeUpdate !== null) {
      pos = writeHpackInt(dst, pos, 5, 0x20, this.pendingSizeUpdate);
      this.pendingSizeUpdate = null;
    }

    const sensitiveList = headers[sensitiveHeaders];
    const sensitiveSet = sensitiveList ? new Set(sensitiveList.map((h) => String(h).toLowerCase())) : null;

    let hasRegular = false;
    let lastPseudoOrder = -1;
    let needsTwoPass = false;
    for (const rawKey in headers) {
      if (rawKey.charCodeAt(0) === 58) {
        if (hasRegular) {
          needsTwoPass = true;
          break;
        }
        const ord = PSEUDO_ORDER[rawKey.toLowerCase()] ?? 9;
        if (ord < lastPseudoOrder) {
          needsTwoPass = true;
          break;
        }
        lastPseudoOrder = ord;
      } else {
        hasRegular = true;
      }
    }

    if (!needsTwoPass) {
      for (const rawKey in headers) {
        const rawVal = headers[rawKey];
        if (rawVal === undefined || rawVal === null) continue;
        const key = rawKey.toLowerCase();
        if (key === 'connection' || key === 'keep-alive' || key === 'proxy-connection' || key === 'transfer-encoding' || key === 'upgrade') {
          continue;
        }
        const isPseudo = key.charCodeAt(0) === 58;
        if (!isPseudo && Array.isArray(rawVal)) {
          const neverIndex = Boolean(sensitiveSet && sensitiveSet.has(key));
          for (let i = 0; i < rawVal.length; i++) {
            const item = rawVal[i];
            if (item !== undefined && item !== null) {
              pos = this._encodePairInto(dst, pos, key, String(item), neverIndex);
            }
          }
        } else {
          const neverIndex = !isPseudo && Boolean(sensitiveSet && sensitiveSet.has(key));
          pos = this._encodePairInto(dst, pos, key, String(rawVal), neverIndex);
        }
      }
      const written = pos - startOffset;
      if (canFreezeCache && this.table._seq === seqBefore) {
        if (this._frozenCache === null) this._frozenCache = new WeakMap();
        this._frozenCache.set(headers, { seq: seqBefore, bytes: Buffer.from(dst.subarray(startOffset, pos)) });
      }
      return written;
    }

    for (const rawKey of Object.keys(headers).filter((k) => k.charCodeAt(0) === 58).sort((a, b) => (PSEUDO_ORDER[a.toLowerCase()] ?? 9) - (PSEUDO_ORDER[b.toLowerCase()] ?? 9))) {
      const rawVal = headers[rawKey];
      if (rawVal === undefined || rawVal === null) continue;
      pos = this._encodePairInto(dst, pos, rawKey.toLowerCase(), String(rawVal), false);
    }

    for (const rawKey in headers) {
      if (rawKey.charCodeAt(0) === 58) continue;
      const rawVal = headers[rawKey];
      if (rawVal === undefined || rawVal === null) continue;
      const key = rawKey.toLowerCase();
      if (key === 'connection' || key === 'keep-alive' || key === 'proxy-connection' || key === 'transfer-encoding' || key === 'upgrade') {
        continue;
      }
      const neverIndex = Boolean(sensitiveSet && sensitiveSet.has(key));
      if (Array.isArray(rawVal)) {
        for (let i = 0; i < rawVal.length; i++) {
          const item = rawVal[i];
          if (item !== undefined && item !== null) {
            pos = this._encodePairInto(dst, pos, key, String(item), neverIndex);
          }
        }
      } else {
        pos = this._encodePairInto(dst, pos, key, String(rawVal), neverIndex);
      }
    }

    return pos - startOffset;
  }

  estimateSize(headers) {
    let est = 64;
    for (const k in headers) {
      const v = headers[k];
      if (v === undefined || v === null) continue;
      const vLen = Array.isArray(v)
        ? v.reduce((acc, x) => acc + (x != null ? String(x).length * 3 + 8 : 0), 0)
        : String(v).length * 3;
      est += k.length * 3 + vLen + 16;
    }
    return est;
  }

  encode(headers) {
    const est = this.estimateSize(headers);
    const dst = est <= ENC_SCRATCH.length ? ENC_SCRATCH : Buffer.allocUnsafe(est);
    const len = this.encodeInto(headers, dst, 0);
    return Buffer.from(dst.subarray(0, len));
  }

  _encodePairInto(dst, pos, name, value, neverIndex) {
    if (neverIndex) {
      const nameIdx = STATIC_NAME_INDEX.get(name) ?? 0;
      if (nameIdx > 0) {
        pos = writeHpackInt(dst, pos, 4, 0x10, nameIdx);
      } else {
        dst[pos++] = 0x10;
        pos = writeHpackString(dst, pos, name, this.useHuffman);
      }
      return writeHpackString(dst, pos, value, this.useHuffman);
    }

    const found = this._lookup(name, value);
    if (found.exact) {
      return writeHpackInt(dst, pos, 7, 0x80, found.index);
    }

    const shouldIndex = this.table.maxSize > 0 && (Buffer.byteLength(name) + Buffer.byteLength(value) + 32) <= this.table.maxSize;
    if (shouldIndex) {
      if (found.index > 0) {
        pos = writeHpackInt(dst, pos, 6, 0x40, found.index);
      } else {
        dst[pos++] = 0x40;
        pos = writeHpackString(dst, pos, name, this.useHuffman);
      }
      pos = writeHpackString(dst, pos, value, this.useHuffman);
      this.table.add(name, value, true);
      return pos;
    }

    if (found.index > 0) {
      pos = writeHpackInt(dst, pos, 4, 0x00, found.index);
    } else {
      dst[pos++] = 0x00;
      pos = writeHpackString(dst, pos, name, this.useHuffman);
    }
    return writeHpackString(dst, pos, value, this.useHuffman);
  }
}

export class HpackDecoder {
  constructor(maxTableSize = 4096, maxHeaderListSize = 65535) {
    this.table = new DynamicTable(maxTableSize);
    this.protocolMaxSize = maxTableSize;
    this.maxHeaderListSize = maxHeaderListSize;
    this._blockCache = [];
    this._blockCacheCursor = 0;
    this._cacheDisabled = false;
    this._cacheMisses = 0;
    this._cacheHits = 0;
  }

  reset(maxTableSize = this.protocolMaxSize, maxHeaderListSize = this.maxHeaderListSize) {
    this.protocolMaxSize = maxTableSize;
    this.maxHeaderListSize = maxHeaderListSize;
    this.table._ring.length = 0;
    this.table._head = 0;
    this.table.size = 0;
    this.table._seq = 0;
    this.table.maxSize = maxTableSize;
    this._blockCache.length = 0;
    this._blockCacheCursor = 0;
    this._cacheDisabled = false;
    this._cacheMisses = 0;
    this._cacheHits = 0;
  }

  setProtocolMaxSize(maxSize) {
    this.protocolMaxSize = maxSize;
    if (this.table.maxSize > maxSize) {
      this.table.setMaxSize(maxSize);
    }
    this._blockCache.length = 0;
    this._blockCacheCursor = 0;
  }

  _getIndexed(index) {
    if (index === 0) {
      throw new VoidH2Error('Invalid HPACK index 0', {
        code: 'HPACK_INDEX_ERROR',
        http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
      });
    }
    if (index < HPACK_STATIC_TABLE.length) {
      return HPACK_STATIC_TABLE[index];
    }
    const pos = this.table._ring.length - 1 - (index - HPACK_STATIC_TABLE.length);
    if (pos < this.table._head || pos >= this.table._ring.length) {
      throw new VoidH2Error(`HPACK index out of bounds: ${index}`, {
        code: 'HPACK_INDEX_ERROR',
        http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
      });
    }
    return this.table._ring[pos];
  }

  decode(buf) {
    const len = buf.length;
    const seqBefore = this.table._seq;
    const cache = this._blockCache;
    if (!this._cacheDisabled && len > 0 && len <= 256 && cache.length > 0) {
      const b0 = buf[0];
      const b1 = len > 1 ? buf[1] : 0;
      for (let i = 0; i < cache.length; i++) {
        const entry = cache[i];
        if (entry.seq === seqBefore && entry.len === len && entry.b0 === b0 && entry.b1 === b1 && entry.buf.equals(buf)) {
          this._cacheHits += 1;
          const headers = Object.create(null);
          const pairs = entry.pairs;
          for (let j = 0; j < pairs.length; j += 2) {
            const val = pairs[j + 1];
            headers[pairs[j]] = Array.isArray(val) ? val.slice() : val;
          }
          return headers;
        }
      }
      this._cacheMisses += 1;
      if (this._cacheHits === 0 && this._cacheMisses >= 24) {
        this._cacheDisabled = true;
        cache.length = 0;
      }
    }

    const headers = Object.create(null);
    let offset = 0;
    let totalSize = 0;
    let allowTableUpdate = true;
    let tableMutated = false;

    while (offset < len) {
      const b = buf[offset];

      if (b & 0x80) {
        allowTableUpdate = false;
        let index;
        if ((b & 0x7f) < 127) {
          index = b & 0x7f;
          offset += 1;
        } else {
          readHpackIntInto(buf, offset, 7);
          index = _intVal;
          offset = _intNext;
        }
        if (index >= 8 && index <= 14) {
          totalSize += 42;
          headers[':status'] = H2_STATUS_TABLE[0x80 | index];
        } else if (index === 2) {
          totalSize += 42;
          headers[':method'] = 'GET';
        } else if (index === 3) {
          totalSize += 43;
          headers[':method'] = 'POST';
        } else if (index === 4) {
          totalSize += 38;
          headers[':path'] = '/';
        } else if (index === 7) {
          totalSize += 44;
          headers[':scheme'] = 'https';
        } else {
          const entry = this._getIndexed(index);
          const name = entry[0];
          const value = entry[1];
          totalSize += name.length + value.length + 32;
          this._appendHeader(headers, name, value);
        }
      } else if (b & 0x40) {
        allowTableUpdate = false;
        tableMutated = true;
        offset = this._decodeLiteralInto(buf, offset, 6);
        totalSize += this._dName.length + this._dVal.length + 32;
        this.table.add(this._dName, this._dVal, false);
        this._appendHeader(headers, this._dName, this._dVal);
      } else if ((b & 0xe0) === 0x20) {
        if (!allowTableUpdate) {
          throw new VoidH2Error('Dynamic table size update must appear at start of header block', {
            code: 'HPACK_TABLE_SIZE_ERROR',
            http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
          });
        }
        tableMutated = true;
        readHpackIntInto(buf, offset, 5);
        const newSize = _intVal;
        offset = _intNext;
        if (newSize > this.protocolMaxSize) {
          throw new VoidH2Error(`HPACK dynamic table size ${newSize} exceeds limit ${this.protocolMaxSize}`, {
            code: 'HPACK_TABLE_SIZE_ERROR',
            http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
          });
        }
        this.table.setMaxSize(newSize);
      } else {
        allowTableUpdate = false;
        offset = this._decodeLiteralInto(buf, offset, 4);
        totalSize += this._dName.length + this._dVal.length + 32;
        this._appendHeader(headers, this._dName, this._dVal);
      }

      if (totalSize > this.maxHeaderListSize) {
        throw new VoidH2Error(`Header list size ${totalSize} exceeds maxHeaderListSize ${this.maxHeaderListSize}`, {
          code: 'HPACK_HEADER_LIST_TOO_LARGE',
          http2Code: H2Constants.NGHTTP2_COMPRESSION_ERROR
        });
      }
    }

    if (!this._cacheDisabled && !tableMutated && len > 0 && len <= 256) {
      const pairs = [];
      for (const k in headers) {
        const v = headers[k];
        pairs.push(k, Array.isArray(v) ? v.slice() : v);
      }
      const rec = {
        seq: seqBefore,
        len,
        b0: buf[0],
        b1: len > 1 ? buf[1] : 0,
        buf: Buffer.from(buf),
        pairs
      };
      if (cache.length < 16) {
        cache.push(rec);
      } else {
        cache[this._blockCacheCursor] = rec;
        this._blockCacheCursor = (this._blockCacheCursor + 1) & 15;
      }
    } else if (!this._cacheDisabled && tableMutated) {
      this._cacheMisses += 1;
      if (this._cacheHits === 0 && this._cacheMisses >= 24) {
        this._cacheDisabled = true;
        cache.length = 0;
      }
    }

    return headers;
  }

  _decodeLiteralInto(buf, offset, prefixBits) {
    const mask = (1 << prefixBits) - 1;
    const b0 = buf[offset];
    let index;
    let pos;
    if ((b0 & mask) < mask) {
      index = b0 & mask;
      pos = offset + 1;
    } else {
      readHpackIntInto(buf, offset, prefixBits);
      index = _intVal;
      pos = _intNext;
    }

    if (index > 0) {
      this._dName = this._getIndexed(index)[0];
    } else {
      readHpackStringInto(buf, pos);
      this._dName = _strText;
      pos = _strNext;
    }
    readHpackStringInto(buf, pos);
    this._dVal = _strText;
    return _strNext;
  }

  _decodeLiteral(buf, offset, prefixBits) {
    const nextOffset = this._decodeLiteralInto(buf, offset, prefixBits);
    return { name: this._dName, value: this._dVal, nextOffset };
  }

  _appendHeader(headers, name, value) {
    if (name === ':status') {
      const code = Number.parseInt(value, 10);
      headers[name] = Number.isNaN(code) ? value : code;
      return;
    }
    const existing = headers[name];
    if (existing === undefined) {
      headers[name] = name === 'set-cookie' ? [value] : value;
    } else if (name === 'set-cookie') {
      existing.push(value);
    } else if (name === 'cookie') {
      headers[name] = `${existing}; ${value}`;
    } else {
      headers[name] = `${existing}, ${value}`;
    }
  }
}

const H2_STATUS_TABLE = {
  0x88: 200,
  0x89: 204,
  0x8a: 206,
  0x8b: 304,
  0x8c: 400,
  0x8d: 404,
  0x8e: 500
};

const H2_PREFACE_BUF = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'ascii');
const PREFACE_CACHE = new Map();

export const VoidHpack = Object.freeze({
  encodeInt: encodeHpackInt,
  decodeInt: decodeHpackInt,
  huffmanEncode,
  huffmanDecode,
  huffmanEncodeInto,
  huffmanDecodeTo,
  huffmanDecodeSliceTo,

  encodeStr(str) {
    const b = Buffer.isBuffer(str) ? str : Buffer.from(String(str), 'utf8');
    return Buffer.concat([encodeHpackInt(7, 0, b.length), b]);
  },

  encodeLiteral(nameOrIndex, value, indexed = false) {
    const prefix = typeof nameOrIndex === 'number'
      ? encodeHpackInt(indexed ? 6 : 4, indexed ? 0x40 : 0x00, nameOrIndex)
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
    f[3] = 8;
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
    return Buffer.concat([H2_PREFACE_BUF, s]);
  },

  getCachedPreface(isServer, settingsPairs, windowIncrement = 0) {
    let key = (isServer ? 'S|' : 'C|') + String(windowIncrement);
    for (let i = 0; i < settingsPairs.length; i++) {
      key += `|${settingsPairs[i][0]}:${settingsPairs[i][1]}`;
    }
    let cached = PREFACE_CACHE.get(key);
    if (cached !== undefined) return cached;

    const settingsLen = settingsPairs.length * 6;
    const prefixLen = isServer ? 0 : H2_PREFACE_BUF.length;
    const wuLen = windowIncrement > 0 ? 13 : 0;
    const totalLen = prefixLen + 9 + settingsLen + wuLen;
    const buf = Buffer.allocUnsafe(totalLen);

    let off = 0;
    if (!isServer) {
      H2_PREFACE_BUF.copy(buf, 0);
      off = prefixLen;
    }

    buf.writeUIntBE(settingsLen, off, 3);
    buf[off + 3] = 4;
    buf[off + 4] = 0;
    buf.writeUInt32BE(0, off + 5);
    off += 9;
    for (let i = 0; i < settingsPairs.length; i++) {
      const [k, v] = settingsPairs[i];
      buf.writeUInt16BE(k, off);
      buf.writeUInt32BE(v >>> 0, off + 2);
      off += 6;
    }

    if (wuLen > 0) {
      buf.writeUIntBE(4, off, 3);
      buf[off + 3] = 8;
      buf[off + 4] = 0;
      buf.writeUInt32BE(0, off + 5);
      buf.writeUInt32BE(windowIncrement & 0x7fffffff, off + 9);
    }

    if (PREFACE_CACHE.size >= 64) {
      const oldest = PREFACE_CACHE.keys().next().value;
      if (oldest !== undefined) PREFACE_CACHE.delete(oldest);
    }
    PREFACE_CACHE.set(key, buf);
    return buf;
  },

  decodeStatus(payload, flags) {
    let p = (flags & 0x08 ? 1 : 0) + (flags & 0x20 ? 5 : 0);
    while (p < payload.length && (payload[p] & 0xe0) === 0x20) {
      if ((payload[p++] & 0x1f) === 0x1f) {
        while (p < payload.length && (payload[p++] & 0x80)) {}
      }
    }
    if (p >= payload.length) return 0;
    const b0 = payload[p];
    if (H2_STATUS_TABLE[b0] !== undefined) return H2_STATUS_TABLE[b0];
    const isIndexedLit = (b0 & 0xc0) === 0x40;
    const isUnindexedLit = (b0 & 0xe0) === 0x00;
    if ((isIndexedLit && (b0 & 0x3f) >= 8 && (b0 & 0x3f) <= 14) ||
        (isUnindexedLit && (b0 & 0x0f) >= 8 && (b0 & 0x0f) <= 14)) {
      if (p + 1 < payload.length) {
        const isHuffman = (payload[p + 1] & 0x80) !== 0;
        const { value: strLen, nextOffset } = decodeHpackInt(payload, p + 1, 7);
        if (nextOffset + strLen <= payload.length) {
          const slice = payload.subarray(nextOffset, nextOffset + strLen);
          if (isHuffman) {
            const dst = strLen * 2 <= DEC_SCRATCH.length ? DEC_SCRATCH : Buffer.allocUnsafe(strLen * 2);
            const outLen = huffmanDecodeTo(slice, dst);
            const code = Number.parseInt(dst.toString('ascii', 0, outLen), 10);
            return Number.isNaN(code) ? 0 : code;
          }
          const code = Number.parseInt(slice.toString('ascii'), 10);
          return Number.isNaN(code) ? 0 : code;
        }
      }
    }
    return 0;
  },

  encodeHeaders({ method = 'GET', path = '/', scheme = 'https', authority = '', headers = {}, indexed = false }) {
    const parts = [];
    if (method === 'GET') parts.push(Buffer.from([0x82]));
    else if (method === 'POST') parts.push(Buffer.from([0x83]));
    else parts.push(VoidHpack.encodeLiteral(2, method, false));

    if (authority) {
      parts.push(VoidHpack.encodeLiteral(1, authority, indexed));
    }

    parts.push(Buffer.from([scheme === 'http' ? 0x86 : 0x87]));

    if (path === '/') parts.push(Buffer.from([0x84]));
    else parts.push(VoidHpack.encodeLiteral(4, path, false));

    for (const [k, v] of Object.entries(headers)) {
      if (v === undefined || v === null) continue;
      const lower = k.toLowerCase();
      const idx = STATIC_NAME_INDEX.get(lower);
      parts.push(VoidHpack.encodeLiteral(idx ?? lower, String(v), indexed));
    }
    return Buffer.concat(parts);
  },

  prepare(spec = {}) {
    return new VoidHpackTemplate(spec);
  },

  prepareResponse(spec = {}) {
    return new VoidHpackResponseTemplate(spec);
  }
});

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade'
]);

function encodeSingleHeaderEntry(name, value, useHuffman, indexed, neverIndex) {
  const pairKey = `${name}\0${value}`;
  if (!neverIndex) {
    const exact = STATIC_PAIR_INDEX.get(pairKey);
    if (exact !== undefined) {
      return encodeHpackInt(7, 0x80, exact);
    }
  }

  const nameIdx = STATIC_NAME_INDEX.get(name) ?? 0;
  const maxEst = name.length * 3 + value.length * 3 + 16;
  const buf = maxEst <= ENC_SCRATCH.length ? ENC_SCRATCH : Buffer.allocUnsafe(maxEst);
  let pos = 0;

  if (neverIndex) {
    if (nameIdx > 0) pos = writeHpackInt(buf, pos, 4, 0x10, nameIdx);
    else {
      buf[pos++] = 0x10;
      pos = writeHpackString(buf, pos, name, useHuffman);
    }
  } else if (indexed) {
    if (nameIdx > 0) pos = writeHpackInt(buf, pos, 6, 0x40, nameIdx);
    else {
      buf[pos++] = 0x40;
      pos = writeHpackString(buf, pos, name, useHuffman);
    }
  } else {
    if (nameIdx > 0) pos = writeHpackInt(buf, pos, 4, 0x00, nameIdx);
    else {
      buf[pos++] = 0x00;
      pos = writeHpackString(buf, pos, name, useHuffman);
    }
  }

  pos = writeHpackString(buf, pos, value, useHuffman);
  return Buffer.from(buf.subarray(0, pos));
}

export class VoidHpackTemplate {
  constructor(spec = {}) {
    this.method = (spec.method ?? 'GET').toUpperCase();
    this.path = spec.path ?? '/';
    this.scheme = spec.scheme ?? 'https';
    this.authority = spec.authority ?? '';
    this.huffman = spec.huffman ?? true;
    this.indexed = spec.indexed ?? false;
    this.count = Math.max(1, spec.count ?? 1);
    this.sensitive = new Set((spec.sensitive ?? []).map((s) => String(s).toLowerCase()));
    this.headers = Object.create(null);

    this._bodyBuf = null;
    this._bodyAutoContentType = false;
    this._encodedEntries = new Map();
    this.hpackBlock = Buffer.alloc(0);
    this.headersFrame = Buffer.alloc(0);
    this.buffer = Buffer.alloc(0);
    this.unitLen = 0;
    this.dataOffset = -1;
    this.version = 0;
    this.repackCount = 0;

    if (spec.headers) {
      for (const [k, v] of Object.entries(spec.headers)) {
        if (v === undefined || v === null) continue;
        const lower = k.toLowerCase();
        if (HOP_BY_HOP.has(lower)) continue;
        if (lower === ':method') { this.method = String(v).toUpperCase(); continue; }
        if (lower === ':path') { this.path = String(v); continue; }
        if (lower === ':scheme') { this.scheme = String(v); continue; }
        if (lower === ':authority') { this.authority = String(v); continue; }
        this.headers[lower] = Array.isArray(v) ? v.map(String) : String(v);
      }
    }

    if (spec._baseEntries) {
      for (const [k, buf] of spec._baseEntries) {
        if (k.charCodeAt(0) === 58) {
          if (k === ':method' && this.method === spec._baseMethod) this._encodedEntries.set(k, buf);
          else if (k === ':path' && this.path === spec._basePath) this._encodedEntries.set(k, buf);
          else if (k === ':scheme' && this.scheme === spec._baseScheme) this._encodedEntries.set(k, buf);
          else if (k === ':authority' && this.authority === spec._baseAuthority) this._encodedEntries.set(k, buf);
        } else if (this.headers[k] === spec._baseHeaders[k]) {
          this._encodedEntries.set(k, buf);
        }
      }
    }

    this._applyBody(spec.body, true);
    this.repack(!spec._baseEntries);
  }

  _applyBody(body, isInit = false) {
    if (body === undefined || body === null) {
      this._bodyBuf = null;
      if (!isInit && this.headers['content-length'] !== undefined) {
        delete this.headers['content-length'];
        this._encodedEntries.delete('content-length');
      }
      return false;
    }

    let nextBuf;
    let isJsonObj = false;
    if (Buffer.isBuffer(body)) {
      nextBuf = body;
    } else if (body instanceof Uint8Array) {
      nextBuf = Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    } else if (typeof body === 'object') {
      nextBuf = Buffer.from(JSON.stringify(body), 'utf8');
      isJsonObj = true;
    } else {
      nextBuf = Buffer.from(String(body), 'utf8');
    }

    const lenStr = String(nextBuf.length);
    let headerChanged = false;

    if (isJsonObj && this.headers['content-type'] === undefined) {
      this.headers['content-type'] = 'application/json';
      this._encodedEntries.delete('content-type');
      this._bodyAutoContentType = true;
      headerChanged = true;
    }

    if (this.headers['content-length'] !== lenStr) {
      this.headers['content-length'] = lenStr;
      this._encodedEntries.delete('content-length');
      headerChanged = true;
    }

    this._bodyBuf = nextBuf;
    return headerChanged;
  }

  _encodeEntry(key, val) {
    if (Array.isArray(val)) {
      const parts = [];
      const neverIdx = this.sensitive.has(key);
      for (let i = 0; i < val.length; i++) {
        parts.push(encodeSingleHeaderEntry(key, String(val[i]), this.huffman, this.indexed, neverIdx));
      }
      return parts.length === 1 ? parts[0] : Buffer.concat(parts);
    }
    const isPseudo = key.charCodeAt(0) === 58;
    const neverIdx = !isPseudo && this.sensitive.has(key);
    return encodeSingleHeaderEntry(key, String(val), this.huffman, this.indexed && !isPseudo, neverIdx);
  }

  _getEncoded(key, val) {
    let cached = this._encodedEntries.get(key);
    if (!cached) {
      cached = this._encodeEntry(key, val);
      this._encodedEntries.set(key, cached);
    }
    return cached;
  }

  _buildFrameBuffers(parts = null, hpackLen = this.hpackBlock.length) {
    const hasBody = this._bodyBuf !== null && this._bodyBuf.length > 0;
    const headLen = 9 + hpackLen;
    const unitLen = hasBody ? headLen + 9 + this._bodyBuf.length : headLen;
    const buf = Buffer.allocUnsafe(unitLen * this.count);

    buf.writeUIntBE(hpackLen, 0, 3);
    buf[3] = 1;
    buf[4] = hasBody ? 4 : 5;
    buf.writeUInt32BE(1, 5);

    if (parts !== null) {
      let off = 9;
      for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        part.copy(buf, off);
        off += part.length;
      }
    } else {
      this.hpackBlock.copy(buf, 9);
    }

    if (!hasBody) {
      this.dataOffset = -1;
      this.unitLen = headLen;
    } else {
      const bodyBuf = this._bodyBuf;
      this.dataOffset = headLen;
      this.unitLen = unitLen;
      buf.writeUIntBE(bodyBuf.length, headLen, 3);
      buf[headLen + 3] = 0;
      buf[headLen + 4] = 1;
      buf.writeUInt32BE(1, headLen + 5);
      bodyBuf.copy(buf, headLen + 9);
    }

    for (let i = 1; i < this.count; i++) {
      buf.copy(buf, i * unitLen, 0, unitLen);
    }

    this.hpackBlock = buf.subarray(9, headLen);
    this.headersFrame = buf.subarray(0, headLen);
    this.buffer = buf;
    this.version += 1;
    return this;
  }

  repack(forceAll = false) {
    if (forceAll) {
      this._encodedEntries.clear();
    }

    const parts = [];
    let hpackLen = 0;

    const m = this._getEncoded(':method', this.method);
    parts.push(m);
    hpackLen += m.length;

    if (this.authority) {
      const a = this._getEncoded(':authority', this.authority);
      parts.push(a);
      hpackLen += a.length;
    }

    const s = this._getEncoded(':scheme', this.scheme);
    parts.push(s);
    hpackLen += s.length;

    const p = this._getEncoded(':path', this.path);
    parts.push(p);
    hpackLen += p.length;

    for (const k in this.headers) {
      const v = this.headers[k];
      if (v === undefined || v === null) continue;
      const h = this._getEncoded(k, v);
      parts.push(h);
      hpackLen += h.length;
    }

    this.repackCount += 1;
    return this._buildFrameBuffers(parts, hpackLen);
  }

  set(name, value) {
    const lower = String(name).toLowerCase();
    if (HOP_BY_HOP.has(lower)) return this;

    if (value === undefined || value === null) {
      return this.unset(lower);
    }

    if (lower === ':method') {
      const v = String(value).toUpperCase();
      if (this.method === v) return this;
      this.method = v;
      this._encodedEntries.delete(':method');
      return this.repack(false);
    }
    if (lower === ':path') {
      const v = String(value);
      if (this.path === v) return this;
      this.path = v;
      this._encodedEntries.delete(':path');
      return this.repack(false);
    }
    if (lower === ':scheme') {
      const v = String(value);
      if (this.scheme === v) return this;
      this.scheme = v;
      this._encodedEntries.delete(':scheme');
      return this.repack(false);
    }
    if (lower === ':authority') {
      const v = String(value);
      if (this.authority === v) return this;
      this.authority = v;
      this._encodedEntries.delete(':authority');
      return this.repack(false);
    }

    const nextVal = Array.isArray(value) ? value.map(String) : String(value);
    const prevVal = this.headers[lower];
    if (!Array.isArray(nextVal) && prevVal === nextVal) {
      return this;
    }
    if (Array.isArray(nextVal) && Array.isArray(prevVal) &&
        nextVal.length === prevVal.length && nextVal.every((x, i) => x === prevVal[i])) {
      return this;
    }

    this.headers[lower] = nextVal;
    this._encodedEntries.delete(lower);
    return this.repack(false);
  }

  setHeader(name, value) {
    return this.set(name, value);
  }

  unset(name) {
    const lower = String(name).toLowerCase();
    if (this.headers[lower] === undefined) return this;
    delete this.headers[lower];
    this._encodedEntries.delete(lower);
    return this.repack(false);
  }

  removeHeader(name) {
    return this.unset(name);
  }

  setBody(body) {
    const headerChanged = this._applyBody(body, false);
    if (headerChanged) {
      return this.repack(false);
    }
    this.repackCount += 1;
    return this._buildFrameBuffers();
  }

  update(patch = {}) {
    let needRepack = false;
    let needRebuild = false;

    if (patch.method !== undefined) {
      const v = String(patch.method).toUpperCase();
      if (v !== this.method) {
        this.method = v;
        this._encodedEntries.delete(':method');
        needRepack = true;
      }
    }
    if (patch.path !== undefined) {
      const v = String(patch.path);
      if (v !== this.path) {
        this.path = v;
        this._encodedEntries.delete(':path');
        needRepack = true;
      }
    }
    if (patch.scheme !== undefined) {
      const v = String(patch.scheme);
      if (v !== this.scheme) {
        this.scheme = v;
        this._encodedEntries.delete(':scheme');
        needRepack = true;
      }
    }
    if (patch.authority !== undefined) {
      const v = String(patch.authority);
      if (v !== this.authority) {
        this.authority = v;
        this._encodedEntries.delete(':authority');
        needRepack = true;
      }
    }
    if (patch.count !== undefined) {
      const c = Math.max(1, patch.count);
      if (c !== this.count) {
        this.count = c;
        needRebuild = true;
      }
    }

    if (patch.headers) {
      for (const [k, raw] of Object.entries(patch.headers)) {
        const lower = k.toLowerCase();
        if (HOP_BY_HOP.has(lower)) continue;
        if (raw === undefined || raw === null) {
          if (this.headers[lower] !== undefined) {
            delete this.headers[lower];
            this._encodedEntries.delete(lower);
            needRepack = true;
          }
          continue;
        }
        const nextVal = Array.isArray(raw) ? raw.map(String) : String(raw);
        const prevVal = this.headers[lower];
        const same = Array.isArray(nextVal)
          ? (Array.isArray(prevVal) && nextVal.length === prevVal.length && nextVal.every((x, i) => x === prevVal[i]))
          : (prevVal === nextVal);
        if (!same) {
          this.headers[lower] = nextVal;
          this._encodedEntries.delete(lower);
          needRepack = true;
        }
      }
    }

    if (Object.prototype.hasOwnProperty.call(patch, 'body')) {
      const hdrChanged = this._applyBody(patch.body, false);
      if (hdrChanged) needRepack = true;
      else needRebuild = true;
    }

    if (needRepack) return this.repack(false);
    if (needRebuild) {
      this.repackCount += 1;
      return this._buildFrameBuffers();
    }
    return this;
  }

  getHeaders() {
    return {
      ':method': this.method,
      ...(this.authority ? { ':authority': this.authority } : {}),
      ':scheme': this.scheme,
      ':path': this.path,
      ...this.headers
    };
  }

  encodePair(name, value) {
    const lower = String(name).toLowerCase();
    return this._encodeEntry(lower, value);
  }

  getEncoded(name) {
    return this._encodedEntries.get(String(name).toLowerCase());
  }

  setEncoded(name, hpackBuf, value) {
    const lower = String(name).toLowerCase();
    if (HOP_BY_HOP.has(lower)) return this;
    if (lower === ':method' && value !== undefined) this.method = String(value).toUpperCase();
    else if (lower === ':path' && value !== undefined) this.path = String(value);
    else if (lower === ':scheme' && value !== undefined) this.scheme = String(value);
    else if (lower === ':authority' && value !== undefined) this.authority = String(value);
    else if (lower.charCodeAt(0) !== 58) {
      if (value !== undefined) {
        this.headers[lower] = Array.isArray(value) ? value.map(String) : String(value);
      } else if (this.headers[lower] === undefined) {
        this.headers[lower] = '';
      }
    }
    this._encodedEntries.set(lower, hpackBuf);
    return this.repack(false);
  }

  clone(overrides = {}) {
    return new VoidHpackTemplate({
      method: this.method,
      path: this.path,
      scheme: this.scheme,
      authority: this.authority,
      huffman: this.huffman,
      indexed: this.indexed,
      count: this.count,
      sensitive: [...this.sensitive],
      ...overrides,
      headers: { ...this.headers, ...(overrides.headers ?? {}) },
      body: Object.prototype.hasOwnProperty.call(overrides, 'body') ? overrides.body : this._bodyBuf,
      _baseEntries: this._encodedEntries,
      _baseHeaders: this.headers,
      _baseMethod: this.method,
      _basePath: this.path,
      _baseScheme: this.scheme,
      _baseAuthority: this.authority
    });
  }
}

export class VoidHpackResponseTemplate {
  constructor(spec = {}) {
    this.status = Number(spec.status ?? 200);
    this.huffman = spec.huffman ?? true;
    this.indexed = spec.indexed ?? false;
    this.sensitive = new Set((spec.sensitive ?? []).map((s) => String(s).toLowerCase()));
    this.headers = Object.create(null);
    this._bodyBuf = null;
    this.hpackBlock = Buffer.alloc(0);
    this.buffer = Buffer.alloc(0);
    this.dataOffset = -1;

    if (spec.headers) {
      for (const [k, v] of Object.entries(spec.headers)) {
        if (v === undefined || v === null) continue;
        const lower = k.toLowerCase();
        if (HOP_BY_HOP.has(lower) || lower === ':status') continue;
        this.headers[lower] = Array.isArray(v) ? v.map(String) : String(v);
      }
    }

    if (spec.body !== undefined && spec.body !== null) {
      let nextBuf;
      let isJsonObj = false;
      if (Buffer.isBuffer(spec.body)) nextBuf = spec.body;
      else if (spec.body instanceof Uint8Array) nextBuf = Buffer.from(spec.body.buffer, spec.body.byteOffset, spec.body.byteLength);
      else if (typeof spec.body === 'object') {
        nextBuf = Buffer.from(JSON.stringify(spec.body), 'utf8');
        isJsonObj = true;
      } else {
        nextBuf = Buffer.from(String(spec.body), 'utf8');
      }
      if (isJsonObj && this.headers['content-type'] === undefined) {
        this.headers['content-type'] = 'application/json; charset=utf-8';
      } else if (!isJsonObj && typeof spec.body === 'string' && this.headers['content-type'] === undefined) {
        this.headers['content-type'] = 'text/plain; charset=utf-8';
      }
      if (this.headers['content-length'] === undefined) {
        this.headers['content-length'] = String(nextBuf.length);
      }
      this._bodyBuf = nextBuf;
    }

    this._build();
  }

  _build() {
    const parts = [];
    let hpackLen = 0;
    const statusStr = String(this.status);
    const statusPair = STATIC_PAIR_INDEX.get(`:status\0${statusStr}`);
    const sPart = statusPair !== undefined
      ? encodeHpackInt(7, 0x80, statusPair)
      : encodeSingleHeaderEntry(':status', statusStr, this.huffman, false, false);
    parts.push(sPart);
    hpackLen += sPart.length;

    for (const k in this.headers) {
      const v = this.headers[k];
      if (v === undefined || v === null) continue;
      let p;
      if (Array.isArray(v)) {
        const sub = [];
        const neverIdx = this.sensitive.has(k);
        for (let i = 0; i < v.length; i++) {
          sub.push(encodeSingleHeaderEntry(k, String(v[i]), this.huffman, this.indexed, neverIdx));
        }
        p = sub.length === 1 ? sub[0] : Buffer.concat(sub);
      } else {
        p = encodeSingleHeaderEntry(k, String(v), this.huffman, this.indexed, this.sensitive.has(k));
      }
      parts.push(p);
      hpackLen += p.length;
    }

    const hasBody = this._bodyBuf !== null && this._bodyBuf.length > 0;
    const headLen = 9 + hpackLen;
    const totalLen = hasBody ? headLen + 9 + this._bodyBuf.length : headLen;
    const buf = Buffer.allocUnsafe(totalLen);

    buf.writeUIntBE(hpackLen, 0, 3);
    buf[3] = 1;
    buf[4] = hasBody ? 4 : 5;
    buf.writeUInt32BE(1, 5);

    let off = 9;
    for (let i = 0; i < parts.length; i++) {
      parts[i].copy(buf, off);
      off += parts[i].length;
    }

    if (hasBody) {
      this.dataOffset = headLen;
      buf.writeUIntBE(this._bodyBuf.length, headLen, 3);
      buf[headLen + 3] = 0;
      buf[headLen + 4] = 1;
      buf.writeUInt32BE(1, headLen + 5);
      this._bodyBuf.copy(buf, headLen + 9);
    } else {
      this.dataOffset = -1;
    }

    this.hpackBlock = buf.subarray(9, headLen);
    this.buffer = buf;
  }
}

export function prepareHeaders(spec) {
  return new VoidHpackTemplate(spec);
}

export function prepareResponse(spec) {
  return new VoidHpackResponseTemplate(spec);
}
