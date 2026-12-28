import crypto from 'node:crypto';
import os from 'node:os';
import { VoidH2Error } from './void-errors.js';

/**
 * voidsociety proprietary TLS cipher identifiers mapped to RFC 9113 / OpenSSL AEAD suites.
 * Allows voidh2 users to configure TLS with branded `VOID_*` cipher names while maintaining
 * 100% native OpenSSL / TLS 1.3 wire compatibility.
 */
export const VOID_CIPHER_MAP = Object.freeze({
  VOID_TLS13_AES128_AEAD: 'TLS_AES_128_GCM_SHA256',
  VOID_TLS13_CHACHA20_AEAD: 'TLS_CHACHA20_POLY1305_SHA256',
  VOID_TLS13_AES256_AEAD: 'TLS_AES_256_GCM_SHA384',
  VOID_TLS12_ECDSA_AES128_GCM: 'ECDHE-ECDSA-AES128-GCM-SHA256',
  VOID_TLS12_RSA_AES128_GCM: 'ECDHE-RSA-AES128-GCM-SHA256',
  VOID_TLS12_ECDSA_CHACHA20: 'ECDHE-ECDSA-CHACHA20-POLY1305',
  VOID_TLS12_RSA_CHACHA20: 'ECDHE-RSA-CHACHA20-POLY1305',
  VOID_TLS12_ECDSA_AES256_GCM: 'ECDHE-ECDSA-AES256-GCM-SHA384',
  VOID_TLS12_RSA_AES256_GCM: 'ECDHE-RSA-AES256-GCM-SHA384'
});

/**
 * Named constants for all voidsociety TLS cipher suites.
 */
export const VOID_CIPHERS = Object.freeze({
  VOID_TLS13_AES128_AEAD: 'VOID_TLS13_AES128_AEAD',
  VOID_TLS13_CHACHA20_AEAD: 'VOID_TLS13_CHACHA20_AEAD',
  VOID_TLS13_AES256_AEAD: 'VOID_TLS13_AES256_AEAD',
  VOID_TLS12_ECDSA_AES128_GCM: 'VOID_TLS12_ECDSA_AES128_GCM',
  VOID_TLS12_RSA_AES128_GCM: 'VOID_TLS12_RSA_AES128_GCM',
  VOID_TLS12_ECDSA_CHACHA20: 'VOID_TLS12_ECDSA_CHACHA20',
  VOID_TLS12_RSA_CHACHA20: 'VOID_TLS12_RSA_CHACHA20',
  VOID_TLS12_ECDSA_AES256_GCM: 'VOID_TLS12_ECDSA_AES256_GCM',
  VOID_TLS12_RSA_AES256_GCM: 'VOID_TLS12_RSA_AES256_GCM'
});

export const VOID_ECDH_CURVES = 'X25519:prime256v1:secp384r1';

/**
 * Resolves an array or colon-separated string of `VOID_*` cipher names into
 * native OpenSSL cipher strings.
 *
 * @param {string|string[]} cipherList
 * @returns {string}
 */
export function resolveVoidCiphers(cipherList) {
  const items = Array.isArray(cipherList)
    ? cipherList
    : String(cipherList).split(':').map((s) => s.trim()).filter(Boolean);

  return items.map((name) => VOID_CIPHER_MAP[name] ?? name).join(':');
}

/**
 * Detects whether the host CPU likely supports hardware AES acceleration (AES-NI / ARMv8 Crypto).
 * On x64/arm64 servers with AES-NI, VOID_TLS13_AES128_AEAD outperforms ChaCha20; otherwise ChaCha20 wins.
 * @returns {'aes-first'|'chacha-first'}
 */
export function detectCpuCipherPriority() {
  const arch = process.arch;
  if (arch === 'x64') return 'aes-first';
  const cpus = os.cpus();
  const model = cpus?.[0]?.model?.toLowerCase() ?? '';
  if (arch === 'arm64' && (model.includes('apple') || model.includes('neoverse') || model.includes('cortex-a'))) {
    return 'aes-first';
  }
  return 'chacha-first';
}

const VOID_TLS13_AES_ORDER = [
  VOID_CIPHERS.VOID_TLS13_AES128_AEAD,
  VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD,
  VOID_CIPHERS.VOID_TLS13_AES256_AEAD
];

const VOID_TLS13_CHACHA_ORDER = [
  VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD,
  VOID_CIPHERS.VOID_TLS13_AES128_AEAD,
  VOID_CIPHERS.VOID_TLS13_AES256_AEAD
];

const VOID_TLS12_FAST_ORDER = [
  VOID_CIPHERS.VOID_TLS12_ECDSA_AES128_GCM,
  VOID_CIPHERS.VOID_TLS12_RSA_AES128_GCM,
  VOID_CIPHERS.VOID_TLS12_ECDSA_CHACHA20,
  VOID_CIPHERS.VOID_TLS12_RSA_CHACHA20,
  VOID_CIPHERS.VOID_TLS12_ECDSA_AES256_GCM,
  VOID_CIPHERS.VOID_TLS12_RSA_AES256_GCM
];

/**
 * Default voidsociety RFC 9113 compliant cipher suite string.
 */
export const VOID_DEFAULT_CIPHERS = resolveVoidCiphers([
  ...VOID_TLS13_AES_ORDER,
  ...VOID_TLS12_FAST_ORDER
]);

export const H2_CIPHERS = VOID_DEFAULT_CIPHERS;

const PROFILE_ULTRA_FAST = Object.freeze({
  name: 'voidUltraFast',
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
  voidCiphers: () => {
    const order = detectCpuCipherPriority() === 'aes-first' ? VOID_TLS13_AES_ORDER : VOID_TLS13_CHACHA_ORDER;
    return [...order, ...VOID_TLS12_FAST_ORDER];
  },
  ciphers() { return resolveVoidCiphers(this.voidCiphers()); },
  ecdhCurve: VOID_ECDH_CURVES,
  honorCipherOrder: true,
  sessionTimeout: 300
});

const PROFILE_QUANTUM_HARDENED = Object.freeze({
  name: 'voidQuantumHardened',
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  voidCiphers: () => [
    VOID_CIPHERS.VOID_TLS13_AES256_AEAD,
    VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD
  ],
  ciphers() { return resolveVoidCiphers(this.voidCiphers()); },
  ecdhCurve: 'X25519:secp384r1',
  honorCipherOrder: true,
  sessionTimeout: 120
});

const PROFILE_CHACHA_EDGE = Object.freeze({
  name: 'voidChaChaEdge',
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
  voidCiphers: () => [...VOID_TLS13_CHACHA_ORDER, ...VOID_TLS12_FAST_ORDER],
  ciphers() { return resolveVoidCiphers(this.voidCiphers()); },
  ecdhCurve: 'X25519:prime256v1',
  honorCipherOrder: true,
  sessionTimeout: 300
});

const PROFILE_COMPATIBLE = Object.freeze({
  name: 'voidCompatible',
  minVersion: 'TLSv1.2',
  voidCiphers: () => [...VOID_TLS13_AES_ORDER, ...VOID_TLS12_FAST_ORDER],
  ciphers() { return resolveVoidCiphers(this.voidCiphers()); },
  ecdhCurve: 'auto',
  honorCipherOrder: true,
  sessionTimeout: 300
});

/**
 * voidsociety TLS cipher profiles engineered for minimum handshake & encryption latency.
 */
export const VOID_CIPHER_PROFILES = Object.freeze({
  voidUltraFast: PROFILE_ULTRA_FAST,
  voidQuantumHardened: PROFILE_QUANTUM_HARDENED,
  voidChaChaEdge: PROFILE_CHACHA_EDGE,
  voidCompatible: PROFILE_COMPATIBLE,
  // Short aliases
  ultraFast: PROFILE_ULTRA_FAST,
  quantumHardened: PROFILE_QUANTUM_HARDENED,
  chachaPriority: PROFILE_CHACHA_EDGE,
  compatible: PROFILE_COMPATIBLE
});

/**
 * Generates a 48-byte TLS Session Ticket key for fast session resumption.
 * @returns {Buffer}
 */
export function createTicketKeys() {
  return crypto.randomBytes(48);
}

/**
 * Timing-safe HMAC-SHA256 payload signer for voidh2 authenticated streams & tokens.
 * @param {string|Buffer} data
 * @param {string|Buffer} secret
 * @returns {string}
 */
export function signPayload(data, secret) {
  return crypto.createHmac('sha256', secret).update(data).digest('base64url');
}

/**
 * Timing-safe HMAC-SHA256 payload verifier.
 * @param {string|Buffer} data
 * @param {string} signature
 * @param {string|Buffer} secret
 * @returns {boolean}
 */
export function verifyPayload(data, signature, secret) {
  if (typeof signature !== 'string' || !signature.length) return false;
  const expected = Buffer.from(signPayload(data, secret), 'utf8');
  const actual = Buffer.from(signature, 'utf8');
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

/**
 * Builds voidsociety-tuned Node.js TLS options for an HTTP/2 server.
 * Accepts either `VOID_*` cipher names or standard cipher strings.
 *
 * @param {object} [tlsOptions={}]
 * @param {boolean} [allowHTTP1=false]
 * @returns {object}
 */
export function buildServerTlsOptions(tlsOptions = {}, allowHTTP1 = false) {
  if (!tlsOptions || (!tlsOptions.key && !tlsOptions.pfx && !tlsOptions.SNICallback)) {
    throw new VoidH2Error(
      'Secure voidh2 server requires TLS credentials (key + cert, pfx, or SNICallback).',
      { code: 'VOID_MISSING_TLS_CREDENTIALS' }
    );
  }

  const profileName = tlsOptions.cipherProfile ?? 'voidUltraFast';
  const profile = VOID_CIPHER_PROFILES[profileName];
  if (!profile) {
    throw new VoidH2Error(
      `Unknown VoidTLS cipherProfile "${String(profileName)}". Available: voidUltraFast, voidQuantumHardened, voidChaChaEdge, voidCompatible`,
      { code: 'VOID_UNKNOWN_CIPHER_PROFILE' }
    );
  }

  const { cipherProfile: _ignored, ciphers: userCiphers, ...userTls } = tlsOptions;

  return {
    minVersion: profile.minVersion,
    ...(profile.maxVersion ? { maxVersion: profile.maxVersion } : {}),
    ciphers: userCiphers ? resolveVoidCiphers(userCiphers) : profile.ciphers(),
    ecdhCurve: profile.ecdhCurve,
    honorCipherOrder: profile.honorCipherOrder,
    sessionTimeout: profile.sessionTimeout,
    ticketKeys: userTls.ticketKeys ?? createTicketKeys(),
    ALPNProtocols: allowHTTP1 ? ['h2', 'http/1.1'] : ['h2'],
    ...userTls
  };
}

// --- Minimal pure-JS ASN.1 DER encoder for zero-dependency self-signed ECDSA P-256 certificates ---

function derLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(buf.length), buf]);
}

function derSeq(items) {
  return derTag(0x30, items);
}

function derSet(items) {
  return derTag(0x31, items);
}

function derInt(bufOrNum) {
  let buf = typeof bufOrNum === 'number'
    ? Buffer.from((bufOrNum.toString(16).length % 2 ? '0' : '') + bufOrNum.toString(16), 'hex')
    : Buffer.from(bufOrNum);
  // Strip redundant leading 0x00 bytes per ASN.1 DER minimal integer encoding
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0x00 && (buf[start + 1] & 0x80) === 0) {
    start++;
  }
  if (start > 0) buf = buf.subarray(start);
  if (buf.length === 0) buf = Buffer.from([0]);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const bytes = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const encoded = [val & 0x7f];
    while ((val >>= 7) > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
    }
    bytes.push(...encoded);
  }
  return derTag(0x06, Buffer.from(bytes));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derExplicit(index, content) {
  return derTag(0xa0 | index, content);
}

function derOctetString(buf) {
  return derTag(0x04, buf);
}

function derBoolean(val) {
  return derTag(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function buildSanExtension(hosts) {
  const entries = hosts.map((host) => {
    const ipMatch = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    if (ipMatch) {
      const octets = Buffer.from(host.split('.').map(Number));
      return derTag(0x87, octets);
    }
    return derTag(0x82, Buffer.from(host, 'ascii'));
  });
  return derSeq([
    derOid('2.5.29.17'),
    derOctetString(derSeq(entries))
  ]);
}

/**
 * Generates an in-memory self-signed ECDSA P-256 TLS certificate and private key
 * in pure Node.js (no OpenSSL binary required).
 *
 * @param {object} [options]
 * @param {string} [options.commonName='voidsociety.local']
 * @param {string[]} [options.altNames=['localhost', '127.0.0.1']]
 * @param {number} [options.days=365]
 * @returns {{ key: string, cert: string }}
 */
export function createSelfSignedCert(options = {}) {
  const commonName = options.commonName ?? 'voidsociety.local';
  const altNames = options.altNames ?? ['localhost', '127.0.0.1'];
  const days = options.days ?? 365;

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1'
  });

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x01;

  const now = new Date();
  const expires = new Date(now.getTime() + days * 86400 * 1000);

  const sigAlg = derSeq([derOid('1.2.840.10045.4.3.2')]);
  const name = derSeq([
    derSet([derSeq([derOid('2.5.4.3'), derUtf8(commonName)])])
  ]);

  const basicConstraints = derSeq([
    derOid('2.5.29.19'),
    derBoolean(true),
    derOctetString(derSeq([]))
  ]);

  const tbsCertificate = derSeq([
    derExplicit(0, derInt(2)),
    derInt(serial),
    sigAlg,
    name,
    derSeq([derUtcTime(now), derUtcTime(expires)]),
    name,
    spkiDer,
    derExplicit(3, derSeq([basicConstraints, buildSanExtension(altNames)]))
  ]);

  const signature = crypto.sign('sha256', tbsCertificate, privateKey);
  const certDer = derSeq([tbsCertificate, sigAlg, derBitString(signature)]);

  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  const cert = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  const key = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  return { key, cert };
}

/**
 * Unified voidsociety TLS toolkit namespace.
 */
export const VoidTLS = Object.freeze({
  CIPHERS: VOID_CIPHERS,
  CIPHER_MAP: VOID_CIPHER_MAP,
  PROFILES: VOID_CIPHER_PROFILES,
  ECDH_CURVES: VOID_ECDH_CURVES,
  resolveCiphers: resolveVoidCiphers,
  detectCpuPriority: detectCpuCipherPriority,
  createTicketKeys,
  createSelfSignedCert,
  buildServerOptions: buildServerTlsOptions,
  signPayload,
  verifyPayload
});
