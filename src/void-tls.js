import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import os from 'node:os';
import tls from 'node:tls';
import { VoidH2Error } from './void-errors.js';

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

export function resolveVoidCiphers(cipherList) {
  const items = Array.isArray(cipherList)
    ? cipherList
    : String(cipherList).split(':').map((s) => s.trim()).filter(Boolean);

  return items.map((name) => VOID_CIPHER_MAP[name] ?? name).join(':');
}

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

const SHARED_CONTEXT_CACHE = new Map();
const DNS_CACHE = new Map();
const DNS_INFLIGHT = new Map();
const VERIFIED_ENDPOINTS = new Map();
const DNS_TTL_MS = 30_000;

export function getVerifiedEndpoint(host, port) {
  if (net.isIP(host) !== 0) return null;
  const entry = VERIFIED_ENDPOINTS.get(`${host}:${port}`);
  if (entry === undefined) return null;
  if (entry.expiresAt <= Date.now()) {
    VERIFIED_ENDPOINTS.delete(`${host}:${port}`);
    return null;
  }
  return entry;
}

export function recordVerifiedEndpoint(host, port, address, family) {
  if (!host || !address || net.isIP(host) !== 0) return;
  const key = `${host}:${port}`;
  if (VERIFIED_ENDPOINTS.size >= 512 && !VERIFIED_ENDPOINTS.has(key)) {
    const oldest = VERIFIED_ENDPOINTS.keys().next().value;
    if (oldest !== undefined) VERIFIED_ENDPOINTS.delete(oldest);
  }
  const fam = typeof family === 'string' ? (family === 'IPv6' ? 6 : 4) : (family || (address.includes(':') ? 6 : 4));
  VERIFIED_ENDPOINTS.set(key, { address, family: fam, expiresAt: Date.now() + DNS_TTL_MS });
  const cached = DNS_CACHE.get(host);
  if (cached !== undefined && cached.first.address !== address) {
    const item = { address, family: fam };
    cached.first = item;
    cached.all = [item, ...cached.all.filter((x) => x.address !== address)];
  }
}

export function clearVerifiedEndpoint(host, port) {
  VERIFIED_ENDPOINTS.delete(`${host}:${port}`);
}

export function getSharedClientContext(opts = {}) {
  if (
    opts.secureContext ||
    opts.pskCallback ||
    opts.key ||
    opts.cert ||
    opts.pfx ||
    opts.ca ||
    opts.crl
  ) {
    return opts.secureContext ?? null;
  }
  const key = `${opts.minVersion ?? ''}|${opts.maxVersion ?? ''}|${opts.ciphers ?? ''}|${opts.ecdhCurve ?? ''}|${opts.sigalgs ?? ''}|${opts.sessionTimeout ?? ''}`;
  let ctx = SHARED_CONTEXT_CACHE.get(key);
  if (ctx === undefined) {
    ctx = tls.createSecureContext({
      ...(opts.minVersion ? { minVersion: opts.minVersion } : {}),
      ...(opts.maxVersion ? { maxVersion: opts.maxVersion } : {}),
      ...(opts.ciphers ? { ciphers: opts.ciphers } : {}),
      ...(opts.ecdhCurve ? { ecdhCurve: opts.ecdhCurve } : {}),
      ...(opts.sigalgs ? { sigalgs: opts.sigalgs } : {}),
      ...(opts.sessionTimeout !== undefined ? { sessionTimeout: opts.sessionTimeout } : {})
    });
    if (SHARED_CONTEXT_CACHE.size >= 64) {
      const oldest = SHARED_CONTEXT_CACHE.keys().next().value;
      if (oldest !== undefined) SHARED_CONTEXT_CACHE.delete(oldest);
    }
    SHARED_CONTEXT_CACHE.set(key, ctx);
  }
  return ctx;
}

export function lookupCachedHost(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const ipVer = net.isIP(hostname);
  if (ipVer !== 0) {
    if (options && options.all) {
      callback(null, [{ address: hostname, family: ipVer }]);
    } else {
      callback(null, hostname, ipVer);
    }
    return;
  }

  const now = Date.now();
  const cached = DNS_CACHE.get(hostname);
  if (cached !== undefined && cached.expiresAt > now) {
    if (options && options.all) {
      callback(null, cached.all);
    } else {
      callback(null, cached.first.address, cached.first.family);
    }
    return;
  }

  const deliver = (err, addrs) => {
    if (err || !addrs || addrs.length === 0) {
      callback(err ?? new Error(`DNS lookup returned no addresses for ${hostname}`));
      return;
    }
    if (options && options.all) {
      callback(null, addrs);
    } else {
      callback(null, addrs[0].address, addrs[0].family);
    }
  };

  let pending = DNS_INFLIGHT.get(hostname);
  if (pending !== undefined) {
    pending.push(deliver);
    return;
  }
  pending = [deliver];
  DNS_INFLIGHT.set(hostname, pending);

  dns.lookup(hostname, { all: true }, (err, addrs) => {
    const waiters = DNS_INFLIGHT.get(hostname);
    DNS_INFLIGHT.delete(hostname);
    if (!err && Array.isArray(addrs) && addrs.length > 0) {
      if (DNS_CACHE.size >= 512) {
        const oldest = DNS_CACHE.keys().next().value;
        if (oldest !== undefined) DNS_CACHE.delete(oldest);
      }
      DNS_CACHE.set(hostname, {
        all: addrs,
        first: addrs[0],
        expiresAt: Date.now() + DNS_TTL_MS
      });
    }
    if (waiters) {
      for (let i = 0; i < waiters.length; i++) {
        waiters[i](err, addrs);
      }
    }
  });
}

export const VOID_DEFAULT_CIPHERS = resolveVoidCiphers([
  ...VOID_TLS13_AES_ORDER,
  ...VOID_TLS12_FAST_ORDER
]);

export const H2_CIPHERS = VOID_DEFAULT_CIPHERS;

const FASTMODE_CIPHERS = resolveVoidCiphers([
  ...(detectCpuCipherPriority() === 'aes-first' ? VOID_TLS13_AES_ORDER : VOID_TLS13_CHACHA_ORDER),
  ...VOID_TLS12_FAST_ORDER
]);
const STRICT_CIPHERS = resolveVoidCiphers([
  VOID_CIPHERS.VOID_TLS13_AES256_AEAD,
  VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD
]);
const CHACHA_CIPHERS = resolveVoidCiphers([...VOID_TLS13_CHACHA_ORDER, ...VOID_TLS12_FAST_ORDER]);
const COMPAT_CIPHERS = resolveVoidCiphers([...VOID_TLS13_AES_ORDER, ...VOID_TLS12_FAST_ORDER]);
const CHROME_CIPHERS = resolveVoidCiphers([
  VOID_CIPHERS.VOID_TLS13_AES128_AEAD,
  VOID_CIPHERS.VOID_TLS13_AES256_AEAD,
  VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD,
  VOID_CIPHERS.VOID_TLS12_ECDSA_AES128_GCM,
  VOID_CIPHERS.VOID_TLS12_RSA_AES128_GCM,
  VOID_CIPHERS.VOID_TLS12_ECDSA_CHACHA20,
  VOID_CIPHERS.VOID_TLS12_RSA_CHACHA20,
  VOID_CIPHERS.VOID_TLS12_ECDSA_AES256_GCM,
  VOID_CIPHERS.VOID_TLS12_RSA_AES256_GCM,
  'ECDHE-RSA-AES128-SHA',
  'ECDHE-RSA-AES256-SHA',
  'AES128-GCM-SHA256',
  'AES256-GCM-SHA384',
  'AES128-SHA',
  'AES256-SHA'
]);

const PROFILE_FASTMODE = Object.freeze({
  name: 'fastmode',
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
  voidCiphers: () => {
    const order = detectCpuCipherPriority() === 'aes-first' ? VOID_TLS13_AES_ORDER : VOID_TLS13_CHACHA_ORDER;
    return [...order, ...VOID_TLS12_FAST_ORDER];
  },
  ciphers() { return FASTMODE_CIPHERS; },
  ecdhCurve: VOID_ECDH_CURVES,
  honorCipherOrder: true,
  sessionTimeout: 300
});

const PROFILE_STRICT = Object.freeze({
  name: 'strict',
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  voidCiphers: () => [
    VOID_CIPHERS.VOID_TLS13_AES256_AEAD,
    VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD
  ],
  ciphers() { return STRICT_CIPHERS; },
  ecdhCurve: 'X25519:secp384r1',
  honorCipherOrder: true,
  sessionTimeout: 120
});

const PROFILE_CHACHA = Object.freeze({
  name: 'chacha',
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
  voidCiphers: () => [...VOID_TLS13_CHACHA_ORDER, ...VOID_TLS12_FAST_ORDER],
  ciphers() { return CHACHA_CIPHERS; },
  ecdhCurve: 'X25519:prime256v1',
  honorCipherOrder: true,
  sessionTimeout: 300
});

const PROFILE_COMPAT = Object.freeze({
  name: 'compat',
  minVersion: 'TLSv1.2',
  voidCiphers: () => [...VOID_TLS13_AES_ORDER, ...VOID_TLS12_FAST_ORDER],
  ciphers() { return COMPAT_CIPHERS; },
  ecdhCurve: 'auto',
  honorCipherOrder: true,
  sessionTimeout: 300
});

const PROFILE_CHROME = Object.freeze({
  name: 'chrome',
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
  voidCiphers: () => [
    VOID_CIPHERS.VOID_TLS13_AES128_AEAD,
    VOID_CIPHERS.VOID_TLS13_AES256_AEAD,
    VOID_CIPHERS.VOID_TLS13_CHACHA20_AEAD,
    VOID_CIPHERS.VOID_TLS12_ECDSA_AES128_GCM,
    VOID_CIPHERS.VOID_TLS12_RSA_AES128_GCM,
    VOID_CIPHERS.VOID_TLS12_ECDSA_CHACHA20,
    VOID_CIPHERS.VOID_TLS12_RSA_CHACHA20,
    VOID_CIPHERS.VOID_TLS12_ECDSA_AES256_GCM,
    VOID_CIPHERS.VOID_TLS12_RSA_AES256_GCM,
    'ECDHE-RSA-AES128-SHA',
    'ECDHE-RSA-AES256-SHA',
    'AES128-GCM-SHA256',
    'AES256-GCM-SHA384',
    'AES128-SHA',
    'AES256-SHA'
  ],
  ciphers() { return CHROME_CIPHERS; },
  ecdhCurve: 'auto',
  ALPNProtocols: ['h2'],
  honorCipherOrder: false,
  sessionTimeout: 300
});

export const VOID_CIPHER_PROFILES = Object.freeze({
  fastmode: PROFILE_FASTMODE,
  strict: PROFILE_STRICT,
  chacha: PROFILE_CHACHA,
  compat: PROFILE_COMPAT,
  chrome: PROFILE_CHROME,
  browser: PROFILE_CHROME,
  voidBrowser: PROFILE_CHROME,

  voidUltraFast: PROFILE_FASTMODE,
  voidQuantumHardened: PROFILE_STRICT,
  voidChaChaEdge: PROFILE_CHACHA,
  voidCompatible: PROFILE_COMPAT,
  ultraFast: PROFILE_FASTMODE,
  quantumHardened: PROFILE_STRICT,
  chachaPriority: PROFILE_CHACHA,
  compatible: PROFILE_COMPAT
});

export function createTicketKeys() {
  return crypto.randomBytes(48);
}

export function signPayload(data, secret) {
  return crypto.createHmac('sha256', secret).update(data).digest('base64url');
}

export function verifyPayload(data, signature, secret) {
  if (typeof signature !== 'string' || !signature.length) return false;
  const expected = Buffer.from(signPayload(data, secret), 'utf8');
  const actual = Buffer.from(signature, 'utf8');
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

export function buildServerTlsOptions(tlsOptions = {}, allowHTTP1 = false) {
  if (!tlsOptions || (!tlsOptions.key && !tlsOptions.pfx && !tlsOptions.SNICallback)) {
    throw new VoidH2Error(
      'Secure voidh2 server requires TLS credentials (key + cert, pfx, or SNICallback).',
      { code: 'VOID_MISSING_TLS_CREDENTIALS' }
    );
  }

  const profileName = tlsOptions.cipherProfile ?? 'fastmode';
  const profile = VOID_CIPHER_PROFILES[profileName];
  if (!profile) {
    throw new VoidH2Error(
      `Unknown VoidTLS cipherProfile "${String(profileName)}". Available: fastmode, strict, chacha, compat`,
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

export const VoidTLS = Object.freeze({
  CIPHERS: VOID_CIPHERS,
  CIPHER_MAP: VOID_CIPHER_MAP,
  PROFILES: VOID_CIPHER_PROFILES,
  ECDH_CURVES: VOID_ECDH_CURVES,
  resolveCiphers: resolveVoidCiphers,
  detectCpuPriority: detectCpuCipherPriority,
  getSharedClientContext,
  lookupCachedHost,
  createTicketKeys,
  createSelfSignedCert,
  buildServerOptions: buildServerTlsOptions,
  signPayload,
  verifyPayload
});
