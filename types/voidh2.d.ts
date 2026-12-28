import type * as http2 from 'node:http2';
import type { EventEmitter } from 'node:events';
import type { Readable } from 'node:stream';

export type H2PresetName =
  | 'default'
  | 'fast'
  | 'lowlatency'
  | 'strict'
  | 'stream'
  | 'voidStandard'
  | 'voidHyper'
  | 'voidZeroLatency'
  | 'voidFortress'
  | 'voidStream'
  | 'standard'
  | 'highThroughput'
  | 'lowLatency'
  | 'hardened'
  | 'streaming';

export interface H2Settings {
  headerTableSize?: number;
  enablePush?: boolean;
  initialWindowSize?: number;
  maxFrameSize?: number;
  maxConcurrentStreams?: number;
  maxHeaderListSize?: number;
  maxHeaderSize?: number;
  enableConnectProtocol?: boolean;
}

export interface H2SessionOptions {
  maxDeflateDynamicTableSize?: number;
  maxSessionMemory?: number;
  maxReservedRemoteStreams?: number;
  maxSendHeaderBlockLength?: number;
  paddingStrategy?: number;
  peerMaxConcurrentStreams?: number;
  maxSessionInvalidFrames?: number;
  maxSessionRejectedStreams?: number;
  strictFieldWhitespaceValidation?: boolean;
  unknownProtocolTimeout?: number;
  selectPadding?: (frameLen: number, maxFrameLen: number) => number;
}

export const H2Constants: typeof http2.constants;
export const VoidConstants: typeof http2.constants;
export const H2_ERROR_NAMES: Readonly<Record<number, string>>;
export const VOID_ERROR_NAMES: Readonly<Record<number, string>>;
export const H2_CIPHERS: string;
export const VOID_DEFAULT_CIPHERS: string;
export const VOID_ECDH_CURVES: string;

export const VOID_CIPHERS: Readonly<{
  VOID_TLS13_AES128_AEAD: 'VOID_TLS13_AES128_AEAD';
  VOID_TLS13_CHACHA20_AEAD: 'VOID_TLS13_CHACHA20_AEAD';
  VOID_TLS13_AES256_AEAD: 'VOID_TLS13_AES256_AEAD';
  VOID_TLS12_ECDSA_AES128_GCM: 'VOID_TLS12_ECDSA_AES128_GCM';
  VOID_TLS12_RSA_AES128_GCM: 'VOID_TLS12_RSA_AES128_GCM';
  VOID_TLS12_ECDSA_CHACHA20: 'VOID_TLS12_ECDSA_CHACHA20';
  VOID_TLS12_RSA_CHACHA20: 'VOID_TLS12_RSA_CHACHA20';
  VOID_TLS12_ECDSA_AES256_GCM: 'VOID_TLS12_ECDSA_AES256_GCM';
  VOID_TLS12_RSA_AES256_GCM: 'VOID_TLS12_RSA_AES256_GCM';
}>;
export const VOID_CIPHER_MAP: Readonly<Record<string, string>>;
export function resolveVoidCiphers(cipherList: string | string[]): string;
export const VoidTLS: Readonly<{
  CIPHERS: typeof VOID_CIPHERS;
  CIPHER_MAP: typeof VOID_CIPHER_MAP;
  PROFILES: typeof VOID_CIPHER_PROFILES;
  ECDH_CURVES: string;
  resolveCiphers: typeof resolveVoidCiphers;
  detectCpuPriority: typeof detectCpuCipherPriority;
  createTicketKeys: typeof createTicketKeys;
  createSelfSignedCert: typeof createSelfSignedCert;
  buildServerOptions: typeof buildServerTlsOptions;
  signPayload: typeof signPayload;
  verifyPayload: typeof verifyPayload;
}>;

export const PaddingStrategy: Readonly<{
  NONE: number;
  ALIGNED: number;
  MAX: number;
  CALLBACK: number;
}>;
export const VoidPaddingStrategy: typeof PaddingStrategy;

export const VoidPresets: Readonly<
  Record<H2PresetName, { settings: Readonly<H2Settings>; session: Readonly<H2SessionOptions> }>
>;
export const H2Presets: typeof VoidPresets;

export class VoidH2Error extends Error {
  code: string;
  http2Code: number;
  http2ErrorName: string;
  statusCode?: number;
  details?: unknown;
  constructor(
    message: string,
    options?: {
      code?: string;
      http2Code?: number;
      statusCode?: number;
      details?: unknown;
      cause?: Error;
    }
  );
}

export class HttpError extends VoidH2Error {
  expose: boolean;
  constructor(
    statusCode: number,
    message?: string,
    options?: {
      code?: string;
      details?: unknown;
      expose?: boolean;
      cause?: Error;
    }
  );
  static badRequest(message?: string, details?: unknown): HttpError;
  static unauthorized(message?: string, details?: unknown): HttpError;
  static forbidden(message?: string, details?: unknown): HttpError;
  static notFound(message?: string, details?: unknown): HttpError;
  static methodNotAllowed(message?: string, details?: unknown): HttpError;
  static timeout(message?: string, details?: unknown): HttpError;
  static payloadTooLarge(message?: string, details?: unknown): HttpError;
  static tooManyRequests(message?: string, details?: unknown): HttpError;
  static internal(message?: string, details?: unknown): HttpError;
  static badGateway(message?: string, details?: unknown): HttpError;
  static serviceUnavailable(message?: string, details?: unknown): HttpError;
}

export function validateSettings(settings?: H2Settings): H2Settings;
export function validateSessionOptions(sessionOptions?: H2SessionOptions): H2SessionOptions;
export function resolveH2Config(
  preset?: H2PresetName,
  settingsOverrides?: H2Settings,
  sessionOverrides?: H2SessionOptions
): { settings: H2Settings; session: H2SessionOptions };
export function mergeSettings(...layers: Array<H2Settings | undefined>): H2Settings;
export function getDefaultSettings(): H2Settings;
export function packSettings(settings: H2Settings): Buffer;
export function unpackSettings(buffer: Buffer): H2Settings;
export function describeSettings(settings?: H2Settings): Record<string, { value: unknown; id: number; description: string }>;

export function buildServerTlsOptions(tlsOptions?: Record<string, unknown>, allowHTTP1?: boolean): Record<string, unknown>;
export function createSelfSignedCert(options?: {
  commonName?: string;
  altNames?: string[];
  days?: number;
}): { key: string; cert: string };

export type VoidCipherProfileName =
  | 'fastmode'
  | 'strict'
  | 'chacha'
  | 'compat'
  | 'voidUltraFast'
  | 'voidQuantumHardened'
  | 'voidChaChaEdge'
  | 'voidCompatible'
  | 'ultraFast'
  | 'quantumHardened'
  | 'chachaPriority'
  | 'compatible';
export const VOID_CIPHER_PROFILES: Readonly<Record<VoidCipherProfileName, unknown>>;
export function detectCpuCipherPriority(): 'aes-first' | 'chacha-first';
export function createTicketKeys(): Buffer;
export function signPayload(data: string | Buffer, secret: string | Buffer): string;
export function verifyPayload(data: string | Buffer, signature: string, secret: string | Buffer): boolean;

export class VoidShield {
  maxBuckets: number;
  stats: { blockedRequests: number; blockedSessions: number; headerFloods: number };
  constructor(options?: {
    rateLimit?: number;
    windowMs?: number;
    maxResetsPerWindow?: number;
    maxHeadersCount?: number;
    maxBuckets?: number;
    keyGenerator?: (ctx: H2Context) => string;
  });
  attachSession(session: http2.ServerHttp2Session, onTrip?: (reason: string) => void): void;
  consume(key: string): number;
  prune(now?: number): void;
  middleware(): RouteHandler;
}

export class VoidCache {
  currentBytes: number;
  maxTotalBytes: number;
  stats: { hits: number; misses: number; notModified: number; evictions: number };
  constructor(options?: { maxEntries?: number; maxTotalBytes?: number; ttlMs?: number; minCompressBytes?: number });
  set(key: string, raw: Buffer, opts?: { status?: number; contentType?: string; ttlMs?: number }): Promise<unknown>;
  get(key: string): unknown | null;
  clear(): void;
  middleware(options?: { ttlMs?: number }): RouteHandler;
}

export interface VoidHardwareProfile {
  cores: number;
  arch: string;
  platform: string;
  totalMemMb: number;
  recommendedWorkers: number;
  recommendedMaxSessionMemoryMb: number;
  recommendedClientConnections: number;
}

export const VoidHardware: Readonly<{
  profile(): VoidHardwareProfile;
}>;

export class VoidCluster {
  workersCount: number;
  constructor(options?: { workers?: number; autoRestart?: boolean; maxRestarts?: number });
  attachShield(shield: VoidShield): this;
  static consumeShared(key: string, localFallback?: VoidShield): Promise<number>;
  start(workerFn: () => Promise<unknown> | unknown): Promise<{ role: 'primary' | 'worker'; workers: number }>;
  shutdown(timeoutMs?: number): Promise<void>;
}

export interface TelemetrySnapshot {
  samples: number;
  totalCompleted: number;
  rps: number;
  minMs: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
}

export class VoidTelemetry {
  constructor(sampleSize?: number);
  record(durationMs: number): void;
  snapshot(): TelemetrySnapshot;
}

export class VoidAdaptiveTuner {
  lastAdjustment: { at: number; reason: string; patch: H2Settings } | null;
  constructor(server: VoidH2Server, options?: { intervalMs?: number; highLoadStreams?: number; memoryPressureMb?: number });
  evaluate(): { at: number; reason: string; patch: H2Settings } | null;
  start(): void;
  stop(): void;
}

export class VoidCircuitBreaker {
  state: 'CLOSED' | 'OPEN' | 'HALF_OPEN';
  failures: number;
  constructor(options?: { failureThreshold?: number; resetTimeoutMs?: number });
  canExecute(): boolean;
  recordSuccess(): void;
  recordFailure(): void;
}

export function negotiateEncoding(
  acceptEncoding: string | string[] | undefined,
  preferred?: string[]
): 'br' | 'gzip' | 'deflate' | null;
export function compressBuffer(
  buffer: Buffer,
  encoding: 'br' | 'gzip' | 'deflate',
  options?: { level?: number }
): Promise<Buffer>;
export function decompressBuffer(buffer: Buffer, encoding?: string): Promise<Buffer>;
export function isCompressibleType(contentType?: string): boolean;

export interface SseWriter {
  send(data: unknown, event?: string, id?: string): void;
  comment(text: string): void;
  close(): void;
}

export class H2Context {
  stream: http2.ServerHttp2Stream;
  session: http2.Http2Session | undefined;
  headers: http2.IncomingHttpHeaders;
  method: string;
  rawPath: string;
  path: string;
  query: URLSearchParams;
  authority: string | string[];
  scheme: string | string[];
  params: Record<string, string>;
  state: Record<string, unknown>;

  get(name: string): string | string[] | undefined;
  set(name: string, value: string | number | string[]): this;
  sensitive(...headerNames: string[]): this;
  status(code: number): this;
  readBuffer(maxBytes?: number): Promise<Buffer>;
  readText(maxBytes?: number): Promise<string>;
  readJson<T = unknown>(optionsOrMaxBytes?: number | {
    required?: string[];
    types?: Record<string, 'string' | 'number' | 'boolean' | 'object' | 'array'>;
    maxBytes?: number;
  }): Promise<T>;
  readForm(maxBytes?: number): Promise<Record<string, string>>;
  readMultipart(maxBytes?: number): Promise<{
    fields: Record<string, string>;
    files: Array<{ fieldname: string; filename: string; contentType: string; data: Buffer }>;
  }>;
  acceptExtendedConnect(headers?: Record<string, string | number | string[]>): http2.ServerHttp2Stream;
  earlyHints(headers: Record<string, string | string[]>): void;
  push(path: string, headers?: Record<string, string | number | string[]>): Promise<http2.ServerHttp2Stream | null>;
  pushAsset(assetPath: string, content: string | Buffer, contentType?: string, headers?: Record<string, string | number | string[]>): Promise<boolean>;
  pushJson(assetPath: string, data: unknown, headers?: Record<string, string | number | string[]>): Promise<boolean>;
  sse(): SseWriter;
  send(body?: string | Buffer | Uint8Array | null, statusCode?: number): Promise<void>;
  json(data: unknown, statusCode?: number): Promise<void>;
  voidOk(data?: unknown, statusCode?: number): Promise<void>;
  text(content: string, statusCode?: number): Promise<void>;
  html(content: string, statusCode?: number): Promise<void>;
  redirect(location: string, statusCode?: number): Promise<void>;
  pipe(readable: Readable, statusCode?: number): void;
  sendFile(filePath: string, options?: { cacheControl?: string; root?: string }): Promise<void>;
}

export type RouteHandler = (ctx: H2Context, next: () => Promise<void>) => unknown | Promise<unknown>;

export class Router {
  constructor(prefix?: string);
  use(prefixOrHandler: string | RouteHandler, ...handlers: RouteHandler[]): this;
  group(prefix: string, builder: (router: Router) => void): this;
  on(method: string, path: string, ...handlers: RouteHandler[]): this;
  get(path: string, ...handlers: RouteHandler[]): this;
  post(path: string, ...handlers: RouteHandler[]): this;
  put(path: string, ...handlers: RouteHandler[]): this;
  patch(path: string, ...handlers: RouteHandler[]): this;
  delete(path: string, ...handlers: RouteHandler[]): this;
  head(path: string, ...handlers: RouteHandler[]): this;
  options(path: string, ...handlers: RouteHandler[]): this;
  connect(path: string, ...handlers: RouteHandler[]): this;
  all(path: string, ...handlers: RouteHandler[]): this;
  handle(ctx: H2Context): Promise<void>;
}

export interface ServerOptions {
  preset?: H2PresetName;
  settings?: H2Settings;
  sessionOptions?: H2SessionOptions;
  tls?: Record<string, unknown> & { cipherProfile?: VoidCipherProfileName; ticketKeys?: Buffer };
  allowHTTP1?: boolean;
  router?: Router;
  pingInterval?: number;
  pingTimeout?: number;
  idleTimeout?: number;
  requestTimeout?: number;
  ticketRotationInterval?: number;
  maxBodySize?: number;
  compression?: { enabled?: boolean; threshold?: number; level?: number };
  poweredBy?: boolean;
  shield?: boolean | { rateLimit?: number; windowMs?: number; maxResetsPerWindow?: number; maxHeadersCount?: number };
  adaptive?: boolean | { intervalMs?: number; highLoadStreams?: number; memoryPressureMb?: number };
  onError?: (err: Error, ctx: H2Context) => void | Promise<void>;
}

export interface ServerMetrics {
  activeSessions: number;
  totalSessions: number;
  activeStreams: number;
  totalRequests: number;
  totalErrors: number;
  bytesIn: number;
  bytesOut: number;
  avgPingRttMs: number | null;
  latency: TelemetrySnapshot;
  shield?: { blockedRequests: number; blockedSessions: number; headerFloods: number };
}

export class VoidH2Server extends EventEmitter {
  settings: H2Settings;
  sessionOptions: H2SessionOptions;
  isSecure: boolean;
  allowHTTP1: boolean;
  router: Router;
  raw: http2.Http2Server | http2.Http2SecureServer;
  sessions: Set<http2.ServerHttp2Session>;

  constructor(options?: ServerOptions);
  use(prefixOrHandler: string | RouteHandler, ...handlers: RouteHandler[]): this;
  group(prefix: string, builder: (router: Router) => void): this;
  get(path: string, ...handlers: RouteHandler[]): this;
  post(path: string, ...handlers: RouteHandler[]): this;
  put(path: string, ...handlers: RouteHandler[]): this;
  patch(path: string, ...handlers: RouteHandler[]): this;
  delete(path: string, ...handlers: RouteHandler[]): this;
  head(path: string, ...handlers: RouteHandler[]): this;
  options(path: string, ...handlers: RouteHandler[]): this;
  connect(path: string, ...handlers: RouteHandler[]): this;
  all(path: string, ...handlers: RouteHandler[]): this;

  updateSettings(newSettings: H2Settings): H2Settings;
  metrics(): ServerMetrics;
  health(): {
    status: 'healthy' | 'degraded';
    engine: string;
    uptimeSec: number;
    memoryRssMb: number;
    activeSessions: number;
    activeStreams: number;
    errorRate: number;
    latency: TelemetrySnapshot;
  };
  listen(port?: number, host?: string): Promise<{ port: number; address: string; family: string }>;
  close(timeoutMs?: number): Promise<void>;
}

export function createServer(options?: ServerOptions): VoidH2Server;

export interface ClientOptions {
  preset?: H2PresetName;
  settings?: H2Settings;
  sessionOptions?: H2SessionOptions;
  tls?: Record<string, unknown>;
  maxConnections?: number;
  loadBalance?: 'leastLoaded' | 'roundRobin';
  timeout?: number;
  retries?: number;
  pingInterval?: number;
  dedupe?: boolean;
  hedgeAfterMs?: number;
  headers?: Record<string, string>;
  circuitBreaker?: boolean | { failureThreshold?: number; resetTimeoutMs?: number };
}

export interface ClientRequestOptions {
  path?: string;
  method?: string;
  headers?: Record<string, string | number | string[]>;
  body?: string | Buffer | Uint8Array | Record<string, unknown> | null;
  timeout?: number;
  signal?: AbortSignal;
  retries?: number;
  dedupe?: boolean;
  hedgeAfterMs?: number;
  responseType?: 'buffer' | 'stream';
  stream?: boolean;
  priority?: { weight?: number; parent?: number; exclusive?: boolean };
  onEarlyHints?: (headers: http2.IncomingHttpHeaders) => void;
  onPush?: (stream: http2.ClientHttp2Stream, headers: http2.IncomingHttpHeaders) => void;
}

export interface ClientResponse {
  status: number;
  ok: boolean;
  headers: http2.IncomingHttpHeaders;
  body: Buffer;
  stream?: NodeJS.ReadableStream;
  text(): string;
  json<T = unknown>(): T;
}

export class VoidH2Client extends EventEmitter {
  origin: string;
  settings: H2Settings;
  sessionOptions: H2SessionOptions;

  constructor(origin: string | URL, options?: ClientOptions);
  warmup(count?: number): Promise<void>;
  ping(): Promise<number>;
  openStream(options?: Omit<ClientRequestOptions, 'body' | 'timeout' | 'retries'>): http2.ClientHttp2Stream;
  request(options?: ClientRequestOptions): Promise<ClientResponse>;
  get(path: string, opts?: Omit<ClientRequestOptions, 'method' | 'path'>): Promise<ClientResponse>;
  head(path: string, opts?: Omit<ClientRequestOptions, 'method' | 'path'>): Promise<ClientResponse>;
  delete(path: string, opts?: Omit<ClientRequestOptions, 'method' | 'path'>): Promise<ClientResponse>;
  post(path: string, body?: ClientRequestOptions['body'], opts?: Omit<ClientRequestOptions, 'method' | 'path' | 'body'>): Promise<ClientResponse>;
  put(path: string, body?: ClientRequestOptions['body'], opts?: Omit<ClientRequestOptions, 'method' | 'path' | 'body'>): Promise<ClientResponse>;
  patch(path: string, body?: ClientRequestOptions['body'], opts?: Omit<ClientRequestOptions, 'method' | 'path' | 'body'>): Promise<ClientResponse>;
  stats(): {
    origin: string;
    activeSessions: number;
    activeStreams: number;
    requests: number;
    failures: number;
    circuitState: 'CLOSED' | 'OPEN' | 'HALF_OPEN' | 'DISABLED';
  };
  close(): Promise<void>;
}

export class VoidH2Pool {
  constructor(defaultOptions?: ClientOptions);
  for(originOrUrl: string | URL, overrides?: ClientOptions): VoidH2Client;
  request(url: string | URL, options?: ClientRequestOptions): Promise<ClientResponse>;
  close(): Promise<void>;
}

export function createClient(origin: string | URL, options?: ClientOptions): VoidH2Client;
export function createPool(options?: ClientOptions): VoidH2Pool;
export const VoidContext: typeof H2Context;
export const VoidRouter: typeof Router;
export const VoidServer: typeof VoidH2Server;
export const VoidClient: typeof VoidH2Client;
export const VoidPool: typeof VoidH2Pool;
export const VoidHttpError: typeof HttpError;

export interface VoidWireBatch {
  buffer: Buffer;
  count: number;
  unitLen: number;
  dataOffset: number;
}

export const VoidHpack: Readonly<{
  encodeInt(prefix: number, tag: number, n: number): Buffer;
  encodeStr(str: string | Buffer): Buffer;
  encodeLiteral(nameOrIndex: string | number, value: string, indexed?: boolean): Buffer;
  frameHeader(length: number, type: number, flags: number, sid: number): Buffer;
  buildPreface(settingsPairs?: Array<[number, number]>): Buffer;
  decodeStatus(payload: Buffer, flags: number): number;
  encodeHeaders(spec: {
    method?: string;
    path?: string;
    scheme?: string;
    authority?: string;
    headers?: Record<string, string>;
  }): Buffer;
}>;

export class VoidWire extends EventEmitter {
  socket: import('node:tls').TLSSocket | null;
  constructor(options: {
    host: string;
    port?: number;
    servername?: string;
    cipherProfile?: VoidCipherProfileName;
    ciphers?: string | string[];
    rejectUnauthorized?: boolean;
    noDelay?: boolean;
    keepAliveMs?: number;
    pingIntervalMs?: number;
    reconnectDelayMs?: number;
    settingsPairs?: Array<[number, number]>;
  });
  connect(): Promise<void>;
  compile(spec: {
    method?: string;
    path?: string;
    scheme?: string;
    authority?: string;
    headers?: Record<string, string>;
    body?: string | Buffer | null;
    count?: number;
  }): VoidWireBatch;
  fire(compiled: VoidWireBatch): { minSid: number; maxSid: number } | null;
  send(spec: {
    method?: string;
    path?: string;
    scheme?: string;
    authority?: string;
    headers?: Record<string, string>;
    body?: string | Buffer | null;
  }): Promise<{
    sid: number;
    status: number;
    ok: boolean;
    body: Buffer;
    text(): string;
    json<T = unknown>(): T;
  }>;
  request(spec: {
    method?: string;
    path?: string;
    scheme?: string;
    authority?: string;
    headers?: Record<string, string>;
    body?: string | Buffer | null;
  }): { minSid: number; maxSid: number } | null;
  close(): void;
}

export class VoidWirePool {
  wires: VoidWire[];
  constructor(options: ConstructorParameters<typeof VoidWire>[0] & { connections?: number });
  connect(): Promise<void>;
  next(): VoidWire;
  compile(spec: Parameters<VoidWire['compile']>[0]): VoidWireBatch;
  fire(compiled: VoidWireBatch): { minSid: number; maxSid: number } | null;
  send(spec: Parameters<VoidWire['send']>[0]): ReturnType<VoidWire['send']>;
  close(): void;
}

export function voidCors(options?: {
  origin?: string | string[];
  methods?: string;
  headers?: string;
  credentials?: boolean;
  maxAge?: number;
}): RouteHandler;

export function voidSecurityHeaders(options?: {
  hsts?: string;
  frameOptions?: string;
  referrerPolicy?: string;
}): RouteHandler;
