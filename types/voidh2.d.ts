import type { EventEmitter } from 'node:events';
import type { Duplex, Readable } from 'node:stream';
import type * as net from 'node:net';
import type * as tls from 'node:tls';

export type IncomingHttpHeaders = Record<string, string | string[] | undefined> & {
  ':status'?: number;
  ':method'?: string;
  ':path'?: string;
  ':scheme'?: string;
  ':authority'?: string;
  ':protocol'?: string;
};

export interface VoidH2ConstantsMap {
  NGHTTP2_SESSION_SERVER: number;
  NGHTTP2_SESSION_CLIENT: number;
  NGHTTP2_NO_ERROR: number;
  NGHTTP2_PROTOCOL_ERROR: number;
  NGHTTP2_INTERNAL_ERROR: number;
  NGHTTP2_FLOW_CONTROL_ERROR: number;
  NGHTTP2_SETTINGS_TIMEOUT: number;
  NGHTTP2_STREAM_CLOSED: number;
  NGHTTP2_FRAME_SIZE_ERROR: number;
  NGHTTP2_REFUSED_STREAM: number;
  NGHTTP2_CANCEL: number;
  NGHTTP2_COMPRESSION_ERROR: number;
  NGHTTP2_CONNECT_ERROR: number;
  NGHTTP2_ENHANCE_YOUR_CALM: number;
  NGHTTP2_INADEQUATE_SECURITY: number;
  NGHTTP2_HTTP_1_1_REQUIRED: number;
  NGHTTP2_SETTINGS_HEADER_TABLE_SIZE: number;
  NGHTTP2_SETTINGS_ENABLE_PUSH: number;
  NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS: number;
  NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE: number;
  NGHTTP2_SETTINGS_MAX_FRAME_SIZE: number;
  NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE: number;
  NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL: number;
  MIN_MAX_FRAME_SIZE: number;
  MAX_MAX_FRAME_SIZE: number;
  MAX_INITIAL_WINDOW_SIZE: number;
  PADDING_STRATEGY_NONE: number;
  PADDING_STRATEGY_ALIGNED: number;
  PADDING_STRATEGY_MAX: number;
  PADDING_STRATEGY_CALLBACK: number;
  HTTP2_HEADER_STATUS: ':status';
  HTTP2_HEADER_METHOD: ':method';
  HTTP2_HEADER_AUTHORITY: ':authority';
  HTTP2_HEADER_SCHEME: ':scheme';
  HTTP2_HEADER_PATH: ':path';
  HTTP2_HEADER_PROTOCOL: ':protocol';
  [key: string]: number | string;
}

export class VoidH2Stream extends Duplex {
  id: number;
  session: VoidH2Session;
  rstCode: number;
  readonly closed: boolean;
  readonly aborted: boolean;
  readonly pushAllowed: boolean;
  setTimeout(ms: number, callback?: () => void): this;
  respond(headers?: Record<string, unknown>, options?: { endStream?: boolean }): this;
  additionalHeaders(headers?: Record<string, unknown>): this;
  pushStream(headers: Record<string, unknown>, callback: (err: Error | null, pushStream?: VoidH2Stream) => void): void;
  priority(opts?: { weight?: number; parent?: number; exclusive?: boolean }): this;
  close(code?: number, callback?: () => void): void;
}

export class VoidH2Session extends EventEmitter {
  socket: tls.TLSSocket | net.Socket;
  encrypted: boolean;
  alpnProtocol: string;
  localSettings: H2Settings;
  remoteSettings: H2Settings;
  closed: boolean;
  destroyed: boolean;
  request(headers?: Record<string, unknown>, options?: { endStream?: boolean }): VoidH2Stream;
  ping(cb: (err: Error | null, duration: number, payload: Buffer) => void): boolean;
  ping(payload: Buffer, cb: (err: Error | null, duration: number, payload: Buffer) => void): boolean;
  settings(newSettings?: H2Settings, callback?: (err: Error | null) => void): void;
  goaway(code?: number, lastStreamID?: number, opaqueData?: Buffer): void;
  close(callback?: () => void): void;
  destroy(err?: Error, code?: number): void;
  setTimeout(ms: number, callback?: () => void): this;
}

export class VoidServerSession extends VoidH2Session {}
export class VoidClientSession extends VoidH2Session {}

export class HpackEncoder {
  constructor(maxTableSize?: number, options?: { huffman?: boolean });
  updateMaxTableSize(newMax: number): void;
  encode(headers: Record<string, unknown>): Buffer;
}

export class HpackDecoder {
  constructor(maxTableSize?: number, maxHeaderListSize?: number);
  setProtocolMaxSize(maxSize: number): void;
  decode(buf: Buffer): IncomingHttpHeaders;
}

export interface VoidHpackPrepareSpec {
  method?: string;
  path?: string;
  scheme?: string;
  authority?: string;
  headers?: Record<string, string | number | string[]>;
  body?: string | Buffer | Uint8Array | Record<string, unknown> | null;
  huffman?: boolean;
  indexed?: boolean;
  sensitive?: string[];
  count?: number;
}

export class VoidHpackTemplate {
  method: string;
  path: string;
  scheme: string;
  authority: string;
  huffman: boolean;
  indexed: boolean;
  count: number;
  headers: Record<string, string | string[]>;
  hpackBlock: Buffer;
  headersFrame: Buffer;
  buffer: Buffer;
  unitLen: number;
  dataOffset: number;
  version: number;
  repackCount: number;
  constructor(spec?: VoidHpackPrepareSpec);
  set(name: string, value: string | number | string[] | null | undefined): this;
  setHeader(name: string, value: string | number | string[] | null | undefined): this;
  unset(name: string): this;
  removeHeader(name: string): this;
  setBody(body: string | Buffer | Uint8Array | Record<string, unknown> | null | undefined): this;
  update(patch?: VoidHpackPrepareSpec): this;
  repack(forceAll?: boolean): this;
  encodePair(name: string, value: string | number | string[]): Buffer;
  getEncoded(name: string): Buffer | undefined;
  setEncoded(name: string, hpackBuf: Buffer, value?: string | number | string[]): this;
  clone(overrides?: VoidHpackPrepareSpec): VoidHpackTemplate;
  getHeaders(): IncomingHttpHeaders;
}

export interface VoidHpackPrepareResponseSpec {
  status?: number;
  headers?: Record<string, string | number | string[]>;
  body?: string | Buffer | Uint8Array | Record<string, unknown> | null;
  huffman?: boolean;
  indexed?: boolean;
  sensitive?: string[];
}

export class VoidHpackResponseTemplate {
  status: number;
  huffman: boolean;
  indexed: boolean;
  headers: Record<string, string | string[]>;
  hpackBlock: Buffer;
  buffer: Buffer;
  dataOffset: number;
  constructor(spec?: VoidHpackPrepareResponseSpec);
}

export function prepareHeaders(spec?: VoidHpackPrepareSpec): VoidHpackTemplate;
export function prepareResponse(spec?: VoidHpackPrepareResponseSpec): VoidHpackResponseTemplate;

export function huffmanEncode(buf: Buffer): Buffer;
export function huffmanDecode(buf: Buffer): Buffer;
export const H2_PREFACE: Buffer;
export const H2_FRAME: Readonly<Record<string, number>>;
export const H2_FLAG: Readonly<Record<string, number>>;
export const sensitiveHeaders: unique symbol;

export type H2PresetName =
  | 'default'
  | 'fast'
  | 'fastest'
  | 'lowlatency'
  | 'strict'
  | 'stream'
  | 'chrome'
  | 'browser'
  | 'voidStandard'
  | 'voidHyper'
  | 'voidFastest'
  | 'voidZeroLatency'
  | 'voidFortress'
  | 'voidStream'
  | 'voidBrowser'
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
  connectionWindowSize?: number;
  selectPadding?: (frameLen: number, maxFrameLen: number) => number;
}

export const H2Constants: VoidH2ConstantsMap;
export const VoidConstants: VoidH2ConstantsMap & {
  VOID_CODE_OK: number;
  VOID_CODE_PROTOCOL_ERROR: number;
  VOID_CODE_INTERNAL_ERROR: number;
  VOID_CODE_FLOW_CONTROL: number;
  VOID_CODE_TIMEOUT: number;
  VOID_CODE_STREAM_CLOSED: number;
  VOID_CODE_FRAME_SIZE: number;
  VOID_CODE_REFUSED: number;
  VOID_CODE_CANCEL: number;
  VOID_CODE_COMPRESSION: number;
  VOID_CODE_ENHANCE_CALM: number;
  VOID_CODE_INADEQUATE_SECURITY: number;
};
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
  | 'chrome'
  | 'browser'
  | 'voidBrowser'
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
  attachSession(session: VoidServerSession, onTrip?: (reason: string) => void): void;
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
  stream: VoidH2Stream;
  session: VoidH2Session | undefined;
  headers: IncomingHttpHeaders;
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
  acceptExtendedConnect(headers?: Record<string, string | number | string[]>): VoidH2Stream;
  earlyHints(headers: Record<string, string | string[]>): void;
  push(path: string, headers?: Record<string, string | number | string[]>): Promise<VoidH2Stream | null>;
  pushAsset(assetPath: string, content: string | Buffer, contentType?: string, headers?: Record<string, string | number | string[]>): Promise<boolean>;
  pushJson(assetPath: string, data: unknown, headers?: Record<string, string | number | string[]>): Promise<boolean>;
  sse(): SseWriter;
  send(body?: string | Buffer | Uint8Array | null, statusCode?: number): Promise<void>;
  sendPrepared(preRes: VoidHpackResponseTemplate): void;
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

export interface VoidFastestConfigOptions {
  preset: 'fastest';
  fastest: true;
  cipherProfile: VoidCipherProfileName;
  loadBalance: 'roundRobin';
  maxConnections: number;
  connections: number;
  pingInterval: number;
  pingIntervalMs: number;
  timeout: number;
  retries: number;
  requestTimeout: number;
  idleTimeout: number;
  shield: false;
  telemetry: false;
  poweredBy: false;
  compression: { enabled: false };
  [key: string]: unknown;
}

export const config: {
  readonly isFastest: boolean;
  fastest(): VoidFastestConfigOptions;
  fastest(enabled: boolean): typeof config;
  fastest<T extends { enableFastest(): T }>(instance: T): T;
  fastest(overrides: Record<string, unknown>): VoidFastestConfigOptions;
};

export interface ServerOptions {
  preset?: H2PresetName;
  fastest?: boolean;
  telemetry?: boolean;
  service?: (ctx: H2Context) => unknown;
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
  raw: tls.Server | net.Server;
  sessions: Set<VoidServerSession>;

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
  service(handler: (ctx: H2Context) => unknown): this;
  enableFastest(): this;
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
export function createService(handler: (ctx: H2Context) => unknown, options?: ServerOptions): VoidH2Server;

export interface ClientOptions {
  preset?: H2PresetName;
  fastest?: boolean;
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
  prepared?: VoidHpackTemplate;
  priority?: { weight?: number; parent?: number; exclusive?: boolean };
  onEarlyHints?: (headers: IncomingHttpHeaders) => void;
  onPush?: (stream: VoidH2Stream, headers: IncomingHttpHeaders) => void;
}

export interface ClientResponse {
  status: number;
  ok: boolean;
  headers: IncomingHttpHeaders;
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
  enableFastest(): this;
  warmup(count?: number): Promise<void>;
  ping(): Promise<number>;
  openStream(options?: Omit<ClientRequestOptions, 'body' | 'timeout' | 'retries'>): VoidH2Stream;
  prepare(spec?: VoidHpackPrepareSpec): VoidHpackTemplate;
  sendPrepared(prepared: VoidHpackTemplate, options?: Omit<ClientRequestOptions, 'prepared'>): Promise<ClientResponse>;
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
    indexed?: boolean;
  }): Buffer;
  prepare(spec?: VoidHpackPrepareSpec): VoidHpackTemplate;
  prepareResponse(spec?: VoidHpackPrepareResponseSpec): VoidHpackResponseTemplate;
}>;

export class VoidWire extends EventEmitter {
  socket: import('node:tls').TLSSocket | null;
  constructor(options: {
    host: string;
    port?: number;
    servername?: string;
    fastest?: boolean;
    preset?: H2PresetName;
    cipherProfile?: VoidCipherProfileName;
    ciphers?: string | string[];
    rejectUnauthorized?: boolean;
    noDelay?: boolean;
    keepAliveMs?: number;
    pingIntervalMs?: number;
    reconnectDelayMs?: number;
    settingsPairs?: Array<[number, number]>;
  });
  enableFastest(): this;
  connect(): Promise<void>;
  prepare(spec?: VoidHpackPrepareSpec): VoidHpackTemplate;
  compile(spec: VoidHpackPrepareSpec | VoidHpackTemplate): VoidWireBatch;
  fire(compiled: VoidWireBatch | VoidHpackTemplate): { minSid: number; maxSid: number } | null;
  send(spec: VoidHpackPrepareSpec | VoidHpackTemplate): Promise<{
    sid: number;
    status: number;
    headers: IncomingHttpHeaders;
    ok: boolean;
    body: Buffer;
    text(): string;
    json<T = unknown>(): T;
  }>;
  request(spec: VoidHpackPrepareSpec | VoidHpackTemplate): { minSid: number; maxSid: number } | null;
  close(): void;
}

export class VoidWirePool {
  wires: VoidWire[];
  constructor(options: ConstructorParameters<typeof VoidWire>[0] & { connections?: number });
  enableFastest(): this;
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
