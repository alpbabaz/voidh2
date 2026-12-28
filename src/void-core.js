import http2 from 'node:http2';
import { VoidH2Error } from './void-errors.js';
/* voidsociety core :: a. */

const { constants } = http2;

const UINT32_MAX = 0xffffffff;
const MIN_FRAME_SIZE = constants.MIN_MAX_FRAME_SIZE ?? 16384;
const MAX_FRAME_SIZE = constants.MAX_MAX_FRAME_SIZE ?? 16777215;
const MAX_WINDOW_SIZE = constants.MAX_INITIAL_WINDOW_SIZE ?? 2147483647;

/**
 * Re-exported Node.js HTTP/2 constants (RFC 9113, HPACK, nghttp2, standard headers).
 */
export const H2Constants = constants;
export const VoidConstants = Object.freeze({
  ...constants,
  VOID_CODE_OK: constants.NGHTTP2_NO_ERROR,
  VOID_CODE_PROTOCOL_ERROR: constants.NGHTTP2_PROTOCOL_ERROR,
  VOID_CODE_INTERNAL_ERROR: constants.NGHTTP2_INTERNAL_ERROR,
  VOID_CODE_FLOW_CONTROL: constants.NGHTTP2_FLOW_CONTROL_ERROR,
  VOID_CODE_TIMEOUT: constants.NGHTTP2_SETTINGS_TIMEOUT,
  VOID_CODE_STREAM_CLOSED: constants.NGHTTP2_STREAM_CLOSED,
  VOID_CODE_FRAME_SIZE: constants.NGHTTP2_FRAME_SIZE_ERROR,
  VOID_CODE_REFUSED: constants.NGHTTP2_REFUSED_STREAM,
  VOID_CODE_CANCEL: constants.NGHTTP2_CANCEL,
  VOID_CODE_COMPRESSION: constants.NGHTTP2_COMPRESSION_ERROR,
  VOID_CODE_ENHANCE_CALM: constants.NGHTTP2_ENHANCE_YOUR_CALM,
  VOID_CODE_INADEQUATE_SECURITY: constants.NGHTTP2_INADEQUATE_SECURITY
});

/**
 * Padding strategies supported by voidh2 HTTP/2 sessions.
 */
export const PaddingStrategy = Object.freeze({
  NONE: constants.PADDING_STRATEGY_NONE,
  ALIGNED: constants.PADDING_STRATEGY_ALIGNED,
  MAX: constants.PADDING_STRATEGY_MAX,
  CALLBACK: constants.PADDING_STRATEGY_CALLBACK
});
export const VoidPaddingStrategy = PaddingStrategy;

const PRESET_STANDARD = Object.freeze({
  settings: Object.freeze({
    headerTableSize: 4096,
    enablePush: false,
    initialWindowSize: 65535,
    maxFrameSize: 16384,
    maxConcurrentStreams: 1000,
    maxHeaderListSize: 65535,
    enableConnectProtocol: false
  }),
  session: Object.freeze({
    maxDeflateDynamicTableSize: 4096,
    maxSessionMemory: 10,
    paddingStrategy: constants.PADDING_STRATEGY_NONE,
    maxSessionInvalidFrames: 1000,
    maxSessionRejectedStreams: 100
  })
});

const PRESET_HYPER = Object.freeze({
  settings: Object.freeze({
    headerTableSize: 32768,
    enablePush: false,
    initialWindowSize: 2 * 1024 * 1024,
    maxFrameSize: 65536,
    maxConcurrentStreams: 2048,
    maxHeaderListSize: 131072,
    enableConnectProtocol: false
  }),
  session: Object.freeze({
    maxDeflateDynamicTableSize: 32768,
    maxSessionMemory: 64,
    maxReservedRemoteStreams: 200,
    paddingStrategy: constants.PADDING_STRATEGY_NONE,
    maxSessionInvalidFrames: 1000,
    maxSessionRejectedStreams: 200
  })
});

const PRESET_ZERO_LATENCY = Object.freeze({
  settings: Object.freeze({
    headerTableSize: 8192,
    enablePush: false,
    initialWindowSize: 262144,
    maxFrameSize: 16384,
    maxConcurrentStreams: 512,
    maxHeaderListSize: 65535,
    enableConnectProtocol: false
  }),
  session: Object.freeze({
    maxDeflateDynamicTableSize: 8192,
    maxSessionMemory: 24,
    paddingStrategy: constants.PADDING_STRATEGY_NONE,
    maxSessionInvalidFrames: 500,
    maxSessionRejectedStreams: 100
  })
});

const PRESET_FORTRESS = Object.freeze({
  settings: Object.freeze({
    headerTableSize: 4096,
    enablePush: false,
    initialWindowSize: 65535,
    maxFrameSize: 16384,
    maxConcurrentStreams: 100,
    maxHeaderListSize: 16384,
    enableConnectProtocol: false
  }),
  session: Object.freeze({
    maxDeflateDynamicTableSize: 4096,
    maxSessionMemory: 10,
    maxReservedRemoteStreams: 20,
    maxSendHeaderBlockLength: 16384,
    paddingStrategy: constants.PADDING_STRATEGY_ALIGNED,
    maxSessionInvalidFrames: 100,
    maxSessionRejectedStreams: 50,
    strictFieldWhitespaceValidation: true
  })
});

const PRESET_STREAM = Object.freeze({
  settings: Object.freeze({
    headerTableSize: 16384,
    enablePush: false,
    initialWindowSize: 4 * 1024 * 1024,
    maxFrameSize: 131072,
    maxConcurrentStreams: 512,
    maxHeaderListSize: 65535,
    enableConnectProtocol: true
  }),
  session: Object.freeze({
    maxDeflateDynamicTableSize: 16384,
    maxSessionMemory: 64,
    paddingStrategy: constants.PADDING_STRATEGY_NONE,
    maxSessionInvalidFrames: 1000,
    maxSessionRejectedStreams: 100
  })
});

/**
 * voidsociety curated HTTP/2 configuration profiles.
 */
export const VoidPresets = Object.freeze({
  default: PRESET_STANDARD,
  fast: PRESET_HYPER,
  lowlatency: PRESET_ZERO_LATENCY,
  strict: PRESET_FORTRESS,
  stream: PRESET_STREAM,
  // Legacy / compatibility aliases
  voidStandard: PRESET_STANDARD,
  voidHyper: PRESET_HYPER,
  voidZeroLatency: PRESET_ZERO_LATENCY,
  voidFortress: PRESET_FORTRESS,
  voidStream: PRESET_STREAM,
  standard: PRESET_STANDARD,
  highThroughput: PRESET_HYPER,
  lowLatency: PRESET_ZERO_LATENCY,
  hardened: PRESET_FORTRESS,
  streaming: PRESET_STREAM
});

export const H2Presets = VoidPresets;

function assertIntRange(name, value, min, max) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new VoidH2Error(
      `Invalid HTTP/2 setting "${name}": expected integer between ${min} and ${max}, received ${String(value)}`,
      {
        code: 'INVALID_H2_SETTING',
        http2Code: constants.NGHTTP2_PROTOCOL_ERROR,
        details: { setting: name, value, min, max }
      }
    );
  }
}

function assertBoolean(name, value) {
  if (typeof value !== 'boolean') {
    throw new VoidH2Error(
      `Invalid HTTP/2 setting "${name}": expected boolean, received ${typeof value}`,
      {
        code: 'INVALID_H2_SETTING',
        http2Code: constants.NGHTTP2_PROTOCOL_ERROR,
        details: { setting: name, value }
      }
    );
  }
}

/**
 * Validates an HTTP/2 SETTINGS object against RFC 9113 and Node.js nghttp2 bounds.
 * Throws a VoidH2Error if any setting is out of range or has an invalid type.
 *
 * @param {import('../types/index.js').H2Settings} [settings={}]
 * @returns {import('../types/index.js').H2Settings} Validated shallow copy of settings.
 */
export function validateSettings(settings = {}) {
  if (settings === null || typeof settings !== 'object' || Array.isArray(settings)) {
    throw new VoidH2Error('HTTP/2 settings must be a plain object', {
      code: 'INVALID_H2_SETTING',
      http2Code: constants.NGHTTP2_PROTOCOL_ERROR
    });
  }

  const out = {};

  if (settings.headerTableSize !== undefined) {
    assertIntRange('headerTableSize', settings.headerTableSize, 0, UINT32_MAX);
    out.headerTableSize = settings.headerTableSize;
  }
  if (settings.enablePush !== undefined) {
    assertBoolean('enablePush', settings.enablePush);
    out.enablePush = settings.enablePush;
  }
  if (settings.initialWindowSize !== undefined) {
    assertIntRange('initialWindowSize', settings.initialWindowSize, 0, MAX_WINDOW_SIZE);
    out.initialWindowSize = settings.initialWindowSize;
  }
  if (settings.maxFrameSize !== undefined) {
    assertIntRange('maxFrameSize', settings.maxFrameSize, MIN_FRAME_SIZE, MAX_FRAME_SIZE);
    out.maxFrameSize = settings.maxFrameSize;
  }
  if (settings.maxConcurrentStreams !== undefined) {
    assertIntRange('maxConcurrentStreams', settings.maxConcurrentStreams, 0, UINT32_MAX);
    out.maxConcurrentStreams = settings.maxConcurrentStreams;
  }
  if (settings.maxHeaderListSize !== undefined) {
    assertIntRange('maxHeaderListSize', settings.maxHeaderListSize, 0, UINT32_MAX);
    out.maxHeaderListSize = settings.maxHeaderListSize;
  }
  if (settings.maxHeaderSize !== undefined) {
    assertIntRange('maxHeaderSize', settings.maxHeaderSize, 0, UINT32_MAX);
    out.maxHeaderSize = settings.maxHeaderSize;
    if (out.maxHeaderListSize === undefined) {
      out.maxHeaderListSize = settings.maxHeaderSize;
    }
  }
  if (settings.enableConnectProtocol !== undefined) {
    assertBoolean('enableConnectProtocol', settings.enableConnectProtocol);
    out.enableConnectProtocol = settings.enableConnectProtocol;
  }

  return out;
}

/**
 * Validates Node.js HTTP/2 session tuning options.
 *
 * @param {import('../types/index.js').H2SessionOptions} [sessionOptions={}]
 * @returns {import('../types/index.js').H2SessionOptions}
 */
export function validateSessionOptions(sessionOptions = {}) {
  if (sessionOptions === null || typeof sessionOptions !== 'object' || Array.isArray(sessionOptions)) {
    throw new VoidH2Error('HTTP/2 session options must be a plain object', {
      code: 'INVALID_H2_SESSION_OPTION',
      http2Code: constants.NGHTTP2_PROTOCOL_ERROR
    });
  }

  const out = {};
  const intFields = [
    ['maxDeflateDynamicTableSize', 0, UINT32_MAX],
    ['maxSessionMemory', 1, 4096],
    ['maxReservedRemoteStreams', 0, UINT32_MAX],
    ['maxSendHeaderBlockLength', 0, UINT32_MAX],
    ['peerMaxConcurrentStreams', 0, UINT32_MAX],
    ['maxSessionInvalidFrames', 0, UINT32_MAX],
    ['maxSessionRejectedStreams', 0, UINT32_MAX],
    ['unknownProtocolTimeout', 0, UINT32_MAX]
  ];

  for (const [key, min, max] of intFields) {
    if (sessionOptions[key] !== undefined) {
      assertIntRange(key, sessionOptions[key], min, max);
      out[key] = sessionOptions[key];
    }
  }

  if (sessionOptions.paddingStrategy !== undefined) {
    const validStrategies = new Set([
      constants.PADDING_STRATEGY_NONE,
      constants.PADDING_STRATEGY_ALIGNED,
      constants.PADDING_STRATEGY_MAX,
      constants.PADDING_STRATEGY_CALLBACK
    ]);
    if (!validStrategies.has(sessionOptions.paddingStrategy)) {
      throw new VoidH2Error(
        `Invalid paddingStrategy: ${String(sessionOptions.paddingStrategy)}`,
        { code: 'INVALID_H2_SESSION_OPTION' }
      );
    }
    out.paddingStrategy = sessionOptions.paddingStrategy;
  }

  if (sessionOptions.selectPadding !== undefined) {
    if (typeof sessionOptions.selectPadding !== 'function') {
      throw new VoidH2Error('selectPadding must be a function', {
        code: 'INVALID_H2_SESSION_OPTION'
      });
    }
    out.selectPadding = sessionOptions.selectPadding;
  }

  if (sessionOptions.strictFieldWhitespaceValidation !== undefined) {
    assertBoolean('strictFieldWhitespaceValidation', sessionOptions.strictFieldWhitespaceValidation);
    out.strictFieldWhitespaceValidation = sessionOptions.strictFieldWhitespaceValidation;
  }

  return out;
}

/**
 * Resolves a preset name (or custom config) and merges overrides cleanly.
 *
 * @param {'standard'|'highThroughput'|'lowLatency'|'hardened'|'streaming'} [preset='standard']
 * @param {import('../types/index.js').H2Settings} [settingsOverrides={}]
 * @param {import('../types/index.js').H2SessionOptions} [sessionOverrides={}]
 * @returns {{ settings: import('../types/index.js').H2Settings, session: import('../types/index.js').H2SessionOptions }}
 */
export function resolveH2Config(preset = 'standard', settingsOverrides = {}, sessionOverrides = {}) {
  const base = H2Presets[preset];
  if (!base) {
    throw new VoidH2Error(
      `Unknown HTTP/2 preset "${String(preset)}". Available presets: ${Object.keys(H2Presets).join(', ')}`,
      { code: 'UNKNOWN_H2_PRESET' }
    );
  }

  const settings = validateSettings({ ...base.settings, ...settingsOverrides });
  const session = validateSessionOptions({ ...base.session, ...sessionOverrides });
  return { settings, session };
}

/**
 * Merges multiple HTTP/2 settings objects and validates the result.
 * @param {...import('../types/index.js').H2Settings} layers
 */
export function mergeSettings(...layers) {
  const merged = Object.assign({}, ...layers.filter(Boolean));
  return validateSettings(merged);
}

/**
 * Returns Node.js default HTTP/2 settings as a standard object.
 */
export function getDefaultSettings() {
  return { ...http2.getDefaultSettings() };
}

/**
 * Packs an HTTP/2 settings object into a binary Buffer for `HTTP2-Settings` header (h2c upgrade).
 * @param {import('../types/index.js').H2Settings} settings
 * @returns {Buffer}
 */
export function packSettings(settings) {
  return http2.getPackedSettings(validateSettings(settings));
}

/**
 * Unpacks a binary `HTTP2-Settings` Buffer back into a settings object.
 * @param {Buffer} buffer
 * @returns {import('../types/index.js').H2Settings}
 */
export function unpackSettings(buffer) {
  if (!Buffer.isBuffer(buffer)) {
    throw new VoidH2Error('unpackSettings requires a Buffer', { code: 'INVALID_ARGUMENT' });
  }
  return { ...http2.getUnpackedSettings(buffer) };
}

/**
 * Returns human-readable descriptions of all RFC 9113 HTTP/2 settings and their current values.
 * @param {import('../types/index.js').H2Settings} [settings]
 */
export function describeSettings(settings = getDefaultSettings()) {
  const s = validateSettings(settings);
  return {
    headerTableSize: {
      value: s.headerTableSize ?? 4096,
      id: constants.NGHTTP2_SETTINGS_HEADER_TABLE_SIZE,
      description: 'Max size of the HPACK header compression dynamic table in octets.'
    },
    enablePush: {
      value: s.enablePush ?? true,
      id: constants.NGHTTP2_SETTINGS_ENABLE_PUSH,
      description: 'Whether HTTP/2 Server Push is permitted.'
    },
    initialWindowSize: {
      value: s.initialWindowSize ?? 65535,
      id: constants.NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE,
      description: 'Initial stream-level flow-control window size in octets.'
    },
    maxFrameSize: {
      value: s.maxFrameSize ?? 16384,
      id: constants.NGHTTP2_SETTINGS_MAX_FRAME_SIZE,
      description: 'Maximum payload size of a single HTTP/2 frame in octets (16384..16777215).'
    },
    maxConcurrentStreams: {
      value: s.maxConcurrentStreams ?? UINT32_MAX,
      id: constants.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS,
      description: 'Maximum number of concurrent streams permitted on a single session.'
    },
    maxHeaderListSize: {
      value: s.maxHeaderListSize ?? 65535,
      id: constants.NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,
      description: 'Maximum uncompressed size of a header list in octets.'
    },
    enableConnectProtocol: {
      value: s.enableConnectProtocol ?? false,
      id: constants.NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL,
      description: 'Enables RFC 8441 Extended CONNECT protocol (e.g., WebSockets over HTTP/2).'
    }
  };
}

/**
 * Unified voidsociety settings & configuration toolkit.
 */
export const VoidSettings = Object.freeze({
  Presets: VoidPresets,
  Padding: VoidPaddingStrategy,
  Constants: VoidConstants,
  validate: validateSettings,
  validateSession: validateSessionOptions,
  resolve: resolveH2Config,
  merge: mergeSettings,
  defaults: getDefaultSettings,
  pack: packSettings,
  unpack: unpackSettings,
  describe: describeSettings
});
