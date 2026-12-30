import { H2Constants as constants, VoidConstants, sensitiveHeaders } from './void-constants.js';
import { decodeSettingsPayload, encodeSettingsPayload } from './void-h2.js';
import { VoidH2Error } from './void-errors.js';

const UINT32_MAX = 0xffffffff;
const MIN_FRAME_SIZE = constants.MIN_MAX_FRAME_SIZE ?? 16384;
const MAX_FRAME_SIZE = constants.MAX_MAX_FRAME_SIZE ?? 16777215;
const MAX_WINDOW_SIZE = constants.MAX_INITIAL_WINDOW_SIZE ?? 2147483647;

export const H2Constants = constants;
export { VoidConstants, sensitiveHeaders };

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

const PRESET_CHROME = Object.freeze({
  settings: Object.freeze({
    headerTableSize: 65536,
    enablePush: false,
    initialWindowSize: 6291456,
    maxHeaderListSize: 262144
  }),
  session: Object.freeze({
    maxDeflateDynamicTableSize: 65536,
    maxSessionMemory: 64,
    connectionWindowSize: 15728640,
    paddingStrategy: constants.PADDING_STRATEGY_NONE,
    maxSessionInvalidFrames: 1000,
    maxSessionRejectedStreams: 100
  })
});

const PRESET_FASTEST = Object.freeze({
  settings: Object.freeze({
    headerTableSize: 65536,
    enablePush: false,
    initialWindowSize: 8 * 1024 * 1024,
    maxFrameSize: 131072,
    maxConcurrentStreams: 4096,
    maxHeaderListSize: 262144,
    enableConnectProtocol: false
  }),
  session: Object.freeze({
    maxDeflateDynamicTableSize: 65536,
    maxSessionMemory: 128,
    maxReservedRemoteStreams: 512,
    connectionWindowSize: 32 * 1024 * 1024,
    paddingStrategy: constants.PADDING_STRATEGY_NONE,
    maxSessionInvalidFrames: 10000,
    maxSessionRejectedStreams: 1000
  })
});

export const VoidPresets = Object.freeze({
  default: PRESET_STANDARD,
  fast: PRESET_HYPER,
  fastest: PRESET_FASTEST,
  lowlatency: PRESET_ZERO_LATENCY,
  strict: PRESET_FORTRESS,
  stream: PRESET_STREAM,
  chrome: PRESET_CHROME,
  browser: PRESET_CHROME,

  voidStandard: PRESET_STANDARD,
  voidHyper: PRESET_HYPER,
  voidFastest: PRESET_FASTEST,
  voidZeroLatency: PRESET_ZERO_LATENCY,
  voidFortress: PRESET_FORTRESS,
  voidStream: PRESET_STREAM,
  voidBrowser: PRESET_CHROME,
  standard: PRESET_STANDARD,
  highThroughput: PRESET_HYPER,
  lowLatency: PRESET_ZERO_LATENCY,
  hardened: PRESET_FORTRESS,
  streaming: PRESET_STREAM
});

export const config = {
  _fastestDefault: false,
  get isFastest() {
    return this._fastestDefault;
  },
  fastest(targetOrOverrides) {
    if (typeof targetOrOverrides === 'boolean') {
      this._fastestDefault = targetOrOverrides;
      return this;
    }
    if (targetOrOverrides && typeof targetOrOverrides === 'object' && typeof targetOrOverrides.enableFastest === 'function') {
      return targetOrOverrides.enableFastest();
    }
    return {
      preset: 'fastest',
      fastest: true,
      cipherProfile: 'fastmode',
      loadBalance: 'leastLoaded',
      maxConnections: 1,
      connections: 1,
      pingInterval: 0,
      pingIntervalMs: 0,
      timeout: 0,
      retries: 0,
      requestTimeout: 0,
      idleTimeout: 0,
      shield: false,
      telemetry: false,
      poweredBy: false,
      compression: { enabled: false },
      ...(targetOrOverrides && typeof targetOrOverrides === 'object' ? targetOrOverrides : {})
    };
  }
};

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
    ['unknownProtocolTimeout', 0, UINT32_MAX],
    ['connectionWindowSize', 65535, MAX_WINDOW_SIZE]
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

export function mergeSettings(...layers) {
  const merged = Object.assign({}, ...layers.filter(Boolean));
  return validateSettings(merged);
}

export function getDefaultSettings() {
  return {
    headerTableSize: constants.DEFAULT_SETTINGS_HEADER_TABLE_SIZE,
    enablePush: true,
    initialWindowSize: constants.DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE,
    maxFrameSize: constants.DEFAULT_SETTINGS_MAX_FRAME_SIZE,
    maxConcurrentStreams: constants.DEFAULT_SETTINGS_MAX_CONCURRENT_STREAMS,
    maxHeaderListSize: constants.DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE,
    enableConnectProtocol: false
  };
}

export function packSettings(settings) {
  return encodeSettingsPayload(validateSettings(settings));
}

export function unpackSettings(buffer) {
  if (!Buffer.isBuffer(buffer)) {
    throw new VoidH2Error('unpackSettings requires a Buffer', { code: 'INVALID_ARGUMENT' });
  }
  if (buffer.length % 6 !== 0) {
    throw new VoidH2Error('Invalid packed HTTP/2 settings buffer length', {
      code: 'INVALID_H2_SETTING',
      http2Code: constants.NGHTTP2_FRAME_SIZE_ERROR
    });
  }
  return { ...getDefaultSettings(), ...decodeSettingsPayload(buffer) };
}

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

export const VoidSettings = Object.freeze({
  Presets: VoidPresets,
  Padding: VoidPaddingStrategy,
  Constants: VoidConstants,
  config,
  validate: validateSettings,
  validateSession: validateSessionOptions,
  resolve: resolveH2Config,
  merge: mergeSettings,
  defaults: getDefaultSettings,
  pack: packSettings,
  unpack: unpackSettings,
  describe: describeSettings
});
