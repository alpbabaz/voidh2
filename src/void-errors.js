import http2 from 'node:http2';

const { constants } = http2;

/**
 * Mapping of common HTTP/2 nghttp2 error codes to human-readable names.
 * @type {Readonly<Record<number, string>>}
 */
export const H2_ERROR_NAMES = Object.freeze({
  [constants.NGHTTP2_NO_ERROR]: 'NGHTTP2_NO_ERROR',
  [constants.NGHTTP2_PROTOCOL_ERROR]: 'NGHTTP2_PROTOCOL_ERROR',
  [constants.NGHTTP2_INTERNAL_ERROR]: 'NGHTTP2_INTERNAL_ERROR',
  [constants.NGHTTP2_FLOW_CONTROL_ERROR]: 'NGHTTP2_FLOW_CONTROL_ERROR',
  [constants.NGHTTP2_SETTINGS_TIMEOUT]: 'NGHTTP2_SETTINGS_TIMEOUT',
  [constants.NGHTTP2_STREAM_CLOSED]: 'NGHTTP2_STREAM_CLOSED',
  [constants.NGHTTP2_FRAME_SIZE_ERROR]: 'NGHTTP2_FRAME_SIZE_ERROR',
  [constants.NGHTTP2_REFUSED_STREAM]: 'NGHTTP2_REFUSED_STREAM',
  [constants.NGHTTP2_CANCEL]: 'NGHTTP2_CANCEL',
  [constants.NGHTTP2_COMPRESSION_ERROR]: 'NGHTTP2_COMPRESSION_ERROR',
  [constants.NGHTTP2_CONNECT_ERROR]: 'NGHTTP2_CONNECT_ERROR',
  [constants.NGHTTP2_ENHANCE_YOUR_CALM]: 'NGHTTP2_ENHANCE_YOUR_CALM',
  [constants.NGHTTP2_INADEQUATE_SECURITY]: 'NGHTTP2_INADEQUATE_SECURITY',
  [constants.NGHTTP2_HTTP_1_1_REQUIRED]: 'NGHTTP2_HTTP_1_1_REQUIRED'
});

export const VOID_ERROR_NAMES = H2_ERROR_NAMES;

/**
 * Base error class for all voidh2 operational, protocol, and configuration errors.
 */
export class VoidH2Error extends Error {
  /**
   * @param {string} message - Human-readable error description.
   * @param {object} [options]
   * @param {string} [options.code='VOIDH2_ERROR'] - Machine-readable error code.
   * @param {number} [options.http2Code] - RFC 9113 / nghttp2 numeric error code.
   * @param {number} [options.statusCode] - Associated HTTP status code if applicable.
   * @param {unknown} [options.details] - Extra diagnostic metadata.
   * @param {Error} [options.cause] - Underlying error cause.
   */
  constructor(message, options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined);
    this.name = 'VoidH2Error';
    this.code = options.code ?? 'VOIDH2_ERROR';
    this.http2Code = options.http2Code ?? constants.NGHTTP2_INTERNAL_ERROR;
    this.http2ErrorName = H2_ERROR_NAMES[this.http2Code] ?? 'UNKNOWN_H2_ERROR';
    this.statusCode = options.statusCode;
    this.details = options.details;
  }
}

/**
 * HTTP-level error thrown inside route handlers or middleware to return structured responses.
 */
export class HttpError extends VoidH2Error {
  /**
   * @param {number} statusCode - HTTP status code (4xx/5xx).
   * @param {string} [message] - Error message.
   * @param {object} [options]
   * @param {string} [options.code] - Machine-readable error code.
   * @param {unknown} [options.details] - Additional details to include in JSON error payloads.
   * @param {boolean} [options.expose] - Whether to expose the message to clients (defaults true for 4xx).
   * @param {Error} [options.cause] - Underlying cause.
   */
  constructor(statusCode, message, options = {}) {
    const status = Number.isInteger(statusCode) ? statusCode : 500;
    const defaultMessage = STATUS_MESSAGES[status] ?? 'HTTP Error';
    super(message ?? defaultMessage, {
      code: options.code ?? `HTTP_${status}`,
      http2Code: options.http2Code ?? constants.NGHTTP2_NO_ERROR,
      statusCode: status,
      details: options.details,
      cause: options.cause
    });
    this.name = 'HttpError';
    this.expose = options.expose ?? (status >= 400 && status < 500);
  }

  static badRequest(message = 'Bad Request', details) {
    return new HttpError(400, message, { code: 'BAD_REQUEST', details });
  }

  static unauthorized(message = 'Unauthorized', details) {
    return new HttpError(401, message, { code: 'UNAUTHORIZED', details });
  }

  static forbidden(message = 'Forbidden', details) {
    return new HttpError(403, message, { code: 'FORBIDDEN', details });
  }

  static notFound(message = 'Not Found', details) {
    return new HttpError(404, message, { code: 'NOT_FOUND', details });
  }

  static methodNotAllowed(message = 'Method Not Allowed', details) {
    return new HttpError(405, message, { code: 'METHOD_NOT_ALLOWED', details });
  }

  static timeout(message = 'Request Timeout', details) {
    return new HttpError(408, message, { code: 'REQUEST_TIMEOUT', details });
  }

  static payloadTooLarge(message = 'Payload Too Large', details) {
    return new HttpError(413, message, { code: 'PAYLOAD_TOO_LARGE', details });
  }

  static tooManyRequests(message = 'Too Many Requests', details) {
    return new HttpError(429, message, { code: 'TOO_MANY_REQUESTS', details });
  }

  static internal(message = 'Internal Server Error', details) {
    return new HttpError(500, message, { code: 'INTERNAL_SERVER_ERROR', details, expose: false });
  }

  static badGateway(message = 'Bad Gateway', details) {
    return new HttpError(502, message, { code: 'BAD_GATEWAY', details, expose: false });
  }

  static serviceUnavailable(message = 'Service Unavailable', details) {
    return new HttpError(503, message, { code: 'SERVICE_UNAVAILABLE', details });
  }
}

export const VoidHttpError = HttpError;

const STATUS_MESSAGES = Object.freeze({
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  408: 'Request Timeout',
  413: 'Payload Too Large',
  415: 'Unsupported Media Type',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
  504: 'Gateway Timeout'
});
