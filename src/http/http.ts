import { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';
import { ApiError } from '../errors';
import { logger } from '../logger';

const MAX_BODY_BYTES = 8 * 1024;

/** Headers required by RFC 6749 section 5.1 for responses that carry credentials. */
const BASE_HEADERS = {
  'Content-Type': 'application/json',
  'Cache-Control': 'no-store',
  Pragma: 'no-cache',
};

export function jsonResponse(statusCode: number, body: unknown): APIGatewayProxyStructuredResultV2 {
  return { statusCode, headers: BASE_HEADERS, body: JSON.stringify(body) };
}

/**
 * Parses a JSON object or an `application/x-www-form-urlencoded` body.
 * RFC 8628 clients send form encoding, so both are accepted.
 */
export function parseBody(event: Pick<APIGatewayProxyEventV2, 'body' | 'isBase64Encoded' | 'headers'>): Record<string, unknown> {
  if (!event.body) {
    return {};
  }
  const raw = event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body;
  if (Buffer.byteLength(raw, 'utf8') > MAX_BODY_BYTES) {
    throw ApiError.invalidRequest('Request body is too large');
  }

  const contentType = (event.headers?.['content-type'] ?? '').toLowerCase();
  if (contentType.includes('application/x-www-form-urlencoded')) {
    return Object.fromEntries(new URLSearchParams(raw));
  }

  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('not an object');
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw ApiError.invalidRequest('Request body must be a JSON object or form-encoded');
  }
}

/** Reads a string field. Returns undefined when absent or empty. */
export function optionalString(
  body: Record<string, unknown>,
  name: string,
  options: { maxLength: number; pattern?: RegExp },
): string | undefined {
  const value = body[name];
  if (value === undefined || value === null || value === '') {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw ApiError.invalidRequest(`${name} must be a string`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (trimmed.length > options.maxLength) {
    throw ApiError.invalidRequest(`${name} must be at most ${options.maxLength} characters`);
  }
  if (options.pattern && !options.pattern.test(trimmed)) {
    throw ApiError.invalidRequest(`${name} has an invalid format`);
  }
  return trimmed;
}

export function requiredString(
  body: Record<string, unknown>,
  name: string,
  options: { maxLength: number; pattern?: RegExp },
): string {
  const value = optionalString(body, name, options);
  if (value === undefined) {
    throw ApiError.invalidRequest(`${name} is required`);
  }
  return value;
}

/** Removes control characters so names are safe to log and display. */
export function sanitizeDisplayName(value: string | undefined): string | undefined {
  // eslint-disable-next-line no-control-regex
  const cleaned = value?.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return cleaned ? cleaned : undefined;
}

/** Runs a handler body and converts thrown errors into RFC 6749 error responses. */
export async function respond(
  action: () => Promise<{ statusCode: number; body: unknown }>,
): Promise<APIGatewayProxyStructuredResultV2> {
  try {
    const { statusCode, body } = await action();
    return jsonResponse(statusCode, body);
  } catch (error) {
    if (error instanceof ApiError) {
      // Pending and slow_down are normal polling results, not failures.
      const level = error.code === 'authorization_pending' || error.code === 'slow_down' ? 'info' : 'warn';
      logger[level]('Request rejected', { code: error.code, statusCode: error.statusCode });
      return jsonResponse(error.statusCode, { error: error.code, error_description: error.description });
    }
    logger.error('Unhandled error', { errorMessage: (error as Error).message });
    return jsonResponse(500, { error: 'server_error', error_description: 'Unexpected error' });
  }
}
