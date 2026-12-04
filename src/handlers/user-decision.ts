import { APIGatewayProxyEventV2WithJWTAuthorizer, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';
import { ApiError } from '../errors';
import { optionalString, parseBody, requiredString, respond, sanitizeDisplayName } from '../http/http';
import { AuthenticatedUser } from '../models';
import { DeviceAuthService } from '../services/device-auth.service';

/** RFC 7636 section 4.1. */
const CODE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;
const AUTHORIZATION_CODE_PATTERN = /^[A-Za-z0-9._~-]{1,512}$/;

/**
 * Reads `cognito:groups`. The HTTP API JWT authorizer passes an array claim as a string such as
 * `[group-a group-b]`. Arrays are accepted as well, for REST APIs and tests.
 */
export function parseGroupsClaim(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === 'string');
  }
  if (typeof value !== 'string') {
    return [];
  }
  return value
    .replace(/^\[|\]$/g, '')
    .split(/[\s,]+/)
    .map((group) => group.trim())
    .filter(Boolean);
}

/**
 * Reads the caller from the claims that the API Gateway JWT authorizer already verified.
 * The authorizer accepts access and ID tokens from the phone app client. Only access tokens are allowed here.
 */
export function userFromEvent(event: APIGatewayProxyEventV2WithJWTAuthorizer): AuthenticatedUser {
  const claims = event.requestContext?.authorizer?.jwt?.claims ?? {};
  const userId = claims['sub'];
  const username = claims['username'];
  if (claims['token_use'] !== 'access' || typeof userId !== 'string' || typeof username !== 'string') {
    throw ApiError.unauthorized('An access token from a signed-in user is required');
  }
  return { userId, username, groups: parseGroupsClaim(claims['cognito:groups']) };
}

/**
 * POST /device/authorize
 * Called by the signed-in user's app after the user checks the code shown on the device.
 * Native users send `user_code`. Federated users also send `authorization_code` and `code_verifier`.
 */
export const createAuthorizeHandler = (getService: () => DeviceAuthService) =>
  async (event: APIGatewayProxyEventV2WithJWTAuthorizer): Promise<APIGatewayProxyStructuredResultV2> =>
    respond(async () => {
      const user = userFromEvent(event);
      const body = parseBody(event);
      const userCode = requiredString(body, 'user_code', { maxLength: 32 });
      const deviceName = sanitizeDisplayName(optionalString(body, 'device_name', { maxLength: 64 }));
      const authorizationCode = optionalString(body, 'authorization_code', {
        maxLength: 512,
        pattern: AUTHORIZATION_CODE_PATTERN,
      });
      const codeVerifier = optionalString(body, 'code_verifier', { maxLength: 128, pattern: CODE_VERIFIER_PATTERN });

      await getService().approve({ userCode, user, deviceName, authorizationCode, codeVerifier });
      return { statusCode: 200, body: { status: 'approved' } };
    });

/** POST /device/deny. The user rejects the request. The device receives `access_denied`. */
export const createDenyHandler = (getService: () => DeviceAuthService) =>
  async (event: APIGatewayProxyEventV2WithJWTAuthorizer): Promise<APIGatewayProxyStructuredResultV2> =>
    respond(async () => {
      const user = userFromEvent(event);
      const body = parseBody(event);
      const userCode = requiredString(body, 'user_code', { maxLength: 32 });

      await getService().deny({ userCode, user });
      return { statusCode: 200, body: { status: 'denied' } };
    });
