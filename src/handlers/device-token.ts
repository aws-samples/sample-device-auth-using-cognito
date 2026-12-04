import { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';
import { getDeviceAuthService } from '../container';
import { ApiError } from '../errors';
import { parseBody, requiredString, respond } from '../http/http';
import { DEVICE_GRANT_TYPE, TokenResponse } from '../models';
import { DeviceAuthService } from '../services/device-auth.service';

const CLIENT_ID_PATTERN = /^[A-Za-z0-9]{1,128}$/;

/**
 * POST /device/token
 * RFC 8628 section 3.4. Called by the device. No user authentication.
 * Returns 200 with tokens, or 400 with `authorization_pending`, `slow_down`,
 * `access_denied` or `expired_token`.
 */
export function createDeviceTokenHandler(getService: () => DeviceAuthService) {
  return async (event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> =>
    respond(async () => {
      const body = parseBody(event);

      const grantType = requiredString(body, 'grant_type', { maxLength: 100 });
      if (grantType !== DEVICE_GRANT_TYPE) {
        throw new ApiError(400, 'unsupported_grant_type', `grant_type must be ${DEVICE_GRANT_TYPE}`);
      }
      const deviceCode = requiredString(body, 'device_code', { maxLength: 128 });
      const clientId = requiredString(body, 'client_id', { maxLength: 128, pattern: CLIENT_ID_PATTERN });

      const tokens = await getService().pollToken({ clientId, deviceCode });
      const response: TokenResponse = {
        access_token: tokens.accessToken,
        id_token: tokens.idToken,
        refresh_token: tokens.refreshToken,
        token_type: 'Bearer',
        expires_in: tokens.expiresIn,
      };
      return { statusCode: 200, body: response };
    });
}

export const handler = createDeviceTokenHandler(getDeviceAuthService);
