import { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';
import { getDeviceAuthService } from '../container';
import { optionalString, parseBody, requiredString, respond, sanitizeDisplayName } from '../http/http';
import { DeviceAuthService } from '../services/device-auth.service';

const CLIENT_ID_PATTERN = /^[A-Za-z0-9]{1,128}$/;
const DEVICE_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

/**
 * POST /device/code
 * RFC 8628 section 3.1. Called by the device. No user authentication.
 */
export function createDeviceCodeHandler(getService: () => DeviceAuthService) {
  return async (event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> =>
    respond(async () => {
      const body = parseBody(event);
      const clientId = requiredString(body, 'client_id', { maxLength: 128, pattern: CLIENT_ID_PATTERN });
      const deviceId = optionalString(body, 'device_id', { maxLength: 128, pattern: DEVICE_ID_PATTERN });
      const deviceName = sanitizeDisplayName(optionalString(body, 'device_name', { maxLength: 64 }));

      const result = await getService().requestDeviceCode({ clientId, deviceId, deviceName });
      return { statusCode: 200, body: result };
    });
}

export const handler = createDeviceCodeHandler(getDeviceAuthService);
