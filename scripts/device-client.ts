/**
 * Reference implementation of the device side of the flow, for testing a deployed stack.
 *
 *   API_URL=https://abc123.execute-api.us-east-1.amazonaws.com \
 *   DEVICE_CLIENT_ID=<DeviceClientId output> \
 *   npx ts-node scripts/device-client.ts [device-id] [device-name]
 *
 * It requests a code, prints what a real device would show, and polls as RFC 8628 section 3.5 requires.
 * Tokens are never printed.
 */

import { DEVICE_ENDPOINTS, DeviceEndpoint, EndpointUrls, allowedEndpointUrls, parseApiBaseUrl } from './api-url';

const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

interface DeviceCodeResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

interface TokenResponse {
  access_token: string;
  id_token: string;
  refresh_token: string;
  expires_in: number;
}

interface ErrorResponse {
  error: string;
  error_description?: string;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

interface DeviceRequest {
  /** A fixed endpoint, not a URL. The URL comes from the table built from the validated API base. */
  endpoint: DeviceEndpoint;
  fields: Record<string, string>;
}

/**
 * Posts to one of the two device endpoints. Only an endpoint name is accepted, and the URL is read from
 * the table built from the validated API base, so no value from the environment reaches fetch directly.
 */
async function post<T>(urls: EndpointUrls, request: DeviceRequest): Promise<{ status: number; body: T }> {
  const url = urls[request.endpoint];
  if (url === undefined) {
    throw new Error('Unknown device endpoint');
  }
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(request.fields),
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  });
  return { status: response.status, body: (await response.json()) as T };
}

async function main(): Promise<void> {
  const urls = allowedEndpointUrls(parseApiBaseUrl(process.env.API_URL));
  const endpointTable: EndpointUrls = urls;
  const clientId = process.env.DEVICE_CLIENT_ID;
  if (!clientId) {
    throw new Error('Set DEVICE_CLIENT_ID to the DeviceClientId stack output');
  }
  const [deviceId = 'demo-device-1', deviceName = 'Demo device'] = process.argv.slice(2);

  const issued = await post<DeviceCodeResponse | ErrorResponse>(endpointTable, {
    endpoint: DEVICE_ENDPOINTS.code,
    fields: { client_id: clientId, device_id: deviceId, device_name: deviceName },
  });
  if (issued.status !== 200) {
    throw new Error(`Device code request failed: ${JSON.stringify(issued.body)}`);
  }
  const code = issued.body as DeviceCodeResponse;

  console.log(`\nOpen ${code.verification_uri} and enter the code:  ${code.user_code}`);
  console.log(`Or encode this in a QR code: ${code.verification_uri_complete}`);
  console.log(`The code expires in ${code.expires_in} seconds.\n`);

  let intervalSeconds = code.interval;
  const deadline = Date.now() + code.expires_in * 1000;

  while (Date.now() < deadline) {
    await sleep(intervalSeconds * 1000);

    const result = await post<TokenResponse | ErrorResponse>(endpointTable, {
      endpoint: DEVICE_ENDPOINTS.token,
      fields: { grant_type: GRANT_TYPE, device_code: code.device_code, client_id: clientId },
    });

    if (result.status === 200) {
      const tokens = result.body as TokenResponse;
      console.log(`Signed in. Access token valid for ${tokens.expires_in} seconds. Refresh token received: ${Boolean(tokens.refresh_token)}.`);
      return;
    }

    const { error } = result.body as ErrorResponse;
    if (error === 'authorization_pending') {
      process.stdout.write('.');
    } else if (error === 'slow_down') {
      intervalSeconds += 5;
      process.stdout.write('s');
    } else {
      throw new Error(`\nStopped: ${JSON.stringify(result.body)}`);
    }
  }
  throw new Error('\nThe code expired before the user approved it.');
}

main().catch((error: Error) => {
  console.error(error.message);
  process.exitCode = 1;
});
