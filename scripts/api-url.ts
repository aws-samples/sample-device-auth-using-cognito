/** The only endpoints the reference device calls. */
export const DEVICE_ENDPOINTS = {
  code: '/device/code',
  token: '/device/token',
} as const;

export type DeviceEndpoint = (typeof DEVICE_ENDPOINTS)[keyof typeof DEVICE_ENDPOINTS];

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Validates the API base URL from the environment. Accepts https, or http on localhost for
 * `sam local start-api`. Rejects credentials, query strings and fragments, so the value can only
 * name an API origin and an optional stage path.
 */
export function parseApiBaseUrl(raw: string | undefined): URL {
  if (!raw?.trim()) {
    throw new Error('Set API_URL to the ApiUrl stack output');
  }

  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error('API_URL is not a valid URL');
  }

  const isLocal = LOCAL_HOSTS.has(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal)) {
    throw new Error('API_URL must use https (http is allowed only for localhost)');
  }
  if (url.username || url.password) {
    throw new Error('API_URL must not contain credentials');
  }
  if (url.search || url.hash) {
    throw new Error('API_URL must not contain a query string or fragment');
  }

  url.pathname = url.pathname.replace(/\/+$/, '');
  return url;
}

/**
 * Builds the URL of one fixed device endpoint under the validated base, and checks that the result
 * stays on the same origin.
 */
export function endpointUrl(base: URL, endpoint: DeviceEndpoint): URL {
  const url = new URL(base.href);
  url.pathname = `${base.pathname}${endpoint}`;
  if (url.origin !== base.origin) {
    throw new Error('Endpoint URL left the configured API origin');
  }
  return url;
}

/** The complete set of URLs the device client may call, keyed by endpoint path. */
export type EndpointUrls = Readonly<Record<DeviceEndpoint, string>>;

export function allowedEndpointUrls(base: URL): EndpointUrls {
  return {
    [DEVICE_ENDPOINTS.code]: endpointUrl(base, DEVICE_ENDPOINTS.code).href,
    [DEVICE_ENDPOINTS.token]: endpointUrl(base, DEVICE_ENDPOINTS.token).href,
  };
}
