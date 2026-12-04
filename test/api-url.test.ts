import { DEVICE_ENDPOINTS, allowedEndpointUrls, endpointUrl, parseApiBaseUrl } from '../scripts/api-url';

describe('parseApiBaseUrl', () => {
  it.each([
    ['an API Gateway URL', 'https://abc123.execute-api.eu-west-1.amazonaws.com', 'https://abc123.execute-api.eu-west-1.amazonaws.com'],
    ['a trailing slash', 'https://api.example.com/', 'https://api.example.com'],
    ['a stage path', 'https://api.example.com/prod/', 'https://api.example.com/prod'],
    ['sam local on localhost', 'http://localhost:3000', 'http://localhost:3000'],
    ['sam local on 127.0.0.1', 'http://127.0.0.1:3000', 'http://127.0.0.1:3000'],
  ])('accepts %s', (_name, raw, expected) => {
    const url = parseApiBaseUrl(raw);
    expect(`${url.origin}${url.pathname === '/' ? '' : url.pathname}`).toBe(expected);
  });

  it.each([
    ['a missing value', undefined, 'Set API_URL'],
    ['an empty value', '  ', 'Set API_URL'],
    ['a malformed value', 'not a url', 'not a valid URL'],
    ['plain http to a remote host', 'http://api.example.com', 'https'],
    ['the instance metadata service', 'http://169.254.169.254/latest', 'https'],
    ['a file URL', 'file:///etc/passwd', 'https'],
    ['credentials in the URL', 'https://user:pass@api.example.com', 'credentials'],
    ['a query string', 'https://api.example.com?x=1', 'query string'],
    ['a fragment', 'https://api.example.com#x', 'query string or fragment'],
  ])('rejects %s', (_name, raw, message) => {
    expect(() => parseApiBaseUrl(raw)).toThrow(message);
  });
});

describe('endpointUrl', () => {
  it('appends the fixed endpoint to the base, keeping a stage path', () => {
    const base = parseApiBaseUrl('https://api.example.com/prod');
    expect(endpointUrl(base, DEVICE_ENDPOINTS.code).href).toBe('https://api.example.com/prod/device/code');
    expect(endpointUrl(base, DEVICE_ENDPOINTS.token).href).toBe('https://api.example.com/prod/device/token');
  });

  it('stays on the configured origin', () => {
    const base = parseApiBaseUrl('https://abc123.execute-api.eu-west-1.amazonaws.com');
    expect(endpointUrl(base, DEVICE_ENDPOINTS.code).origin).toBe(base.origin);
  });
});

describe('allowedEndpointUrls', () => {
  it('contains exactly the two device endpoints', () => {
    const urls = allowedEndpointUrls(parseApiBaseUrl('https://api.example.com/prod'));
    expect(urls).toEqual({
      '/device/code': 'https://api.example.com/prod/device/code',
      '/device/token': 'https://api.example.com/prod/device/token',
    });
  });
});
