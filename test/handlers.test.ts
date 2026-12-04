import { APIGatewayProxyEventV2, APIGatewayProxyEventV2WithJWTAuthorizer, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';
import { ApiError } from '../src/errors';
import { createDeviceCodeHandler } from '../src/handlers/device-code';
import { createDeviceTokenHandler } from '../src/handlers/device-token';
import { createAuthorizeHandler, createDenyHandler, parseGroupsClaim } from '../src/handlers/user-decision';
import { parseBody } from '../src/http/http';
import { DEVICE_GRANT_TYPE } from '../src/models';
import { DeviceAuthService } from '../src/services/device-auth.service';

type Result = APIGatewayProxyStructuredResultV2;
const bodyOf = (result: Result) => JSON.parse(result.body as string);

const form = (fields: Record<string, string>) =>
  ({
    body: new URLSearchParams(fields).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  }) as unknown as APIGatewayProxyEventV2;

const json = (payload: unknown) =>
  ({ body: JSON.stringify(payload), headers: { 'content-type': 'application/json' } }) as unknown as APIGatewayProxyEventV2;

const authed = (payload: unknown, claims: Record<string, string> = { sub: 'sub-1', username: 'alice', token_use: 'access' }) =>
  ({
    ...json(payload),
    requestContext: { authorizer: { jwt: { claims } } },
  }) as unknown as APIGatewayProxyEventV2WithJWTAuthorizer;

function fakeService(overrides: Partial<Record<keyof DeviceAuthService, jest.Mock>> = {}) {
  const service = {
    requestDeviceCode: jest.fn(),
    pollToken: jest.fn(),
    approve: jest.fn().mockResolvedValue(undefined),
    deny: jest.fn().mockResolvedValue(undefined),
    ...overrides,
  };
  return { service, get: () => service as unknown as DeviceAuthService };
}

describe('parseBody', () => {
  it('parses JSON, form and base64 bodies', () => {
    expect(parseBody({ body: '{"a":"1"}', headers: {} } as APIGatewayProxyEventV2)).toEqual({ a: '1' });
    expect(parseBody(form({ a: '1', b: '2' }))).toEqual({ a: '1', b: '2' });
    expect(
      parseBody({ body: Buffer.from('{"a":"1"}').toString('base64'), isBase64Encoded: true, headers: {} } as APIGatewayProxyEventV2),
    ).toEqual({ a: '1' });
  });

  it('treats a missing body as empty', () => {
    expect(parseBody({ headers: {} } as APIGatewayProxyEventV2)).toEqual({});
  });

  it.each(['not json', '[1]', 'null', '"text"'])('rejects %s', (body) => {
    expect(() => parseBody({ body, headers: {} } as APIGatewayProxyEventV2)).toThrow(ApiError);
  });

  it('rejects oversized bodies', () => {
    const body = JSON.stringify({ a: 'x'.repeat(9000) });
    expect(() => parseBody({ body, headers: {} } as APIGatewayProxyEventV2)).toThrow('too large');
  });
});

describe('POST /device/code', () => {
  const response = { device_code: 'dc', user_code: 'ABCD-2345', verification_uri: 'u', verification_uri_complete: 'uc', expires_in: 300, interval: 5 };

  it('passes validated input to the service and disables caching', async () => {
    const { service, get } = fakeService({ requestDeviceCode: jest.fn().mockResolvedValue(response) });

    const result = (await createDeviceCodeHandler(get)(
      form({ client_id: 'abc123', device_id: 'vin-1', device_name: 'Living\u0000 room' }),
    )) as Result;

    expect(result.statusCode).toBe(200);
    expect(bodyOf(result)).toEqual(response);
    expect(result.headers).toMatchObject({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    expect(service.requestDeviceCode).toHaveBeenCalledWith({ clientId: 'abc123', deviceId: 'vin-1', deviceName: 'Living room' });
  });

  it.each([
    ['missing client_id', {}],
    ['client_id with bad characters', { client_id: 'a b' }],
    ['device_id with bad characters', { client_id: 'abc', device_id: 'a/b' }],
    ['non-string device_name', { client_id: 'abc', device_name: 5 }],
    ['oversized device_name', { client_id: 'abc', device_name: 'x'.repeat(65) }],
  ])('returns invalid_request for %s', async (_name, payload) => {
    const { service, get } = fakeService();
    const result = (await createDeviceCodeHandler(get)(json(payload))) as Result;

    expect(result.statusCode).toBe(400);
    expect(bodyOf(result).error).toBe('invalid_request');
    expect(service.requestDeviceCode).not.toHaveBeenCalled();
  });
});

describe('POST /device/token', () => {
  it('returns an RFC 6749 token response', async () => {
    const { service, get } = fakeService({
      pollToken: jest.fn().mockResolvedValue({ accessToken: 'a', idToken: 'i', refreshToken: 'r', expiresIn: 3600 }),
    });

    const result = (await createDeviceTokenHandler(get)(
      form({ grant_type: DEVICE_GRANT_TYPE, device_code: 'dc'.repeat(10), client_id: 'abc' }),
    )) as Result;

    expect(result.statusCode).toBe(200);
    expect(bodyOf(result)).toEqual({ access_token: 'a', id_token: 'i', refresh_token: 'r', token_type: 'Bearer', expires_in: 3600 });
    expect(service.pollToken).toHaveBeenCalledWith({ clientId: 'abc', deviceCode: 'dc'.repeat(10) });
  });

  it.each(['authorization_pending', 'slow_down', 'access_denied', 'expired_token'] as const)(
    'maps %s to HTTP 400 with an RFC error body',
    async (code) => {
      const { get } = fakeService({ pollToken: jest.fn().mockRejectedValue(new ApiError(400, code, 'text')) });

      const result = (await createDeviceTokenHandler(get)(
        form({ grant_type: DEVICE_GRANT_TYPE, device_code: 'x', client_id: 'abc' }),
      )) as Result;

      expect(result.statusCode).toBe(400);
      expect(bodyOf(result)).toEqual({ error: code, error_description: 'text' });
    },
  );

  it('rejects another grant type', async () => {
    const { service, get } = fakeService();
    const result = (await createDeviceTokenHandler(get)(
      form({ grant_type: 'password', device_code: 'x', client_id: 'abc' }),
    )) as Result;

    expect(result.statusCode).toBe(400);
    expect(bodyOf(result).error).toBe('unsupported_grant_type');
    expect(service.pollToken).not.toHaveBeenCalled();
  });

  it('requires device_code and client_id', async () => {
    const { get } = fakeService();
    const handler = createDeviceTokenHandler(get);
    expect(bodyOf((await handler(form({ grant_type: DEVICE_GRANT_TYPE, client_id: 'abc' }))) as Result).error).toBe('invalid_request');
    expect(bodyOf((await handler(form({ grant_type: DEVICE_GRANT_TYPE, device_code: 'x' }))) as Result).error).toBe('invalid_request');
  });

  it('hides the cause of unexpected errors', async () => {
    const { get } = fakeService({ pollToken: jest.fn().mockRejectedValue(new Error('secret table name leaked')) });
    const result = (await createDeviceTokenHandler(get)(
      form({ grant_type: DEVICE_GRANT_TYPE, device_code: 'x', client_id: 'abc' }),
    )) as Result;

    expect(result.statusCode).toBe(500);
    expect(result.body).not.toContain('secret table name');
    expect(bodyOf(result).error).toBe('server_error');
  });
});

describe('POST /device/authorize and /device/deny', () => {
  it('approves with the identity from the verified claims', async () => {
    const { service, get } = fakeService();

    const result = (await createAuthorizeHandler(get)(authed({ user_code: 'ABCD-2345', device_name: 'TV' }))) as Result;

    expect(result.statusCode).toBe(200);
    expect(bodyOf(result)).toEqual({ status: 'approved' });
    expect(service.approve).toHaveBeenCalledWith({
      userCode: 'ABCD-2345',
      user: { userId: 'sub-1', username: 'alice', groups: [] },
      deviceName: 'TV',
      authorizationCode: undefined,
      codeVerifier: undefined,
    });
  });

  it('denies', async () => {
    const { service, get } = fakeService();

    const result = (await createDenyHandler(get)(authed({ user_code: 'ABCD-2345' }))) as Result;

    expect(bodyOf(result)).toEqual({ status: 'denied' });
    expect(service.deny).toHaveBeenCalledWith({ userCode: 'ABCD-2345', user: { userId: 'sub-1', username: 'alice', groups: [] } });
  });

  it.each([
    ['an ID token', { sub: 's', username: 'u', token_use: 'id' }],
    ['no token_use', { sub: 's', username: 'u' }],
    ['no username', { sub: 's', token_use: 'access' }],
    ['no sub', { username: 'u', token_use: 'access' }],
    ['no claims', {}],
  ])('returns 401 for %s', async (_name, claims) => {
    const { service, get } = fakeService();
    const result = (await createAuthorizeHandler(get)(authed({ user_code: 'ABCD-2345' }, claims))) as Result;

    expect(result.statusCode).toBe(401);
    expect(bodyOf(result).error).toBe('unauthorized');
    expect(service.approve).not.toHaveBeenCalled();
  });

  it('returns 401 when the authorizer context is absent', async () => {
    const { get } = fakeService();
    const event = { ...json({ user_code: 'ABCD-2345' }), requestContext: {} } as unknown as APIGatewayProxyEventV2WithJWTAuthorizer;
    expect(((await createAuthorizeHandler(get)(event)) as Result).statusCode).toBe(401);
  });

  it('requires user_code', async () => {
    const { get } = fakeService();
    const result = (await createAuthorizeHandler(get)(authed({}))) as Result;
    expect(result.statusCode).toBe(400);
  });

  it('returns 404 for an unknown user code', async () => {
    const { get } = fakeService({ approve: jest.fn().mockRejectedValue(ApiError.invalidUserCode()) });
    const result = (await createAuthorizeHandler(get)(authed({ user_code: 'ABCD-2345' }))) as Result;
    expect(result.statusCode).toBe(404);
    expect(bodyOf(result).error).toBe('invalid_user_code');
  });
});

describe('federated approval input', () => {
  const VERIFIER = 'a'.repeat(43);
  const fedClaims = {
    sub: 'sub-fed',
    username: 'Google_123',
    token_use: 'access',
    'cognito:groups': '[eu-west-1_Pool_Google admins]',
  };

  it('passes groups, authorization code and verifier to the service', async () => {
    const { service, get } = fakeService();

    const result = (await createAuthorizeHandler(get)(
      authed({ user_code: 'ABCD-2345', authorization_code: 'abc-123', code_verifier: VERIFIER }, fedClaims),
    )) as Result;

    expect(result.statusCode).toBe(200);
    expect(service.approve).toHaveBeenCalledWith({
      userCode: 'ABCD-2345',
      user: { userId: 'sub-fed', username: 'Google_123', groups: ['eu-west-1_Pool_Google', 'admins'] },
      deviceName: undefined,
      authorizationCode: 'abc-123',
      codeVerifier: VERIFIER,
    });
  });

  it.each([
    ['a short code_verifier', { code_verifier: 'short' }],
    ['a code_verifier with invalid characters', { code_verifier: `${'a'.repeat(42)}!` }],
    ['an authorization_code with invalid characters', { authorization_code: 'a b' }],
  ])('rejects %s', async (_name, fields) => {
    const { service, get } = fakeService();
    const result = (await createAuthorizeHandler(get)(
      authed({ user_code: 'ABCD-2345', authorization_code: 'abc', code_verifier: VERIFIER, ...fields }, fedClaims),
    )) as Result;

    expect(result.statusCode).toBe(400);
    expect(service.approve).not.toHaveBeenCalled();
  });

  it('returns 403 when the code belongs to someone else', async () => {
    const { get } = fakeService({
      approve: jest.fn().mockRejectedValue(new ApiError(403, 'access_denied', 'The authorization code was issued to a different user')),
    });
    const result = (await createAuthorizeHandler(get)(
      authed({ user_code: 'ABCD-2345', authorization_code: 'abc', code_verifier: VERIFIER }, fedClaims),
    )) as Result;

    expect(result.statusCode).toBe(403);
    expect(bodyOf(result).error).toBe('access_denied');
  });
});

describe('parseGroupsClaim', () => {
  it.each([
    ['the HTTP API string form', '[a b]', ['a', 'b']],
    ['a single group', '[only]', ['only']],
    ['an empty list', '[]', []],
    ['a JSON array', ['a', 'b'], ['a', 'b']],
    ['a comma-separated string', 'a,b', ['a', 'b']],
    ['a missing claim', undefined, []],
    ['a non-string value', 5, []],
  ])('parses %s', (_name, value, expected) => {
    expect(parseGroupsClaim(value)).toEqual(expected);
  });
});
