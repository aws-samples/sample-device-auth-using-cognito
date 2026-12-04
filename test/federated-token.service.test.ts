import { ApiError } from '../src/errors';
import {
  CognitoOAuthTokenService,
  issuerForUserPool,
  readIdTokenFromTokenEndpoint,
} from '../src/services/federated-token.service';
import { authMethodFor } from '../src/services/user-type';
import { fakeJwt } from './helpers/fake-federation';

const DOMAIN = 'https://example.auth.eu-west-1.amazoncognito.com';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function serviceWith(fetchFn: jest.Mock) {
  return new CognitoOAuthTokenService({
    cognitoDomain: DOMAIN,
    clientId: 'device-client',
    redirectUri: 'myapp://device-pair',
    fetchFn: fetchFn as unknown as typeof fetch,
  });
}

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  return error instanceof ApiError ? error.code : undefined;
}

describe('CognitoOAuthTokenService.exchange', () => {
  it('sends an authorization code grant with PKCE and no client secret', async () => {
    const fetchFn = jest.fn().mockResolvedValue(
      jsonResponse(200, { access_token: 'a', id_token: 'i', refresh_token: 'r', expires_in: 1800 }),
    );

    await expect(serviceWith(fetchFn).exchange('code-1', 'verifier-1')).resolves.toEqual({
      accessToken: 'a',
      idToken: 'i',
      refreshToken: 'r',
      expiresIn: 1800,
    });

    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe(`${DOMAIN}/oauth2/token`);
    expect(init.method).toBe('POST');
    expect(init.headers).toEqual({ 'Content-Type': 'application/x-www-form-urlencoded' });
    expect(init.headers).not.toHaveProperty('Authorization');
    expect(Object.fromEntries(init.body as URLSearchParams)).toEqual({
      grant_type: 'authorization_code',
      client_id: 'device-client',
      code: 'code-1',
      code_verifier: 'verifier-1',
      redirect_uri: 'myapp://device-pair',
    });
  });

  it('maps a rejected code to invalid_request', async () => {
    const fetchFn = jest.fn().mockResolvedValue(jsonResponse(400, { error: 'invalid_grant' }));
    expect(await codeOf(serviceWith(fetchFn).exchange('c', 'v'))).toBe('invalid_request');
  });

  it.each([429, 500, 503])('maps HTTP %s to temporarily_unavailable', async (status) => {
    const fetchFn = jest.fn().mockResolvedValue(jsonResponse(status, {}));
    expect(await codeOf(serviceWith(fetchFn).exchange('c', 'v'))).toBe('temporarily_unavailable');
  });

  it('maps a network failure or timeout to temporarily_unavailable', async () => {
    const fetchFn = jest.fn().mockRejectedValue(new Error('The operation was aborted due to timeout'));
    expect(await codeOf(serviceWith(fetchFn).exchange('c', 'v'))).toBe('temporarily_unavailable');
  });

  it('fails on an incomplete token set', async () => {
    const fetchFn = jest.fn().mockResolvedValue(jsonResponse(200, { access_token: 'a' }));
    expect(await codeOf(serviceWith(fetchFn).exchange('c', 'v'))).toBe('server_error');
  });
});

describe('CognitoOAuthTokenService.revoke', () => {
  it('revokes the refresh token for the device client', async () => {
    const fetchFn = jest.fn().mockResolvedValue(new Response(null, { status: 200 }));
    await serviceWith(fetchFn).revoke('refresh-1');

    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe(`${DOMAIN}/oauth2/revoke`);
    expect(Object.fromEntries(init.body as URLSearchParams)).toEqual({ token: 'refresh-1', client_id: 'device-client' });
  });

  it('never throws, because revocation is best effort', async () => {
    await expect(serviceWith(jest.fn().mockRejectedValue(new Error('down'))).revoke('r')).resolves.toBeUndefined();
    await expect(serviceWith(jest.fn().mockResolvedValue(new Response(null, { status: 400 }))).revoke('r')).resolves.toBeUndefined();
  });
});

describe('readIdTokenFromTokenEndpoint', () => {
  it('reads the payload', () => {
    expect(readIdTokenFromTokenEndpoint(fakeJwt({ sub: 's', aud: 'c' }))).toEqual({ sub: 's', aud: 'c' });
  });

  it.each(['not-a-jwt', 'a.b', 'a.!!!.c', `a.${Buffer.from('null').toString('base64url')}.c`])(
    'rejects %s',
    (value) => {
      expect(() => readIdTokenFromTokenEndpoint(value)).toThrow();
    },
  );
});

describe('issuerForUserPool', () => {
  it('derives the region from the pool ID', () => {
    expect(issuerForUserPool('ap-south-1_AbC123')).toBe('https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_AbC123');
  });
});

describe('authMethodFor', () => {
  const pool = 'eu-west-1_Pool';
  const user = (groups: string[]) => ({ userId: 's', username: 'u', groups });

  it.each([
    ['a user in an IdP group', [`${pool}_Google`], 'FEDERATED'],
    ['a SAML user among other groups', ['admins', `${pool}_CorpSAML`], 'FEDERATED'],
    ['a user without groups', [], 'NATIVE'],
    ['a user in ordinary groups', ['admins', 'beta'], 'NATIVE'],
    ['a user in another pool IdP group', ['eu-west-1_Other_Google'], 'NATIVE'],
    ['a group that is only the prefix', [`${pool}_`], 'NATIVE'],
  ])('classifies %s', (_name, groups, expected) => {
    expect(authMethodFor(user(groups), pool)).toBe(expected);
  });
});
