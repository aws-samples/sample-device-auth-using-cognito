import { ApiError } from '../src/errors';
import { AuthMethod, DeviceAuthStatus } from '../src/models';
import { DeviceAuthService, DeviceAuthSettings } from '../src/services/device-auth.service';
import { FakeCognito } from './helpers/fake-cognito';
import { FakeExchanger, FakeVault, USER_POOL_ID } from './helpers/fake-federation';
import { InMemoryStore } from './helpers/in-memory-store';
import { codeKey } from '../src/models';
import { hashDeviceCode } from '../src/crypto';

const CLIENT_ID = 'deviceclient123';
const alice = { userId: 'sub-alice', username: 'alice@example.com', groups: [] };
const bob = { userId: 'sub-bob', username: 'bob@example.com', groups: ['admins'] };
/** An unlinked federated user: Cognito put them in the `<poolId>_<IdP>` group. */
const fedUser = { userId: 'sub-fed', username: 'Google_1234567890', groups: [`${USER_POOL_ID}_Google`] };
const fedOther = { userId: 'sub-fed-2', username: 'Google_999', groups: [`${USER_POOL_ID}_Google`] };
const VERIFIER = 'v'.repeat(43);

const settings: DeviceAuthSettings = {
  userPoolId: USER_POOL_ID,
  deviceClientId: CLIENT_ID,
  verificationUri: 'https://auth.example.com/device',
  deviceCodeTtlSeconds: 300,
  pollIntervalSeconds: 5,
  cleanupTtlSeconds: 86400,
};

async function expectApiError(promise: Promise<unknown>, code: string, statusCode?: number): Promise<void> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(ApiError);
  expect((error as ApiError).code).toBe(code);
  if (statusCode) {
    expect((error as ApiError).statusCode).toBe(statusCode);
  }
}

describe('DeviceAuthService', () => {
  let clock: number;
  let store: InMemoryStore;
  let cognito: FakeCognito;
  let exchanger: FakeExchanger;
  let service: DeviceAuthService;

  const advance = (seconds: number) => {
    clock += seconds * 1000;
  };

  const build = (overrides: Partial<ConstructorParameters<typeof DeviceAuthService>[0]> = {}) =>
    new DeviceAuthService({
      store,
      tokenIssuer: cognito,
      federated: { exchanger, vault: new FakeVault() },
      settings,
      now: () => clock,
      ...overrides,
    });

  beforeEach(() => {
    clock = Date.UTC(2025, 0, 1, 12, 0, 0);
    store = new InMemoryStore();
    cognito = new FakeCognito(
      store,
      { [alice.username]: { sub: alice.userId }, [bob.username]: { sub: bob.userId } },
      CLIENT_ID,
      () => clock,
    );
    exchanger = new FakeExchanger(CLIENT_ID);
    service = build();
  });

  describe('requestDeviceCode', () => {
    it('returns an RFC 8628 response with a formatted user code', async () => {
      const response = await service.requestDeviceCode({ clientId: CLIENT_ID });

      expect(response.device_code).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(response.user_code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      expect(response.verification_uri).toBe('https://auth.example.com/device');
      expect(response.verification_uri_complete).toBe(
        `https://auth.example.com/device?user_code=${response.user_code}`,
      );
      expect(response.expires_in).toBe(300);
      expect(response.interval).toBe(5);
    });

    it('stores only a hash of the device code', async () => {
      const response = await service.requestDeviceCode({ clientId: CLIENT_ID });

      const stored = [...store.records.values()][0];
      expect(stored.pk).toBe(codeKey(hashDeviceCode(response.device_code)));
      expect(JSON.stringify(stored)).not.toContain(response.device_code);
      expect(stored.status).toBe(DeviceAuthStatus.PENDING);
      expect(stored.ttl).toBe(stored.expiresAt + 86400);
    });

    it('rejects an unknown client', async () => {
      await expectApiError(service.requestDeviceCode({ clientId: 'other' }), 'invalid_client', 401);
    });

    it('supersedes the previous code of the same device', async () => {
      const first = await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'vin-1' });
      const second = await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'vin-1' });

      expect(second.device_code).not.toBe(first.device_code);
      await expectApiError(
        service.pollToken({ clientId: CLIENT_ID, deviceCode: first.device_code }),
        'expired_token',
      );
      await expectApiError(
        service.pollToken({ clientId: CLIENT_ID, deviceCode: second.device_code }),
        'authorization_pending',
      );
    });

    it('does not share state between devices', async () => {
      const a = await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'a' });
      await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'b' });

      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: a.device_code }), 'authorization_pending');
    });

    it('retries when another request for the same device wins the race', async () => {
      store.conflictsToSimulate = 2;
      const response = await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'vin-1' });
      expect(response.device_code).toBeDefined();
    });

    it('gives up with temporarily_unavailable after repeated conflicts', async () => {
      store.conflictsToSimulate = 10;
      await expectApiError(
        service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'vin-1' }),
        'temporarily_unavailable',
        503,
      );
    });
  });

  describe('pollToken', () => {
    it('returns authorization_pending while the user has not decided', async () => {
      const { device_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'authorization_pending', 400);
    });

    it('returns slow_down and raises the interval by 5 seconds when polling too fast', async () => {
      const { device_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'authorization_pending');

      advance(2);
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'slow_down');
      expect([...store.records.values()][0].interval).toBe(10);

      advance(6);
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'slow_down');
      expect([...store.records.values()][0].interval).toBe(15);

      advance(16);
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'authorization_pending');
    });

    it('returns tokens once after the user approves', async () => {
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.approve({ userCode: user_code, user: alice });

      const tokens = await service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code });

      expect(tokens).toEqual({
        accessToken: 'access-alice@example.com',
        idToken: 'id-alice@example.com',
        refreshToken: 'refresh-alice@example.com',
        expiresIn: 3600,
      });
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.REDEEMED);
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'invalid_grant');
    });

    it('issues tokens to only one of two concurrent polls', async () => {
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.approve({ userCode: user_code, user: alice });

      const results = await Promise.allSettled([
        service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }),
        service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }),
      ]);

      expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
      expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
      expect(cognito.issued).toHaveLength(1);
    });

    it('returns access_denied after the user denies', async () => {
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.deny({ userCode: user_code, user: alice });

      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'access_denied');
      expect(cognito.issued).toHaveLength(0);
    });

    it('returns expired_token once the code has expired', async () => {
      const { device_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      advance(300);
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'expired_token');
    });

    it('does not issue tokens for an approved code that expired', async () => {
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.approve({ userCode: user_code, user: alice });
      advance(301);

      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'expired_token');
      expect(cognito.issued).toHaveLength(0);
    });

    it('rejects unknown, malformed and foreign-client device codes as invalid_grant', async () => {
      const { device_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });

      await expectApiError(
        service.pollToken({ clientId: CLIENT_ID, deviceCode: 'A'.repeat(43) }),
        'invalid_grant',
      );
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: 'short' }), 'invalid_grant');
      await expectApiError(service.pollToken({ clientId: 'other', deviceCode: device_code }), 'invalid_client');
    });

    it('rejects a code whose record belongs to another client', async () => {
      const { device_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      [...store.records.values()][0].clientId = 'someone-else';

      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'invalid_grant');
    });
  });

  describe('approve and deny', () => {
    it('accepts the code in any case and with or without the dash', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.approve({ userCode: user_code.toLowerCase().replace('-', ' '), user: alice });
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.APPROVED);
    });

    it('records the approver and lets the approver rename the device', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID, deviceName: 'Head unit' });
      await service.approve({ userCode: user_code, user: alice, deviceName: 'Living room' });

      expect([...store.records.values()][0]).toMatchObject({
        decidedByUserId: alice.userId,
        decidedByUsername: alice.username,
        deviceName: 'Living room',
      });
    });

    it('rejects malformed, unknown and expired user codes with the same error', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });

      await expectApiError(service.approve({ userCode: '!!', user: alice }), 'invalid_user_code', 404);
      await expectApiError(service.approve({ userCode: 'ZZZZ-ZZZZ', user: alice }), 'invalid_user_code', 404);

      advance(301);
      await expectApiError(service.approve({ userCode: user_code, user: alice }), 'invalid_user_code', 404);
    });

    it('does not allow a second decision on the same code', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.approve({ userCode: user_code, user: alice });

      await expectApiError(service.deny({ userCode: user_code, user: bob }), 'invalid_user_code');
      await expectApiError(service.approve({ userCode: user_code, user: bob }), 'invalid_user_code');
      expect([...store.records.values()][0].decidedByUserId).toBe(alice.userId);
    });

    it('rejects an ambiguous user code instead of picking one', async () => {
      const first = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.requestDeviceCode({ clientId: CLIENT_ID });
      const records = [...store.records.values()];
      records[1].userCode = records[0].userCode;

      await expectApiError(service.approve({ userCode: first.user_code, user: alice }), 'invalid_user_code');
    });
  });

  describe('hooks', () => {
    it('lets beforeTokenIssue veto issuance without consuming the code', async () => {
      const beforeTokenIssue = jest.fn().mockRejectedValue(new ApiError(400, 'access_denied', 'Device limit reached'));
      service = build({ hooks: { beforeTokenIssue } });
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'tv' });
      await service.approve({ userCode: user_code, user: alice });

      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'access_denied');

      expect(beforeTokenIssue).toHaveBeenCalledWith(
        expect.objectContaining({
          userId: alice.userId,
          username: alice.username,
          deviceId: 'tv',
          clientId: CLIENT_ID,
          authMethod: AuthMethod.NATIVE,
        }),
      );
      expect(cognito.issued).toHaveLength(0);
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.APPROVED);
    });

    it('calls onTokensIssued and ignores its failure', async () => {
      const onTokensIssued = jest.fn().mockRejectedValue(new Error('downstream is down'));
      service = build({ hooks: { onTokensIssued } });
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.approve({ userCode: user_code, user: alice });

      const tokens = await service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code });

      expect(tokens.accessToken).toBeDefined();
      expect(onTokensIssued).toHaveBeenCalledTimes(1);
    });
  });

  describe('branching by user type', () => {
    it('records NATIVE for a local user, even one in ordinary groups', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.approve({ userCode: user_code, user: bob });

      const record = [...store.records.values()][0];
      expect(record.authMethod).toBe(AuthMethod.NATIVE);
      expect(record.sealedTokens).toBeUndefined();
      expect(exchanger.exchanges).toBe(0);
    });

    it('rejects an authorization code from a native user', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });

      await expectApiError(
        service.approve({ userCode: user_code, user: alice, authorizationCode: 'code-1', codeVerifier: VERIFIER }),
        'invalid_request',
        400,
      );
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.PENDING);
    });

    it('does not mint federated tokens through CUSTOM_AUTH', async () => {
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      exchanger.issueCode('code-1', { sub: fedUser.userId, codeVerifier: VERIFIER });
      await service.approve({ userCode: user_code, user: fedUser, authorizationCode: 'code-1', codeVerifier: VERIFIER });

      await service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code });
      expect(cognito.issued).toHaveLength(0);
    });
  });

  describe('federated users', () => {
    const approveFederated = async (overrides: Record<string, unknown> = {}) => {
      const issued = await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'tv', deviceName: 'TV' });
      exchanger.issueCode('code-1', { sub: fedUser.userId, codeVerifier: VERIFIER });
      await service.approve({
        userCode: issued.user_code,
        user: fedUser,
        authorizationCode: 'code-1',
        codeVerifier: VERIFIER,
        ...overrides,
      });
      return issued;
    };

    it('exchanges the code at approval and stores only sealed tokens', async () => {
      await approveFederated();

      const record = [...store.records.values()][0];
      expect(record).toMatchObject({
        status: DeviceAuthStatus.APPROVED,
        authMethod: AuthMethod.FEDERATED,
        decidedByUserId: fedUser.userId,
      });
      expect(record.sealedTokens).toBeDefined();
      expect(JSON.stringify(record)).not.toContain('code-1');
      expect(JSON.stringify(record)).not.toContain(VERIFIER);
      expect(exchanger.exchanges).toBe(1);
    });

    it('returns the tokens to the device once and removes them from the table', async () => {
      const { device_code } = await approveFederated();

      const tokens = await service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code });

      expect(tokens.accessToken).toBe('fed-access-sub-fed');
      expect(tokens.refreshToken).toBe('fed-refresh-sub-fed-code-1');
      const record = [...store.records.values()][0];
      expect(record.status).toBe(DeviceAuthStatus.REDEEMED);
      expect(record.sealedTokens).toBeUndefined();
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'invalid_grant');
    });

    it('gives the tokens to only one of two concurrent polls', async () => {
      const { device_code } = await approveFederated();

      const results = await Promise.allSettled([
        service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }),
        service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }),
      ]);

      expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    });

    it('stays pending until approved, like the native path', async () => {
      const { device_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'authorization_pending');
    });

    it('requires both the authorization code and the code verifier', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });

      await expectApiError(service.approve({ userCode: user_code, user: fedUser }), 'invalid_request', 400);
      await expectApiError(
        service.approve({ userCode: user_code, user: fedUser, authorizationCode: 'code-1' }),
        'invalid_request',
      );
      expect(exchanger.exchanges).toBe(0);
    });

    it('rejects a code that was issued to a different user, and revokes its tokens', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      exchanger.issueCode('code-other', { sub: fedOther.userId, codeVerifier: VERIFIER });

      await expectApiError(
        service.approve({ userCode: user_code, user: fedUser, authorizationCode: 'code-other', codeVerifier: VERIFIER }),
        'access_denied',
        403,
      );
      expect(exchanger.revoked).toEqual(['fed-refresh-sub-fed-2-code-other']);
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.PENDING);
    });

    it.each([
      ['another app client', { aud: 'phone-client' }],
      ['another user pool', { iss: 'https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_Other' }],
      ['an access token', { token_use: 'access' }],
    ])('rejects tokens issued for %s and revokes them', async (_name, claims) => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      exchanger.issueCode('code-x', { sub: fedUser.userId, codeVerifier: VERIFIER, claims });

      await expectApiError(
        service.approve({ userCode: user_code, user: fedUser, authorizationCode: 'code-x', codeVerifier: VERIFIER }),
        'server_error',
      );
      expect(exchanger.revoked).toHaveLength(1);
    });

    it('passes on a rejected exchange without changing the record', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      exchanger.issueCode('code-1', { sub: fedUser.userId, codeVerifier: VERIFIER });

      await expectApiError(
        service.approve({ userCode: user_code, user: fedUser, authorizationCode: 'code-1', codeVerifier: 'w'.repeat(43) }),
        'invalid_request',
      );
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.PENDING);
    });

    it('revokes the new tokens when the request was decided while the code was exchanged', async () => {
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      exchanger.issueCode('code-1', { sub: fedUser.userId, codeVerifier: VERIFIER });
      const decide = jest.spyOn(store, 'decide').mockResolvedValueOnce(false);

      await expectApiError(
        service.approve({ userCode: user_code, user: fedUser, authorizationCode: 'code-1', codeVerifier: VERIFIER }),
        'invalid_user_code',
      );
      expect(decide).toHaveBeenCalled();
      expect(exchanger.revoked).toEqual(['fed-refresh-sub-fed-code-1']);
    });

    it('discards sealed tokens when the device asks for a new code', async () => {
      const first = await approveFederated();
      await service.requestDeviceCode({ clientId: CLIENT_ID, deviceId: 'tv' });

      const old = [...store.records.values()].find((r) => r.status === DeviceAuthStatus.SUPERSEDED);
      expect(old?.sealedTokens).toBeUndefined();
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: first.device_code }), 'expired_token');
    });

    it('does not release sealed tokens after the code expired', async () => {
      const { device_code } = await approveFederated();
      advance(301);
      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'expired_token');
    });

    it('lets the approver deny without an authorization code', async () => {
      const { device_code, user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });
      await service.deny({ userCode: user_code, user: fedUser });

      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'access_denied');
      expect(exchanger.exchanges).toBe(0);
    });

    it('refuses federated users when federation is not configured', async () => {
      service = build({ federated: undefined });
      const { user_code } = await service.requestDeviceCode({ clientId: CLIENT_ID });

      await expectApiError(
        service.approve({ userCode: user_code, user: fedUser, authorizationCode: 'code-1', codeVerifier: VERIFIER }),
        'invalid_request',
      );
    });

    it('runs beforeTokenIssue at approval, before the code is exchanged, and can refuse', async () => {
      const beforeTokenIssue = jest.fn().mockRejectedValue(new ApiError(409, 'access_denied', 'Device limit reached'));
      service = build({ hooks: { beforeTokenIssue } });

      await expect(approveFederated()).rejects.toMatchObject({ code: 'access_denied', statusCode: 409 });
      expect(beforeTokenIssue).toHaveBeenCalledWith(
        expect.objectContaining({ userId: fedUser.userId, authMethod: AuthMethod.FEDERATED, deviceId: 'tv' }),
      );
      expect(exchanger.exchanges).toBe(0);
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.PENDING);
    });

    it('calls onTokensIssued when the device collects the tokens', async () => {
      const onTokensIssued = jest.fn().mockResolvedValue(undefined);
      service = build({ hooks: { onTokensIssued } });
      const { device_code } = await approveFederated();

      await service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code });

      expect(onTokensIssued).toHaveBeenCalledWith(
        expect.objectContaining({ userId: fedUser.userId, authMethod: AuthMethod.FEDERATED, deviceName: 'TV' }),
        expect.objectContaining({ accessToken: 'fed-access-sub-fed' }),
      );
    });

    it('returns server_error when the sealed tokens cannot be opened, and keeps the code spent', async () => {
      const vault = new FakeVault();
      jest.spyOn(vault, 'open').mockRejectedValue(new Error('KMS AccessDenied'));
      service = build({ federated: { exchanger, vault } });
      const { device_code } = await approveFederated();

      await expectApiError(service.pollToken({ clientId: CLIENT_ID, deviceCode: device_code }), 'server_error', 500);
      expect([...store.records.values()][0].status).toBe(DeviceAuthStatus.REDEEMED);
    });
  });
});
