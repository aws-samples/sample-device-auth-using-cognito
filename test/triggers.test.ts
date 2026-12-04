import {
  CreateAuthChallengeTriggerEvent,
  DefineAuthChallengeTriggerEvent,
  VerifyAuthChallengeResponseTriggerEvent,
} from 'aws-lambda';
import { handler as create } from '../src/handlers/triggers/create-auth-challenge';
import { handler as define } from '../src/handlers/triggers/define-auth-challenge';
import { createHandler as createVerify } from '../src/handlers/triggers/verify-auth-challenge-response';
import { hashDeviceCode } from '../src/crypto';
import { AuthMethod, DEVICE_AUTH_TYPE, DeviceAuthRecord, DeviceAuthStatus, codeKey } from '../src/models';
import { InMemoryStore } from './helpers/in-memory-store';

const DEVICE_CODE = 'dGVzdC1kZXZpY2UtY29kZS0xMjM0NTY3ODkwYWJjZGVm';
const NOW = Date.UTC(2025, 0, 1, 12, 0, 0);
const CLIENT_ID = 'deviceclient123';

const defineEvent = (overrides: Record<string, unknown>) =>
  ({
    request: { userAttributes: {}, session: [], ...overrides },
    response: { challengeName: '', issueTokens: false, failAuthentication: false },
  }) as unknown as DefineAuthChallengeTriggerEvent;

const answered = (challengeResult: boolean, challengeMetadata = DEVICE_AUTH_TYPE) => ({
  challengeName: 'CUSTOM_CHALLENGE',
  challengeResult,
  challengeMetadata,
});

describe('DefineAuthChallenge', () => {
  it('issues a custom challenge on the first call, which carries no ClientMetadata', async () => {
    const { response } = await define(defineEvent({}));
    expect(response).toMatchObject({ challengeName: 'CUSTOM_CHALLENGE', failAuthentication: false, issueTokens: false });
  });

  it('issues tokens after one correct device answer', async () => {
    const { response } = await define(defineEvent({ session: [answered(true)] }));
    expect(response).toMatchObject({ issueTokens: true, failAuthentication: false });
  });

  it('fails after a wrong answer, without allowing a retry', async () => {
    const { response } = await define(defineEvent({ session: [answered(false)] }));
    expect(response).toMatchObject({ issueTokens: false, failAuthentication: true });
  });

  it('does not issue tokens for a challenge that Create did not mark as a device challenge', async () => {
    const { response } = await define(defineEvent({ session: [answered(true, 'OTHER')] }));
    expect(response).toMatchObject({ issueTokens: false, failAuthentication: true });
  });

  it('does not issue tokens for another challenge type', async () => {
    const { response } = await define(
      defineEvent({
        session: [{ challengeName: 'PASSWORD_VERIFIER', challengeResult: true, challengeMetadata: DEVICE_AUTH_TYPE }],
      }),
    );
    expect(response).toMatchObject({ issueTokens: false, failAuthentication: true });
  });

  it('does not issue tokens for a longer session', async () => {
    const { response } = await define(defineEvent({ session: [answered(true), answered(true)] }));
    expect(response).toMatchObject({ issueTokens: false, failAuthentication: true });
  });
});

describe('CreateAuthChallenge', () => {
  const createEvent = () =>
    ({
      request: { userAttributes: {}, challengeName: 'CUSTOM_CHALLENGE', session: [] },
      response: { publicChallengeParameters: {}, privateChallengeParameters: {}, challengeMetadata: '' },
    }) as unknown as CreateAuthChallengeTriggerEvent;

  it('returns a challenge that Define recognises as a device challenge', async () => {
    const { response } = await create(createEvent());

    expect(response.challengeMetadata).toBe(DEVICE_AUTH_TYPE);
  });

  it('returns non-empty challenge parameters, which Cognito requires', async () => {
    const { response } = await create(createEvent());

    expect(Object.keys(response.publicChallengeParameters).length).toBeGreaterThan(0);
    expect(Object.keys(response.privateChallengeParameters).length).toBeGreaterThan(0);
  });

  it('puts nothing secret in the challenge parameters', async () => {
    const { response } = await create(createEvent());

    expect(response.publicChallengeParameters).toEqual({ answerType: 'DEVICE_CODE' });
    expect(response.privateChallengeParameters).toEqual({ answerType: 'DEVICE_CODE' });
  });
});

describe('VerifyAuthChallengeResponse', () => {
  let store: InMemoryStore;
  const verify = (overrides: Record<string, unknown> = {}, clientId = CLIENT_ID) =>
    createVerify(() => store, () => NOW)({
      callerContext: { clientId },
      request: {
        userAttributes: { sub: 'sub-alice' },
        clientMetadata: { authType: DEVICE_AUTH_TYPE },
        challengeAnswer: DEVICE_CODE,
        ...overrides,
      },
      response: { answerCorrect: false },
    } as unknown as VerifyAuthChallengeResponseTriggerEvent);

  const approvedRecord = (overrides: Partial<DeviceAuthRecord> = {}): DeviceAuthRecord => ({
    pk: codeKey(hashDeviceCode(DEVICE_CODE)),
    recordType: 'DEVICE_CODE',
    userCode: 'ABCD2345',
    clientId: CLIENT_ID,
    status: DeviceAuthStatus.APPROVED,
    authMethod: AuthMethod.NATIVE,
    interval: 5,
    decidedByUserId: 'sub-alice',
    decidedByUsername: 'alice@example.com',
    createdAt: new Date(NOW).toISOString(),
    expiresAt: NOW / 1000 + 300,
    ttl: NOW / 1000 + 86700,
    ...overrides,
  });

  beforeEach(() => {
    store = new InMemoryStore();
  });

  it('accepts an approved code for the approving user and redeems it', async () => {
    const record = approvedRecord();
    await store.createCode(record);

    const { response } = await verify();

    expect(response.answerCorrect).toBe(true);
    expect(store.records.get(record.pk)?.status).toBe(DeviceAuthStatus.REDEEMED);
  });

  it('accepts a code only once', async () => {
    await store.createCode(approvedRecord());

    expect((await verify()).response.answerCorrect).toBe(true);
    expect((await verify()).response.answerCorrect).toBe(false);
  });

  it('rejects a user other than the approver', async () => {
    const record = approvedRecord();
    await store.createCode(record);

    const { response } = await verify({ userAttributes: { sub: 'sub-mallory' } });

    expect(response.answerCorrect).toBe(false);
    expect(store.records.get(record.pk)?.status).toBe(DeviceAuthStatus.APPROVED);
  });

  it('rejects a different app client', async () => {
    await store.createCode(approvedRecord());
    expect((await verify({}, 'otherclient')).response.answerCorrect).toBe(false);
  });

  it.each([DeviceAuthStatus.PENDING, DeviceAuthStatus.DENIED, DeviceAuthStatus.SUPERSEDED, DeviceAuthStatus.REDEEMED])(
    'rejects a %s code',
    async (status) => {
      await store.createCode(approvedRecord({ status }));
      expect((await verify()).response.answerCorrect).toBe(false);
    },
  );

  it('rejects a code that a federated user approved', async () => {
    const record = approvedRecord({ authMethod: AuthMethod.FEDERATED });
    await store.createCode(record);

    expect((await verify()).response.answerCorrect).toBe(false);
    expect(store.records.get(record.pk)?.status).toBe(DeviceAuthStatus.APPROVED);
  });

  it('rejects an expired code', async () => {
    await store.createCode(approvedRecord({ expiresAt: NOW / 1000 - 1 }));
    expect((await verify()).response.answerCorrect).toBe(false);
  });

  it('rejects an answer that matches no record', async () => {
    await store.createCode(approvedRecord());
    const other = 'b3RoZXItZGV2aWNlLWNvZGUtMTIzNDU2Nzg5MGFiY2RlZg';
    expect((await verify({ challengeAnswer: other })).response.answerCorrect).toBe(false);
  });

  it.each([
    ['a missing answer', { challengeAnswer: undefined }],
    ['a malformed answer', { challengeAnswer: 'short' }],
    ['no ClientMetadata', { clientMetadata: undefined }],
    ['a different auth type', { clientMetadata: { authType: 'OTHER' } }],
    ['an unknown user', { userNotFound: true }],
    ['a user without sub', { userAttributes: {} }],
  ])('rejects %s without touching the table', async (_name, overrides) => {
    await store.createCode(approvedRecord());
    const redeem = jest.spyOn(store, 'redeem');

    expect((await verify(overrides)).response.answerCorrect).toBe(false);
    expect(redeem).not.toHaveBeenCalled();
  });
});
