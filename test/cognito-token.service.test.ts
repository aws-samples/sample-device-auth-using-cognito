import {
  AdminInitiateAuthCommand,
  AdminRespondToAuthChallengeCommand,
  CognitoIdentityProviderClient,
} from '@aws-sdk/client-cognito-identity-provider';
import { mockClient } from 'aws-sdk-client-mock';
import { ApiError } from '../src/errors';
import { CognitoTokenService } from '../src/services/cognito-token.service';

const cognito = mockClient(CognitoIdentityProviderClient);
const service = new CognitoTokenService(cognito as unknown as CognitoIdentityProviderClient, {
  userPoolId: 'pool-1',
  clientId: 'client-1',
});

const tokens = { AccessToken: 'a', IdToken: 'i', RefreshToken: 'r', ExpiresIn: 1800 };

function awsError(name: string): Error {
  const error = new Error(name);
  error.name = name;
  return error;
}

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  return error instanceof ApiError ? error.code : undefined;
}

beforeEach(() => cognito.reset());

describe('CognitoTokenService', () => {
  it('runs the two-step custom auth flow with the device code as the answer', async () => {
    cognito.on(AdminInitiateAuthCommand).resolves({ ChallengeName: 'CUSTOM_CHALLENGE', Session: 'sess' });
    cognito.on(AdminRespondToAuthChallengeCommand).resolves({ AuthenticationResult: tokens });

    await expect(service.issue('alice', 'device-code')).resolves.toEqual({
      accessToken: 'a',
      idToken: 'i',
      refreshToken: 'r',
      expiresIn: 1800,
    });

    expect(cognito.commandCalls(AdminInitiateAuthCommand)[0].args[0].input).toEqual({
      UserPoolId: 'pool-1',
      ClientId: 'client-1',
      AuthFlow: 'CUSTOM_AUTH',
      AuthParameters: { USERNAME: 'alice' },
    });
    expect(cognito.commandCalls(AdminRespondToAuthChallengeCommand)[0].args[0].input).toEqual({
      UserPoolId: 'pool-1',
      ClientId: 'client-1',
      ChallengeName: 'CUSTOM_CHALLENGE',
      Session: 'sess',
      ChallengeResponses: { USERNAME: 'alice', ANSWER: 'device-code' },
      ClientMetadata: { authType: 'DEVICE_AUTH' },
    });
  });

  it('sends the device code only as the challenge answer, never as ClientMetadata', async () => {
    cognito.on(AdminInitiateAuthCommand).resolves({ ChallengeName: 'CUSTOM_CHALLENGE', Session: 's' });
    cognito.on(AdminRespondToAuthChallengeCommand).resolves({ AuthenticationResult: tokens });
    await service.issue('alice', 'secret-device-code');

    const metadata = cognito.calls().map((c) => (c.args[0].input as { ClientMetadata?: unknown }).ClientMetadata);
    expect(JSON.stringify(metadata)).not.toContain('secret-device-code');
  });

  it('does not send a SECRET_HASH because the device client is public', async () => {
    cognito.on(AdminInitiateAuthCommand).resolves({ ChallengeName: 'CUSTOM_CHALLENGE', Session: 's' });
    cognito.on(AdminRespondToAuthChallengeCommand).resolves({ AuthenticationResult: tokens });
    await service.issue('alice', 'dc');

    expect(JSON.stringify(cognito.calls().map((c) => c.args[0].input))).not.toContain('SECRET_HASH');
  });

  it('accepts tokens returned by the first call', async () => {
    cognito.on(AdminInitiateAuthCommand).resolves({ AuthenticationResult: tokens });
    await expect(service.issue('alice', 'dc')).resolves.toMatchObject({ accessToken: 'a' });
    expect(cognito.commandCalls(AdminRespondToAuthChallengeCommand)).toHaveLength(0);
  });

  it('defaults expiresIn when Cognito omits it', async () => {
    cognito.on(AdminInitiateAuthCommand).resolves({ AuthenticationResult: { ...tokens, ExpiresIn: undefined } });
    await expect(service.issue('alice', 'dc')).resolves.toMatchObject({ expiresIn: 3600 });
  });

  it('returns invalid_grant when the verify trigger rejects the answer', async () => {
    cognito.on(AdminInitiateAuthCommand).resolves({ ChallengeName: 'CUSTOM_CHALLENGE', Session: 's' });
    cognito.on(AdminRespondToAuthChallengeCommand).resolves({});
    expect(await codeOf(service.issue('alice', 'dc'))).toBe('invalid_grant');
  });

  it.each(['NotAuthorizedException', 'UserNotFoundException'])('maps %s to invalid_grant', async (name) => {
    cognito.on(AdminInitiateAuthCommand).rejects(awsError(name));
    expect(await codeOf(service.issue('alice', 'dc'))).toBe('invalid_grant');
  });

  it.each(['TooManyRequestsException', 'LimitExceededException'])('maps %s to temporarily_unavailable', async (name) => {
    cognito.on(AdminInitiateAuthCommand).rejects(awsError(name));
    expect(await codeOf(service.issue('alice', 'dc'))).toBe('temporarily_unavailable');
  });

  it('maps other failures to server_error without leaking the message', async () => {
    cognito.on(AdminInitiateAuthCommand).rejects(new Error('arn:aws:... details'));
    const error = await service.issue('alice', 'dc').catch((e: ApiError) => e);
    expect((error as ApiError).code).toBe('server_error');
    expect((error as ApiError).description).not.toContain('arn:');
  });

  it('fails when Cognito returns an unexpected challenge or incomplete tokens', async () => {
    cognito.on(AdminInitiateAuthCommand).resolves({ ChallengeName: 'MFA_SETUP', Session: 's' });
    expect(await codeOf(service.issue('alice', 'dc'))).toBe('server_error');

    cognito.on(AdminInitiateAuthCommand).resolves({ AuthenticationResult: { AccessToken: 'a' } });
    expect(await codeOf(service.issue('alice', 'dc'))).toBe('server_error');
  });
});
