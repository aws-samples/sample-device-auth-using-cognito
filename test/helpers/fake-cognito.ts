import {
  CreateAuthChallengeTriggerEvent,
  DefineAuthChallengeTriggerEvent,
  VerifyAuthChallengeResponseTriggerEvent,
} from 'aws-lambda';
import { handler as createChallenge } from '../../src/handlers/triggers/create-auth-challenge';
import { handler as defineChallenge } from '../../src/handlers/triggers/define-auth-challenge';
import { createHandler } from '../../src/handlers/triggers/verify-auth-challenge-response';
import { ApiError } from '../../src/errors';
import { DEVICE_AUTH_TYPE, TokenSet } from '../../src/models';
import { TokenIssuer } from '../../src/services/cognito-token.service';
import { DeviceAuthStore } from '../../src/store/device-auth.store';

/**
 * Stands in for Cognito. It drives the real Define, Create and Verify trigger handlers in the order
 * Cognito calls them, and passes ClientMetadata only where the Cognito documentation says it does:
 *   AdminInitiateAuth          -> Define, Create          (no ClientMetadata)
 *   AdminRespondToAuthChallenge -> Verify, Define         (ClientMetadata)
 */
export class FakeCognito implements TokenIssuer {
  readonly issued: { username: string }[] = [];

  constructor(
    private readonly store: DeviceAuthStore,
    private readonly users: Record<string, { sub: string }>,
    private readonly clientId: string,
    private readonly now: () => number,
  ) {}

  async issue(username: string, deviceCode: string): Promise<TokenSet> {
    const user = this.users[username];
    const base = {
      version: '1',
      region: 'eu-west-1',
      userPoolId: 'pool',
      userName: username,
      callerContext: { awsSdkVersion: 'x', clientId: this.clientId },
    };
    const userAttributes = user ? { sub: user.sub } : {};

    // AdminInitiateAuth: Define, then Create. Neither receives ClientMetadata.
    const firstDefine = (
      await defineChallenge({
        ...base,
        triggerSource: 'DefineAuthChallenge_Authentication',
        request: { userAttributes, session: [], clientMetadata: undefined },
        response: { challengeName: '', issueTokens: false, failAuthentication: false },
      } as unknown as DefineAuthChallengeTriggerEvent)
    ).response;
    if (firstDefine.failAuthentication || firstDefine.challengeName !== 'CUSTOM_CHALLENGE') {
      throw ApiError.invalidGrant();
    }

    const challenge = (
      await createChallenge({
        ...base,
        triggerSource: 'CreateAuthChallenge_Authentication',
        request: { userAttributes, challengeName: 'CUSTOM_CHALLENGE', session: [], clientMetadata: undefined },
        response: { publicChallengeParameters: {}, privateChallengeParameters: {}, challengeMetadata: '' },
      } as unknown as CreateAuthChallengeTriggerEvent)
    ).response;

    // AdminRespondToAuthChallenge: Verify, then Define. Both receive ClientMetadata.
    const clientMetadata = { authType: DEVICE_AUTH_TYPE };
    const verify = (
      await createHandler(() => this.store, this.now)({
        ...base,
        triggerSource: 'VerifyAuthChallengeResponse_Authentication',
        request: {
          userAttributes,
          userNotFound: !user,
          privateChallengeParameters: challenge.privateChallengeParameters,
          challengeAnswer: deviceCode,
          clientMetadata,
        },
        response: { answerCorrect: false },
      } as unknown as VerifyAuthChallengeResponseTriggerEvent)
    ).response;

    const secondDefine = (
      await defineChallenge({
        ...base,
        triggerSource: 'DefineAuthChallenge_Authentication',
        request: {
          userAttributes,
          session: [
            {
              challengeName: 'CUSTOM_CHALLENGE',
              challengeResult: verify.answerCorrect,
              challengeMetadata: challenge.challengeMetadata,
            },
          ],
          clientMetadata,
        },
        response: { challengeName: '', issueTokens: false, failAuthentication: false },
      } as unknown as DefineAuthChallengeTriggerEvent)
    ).response;

    if (!secondDefine.issueTokens) {
      throw ApiError.invalidGrant();
    }
    this.issued.push({ username });
    return {
      accessToken: `access-${username}`,
      idToken: `id-${username}`,
      refreshToken: `refresh-${username}`,
      expiresIn: 3600,
    };
  }
}
