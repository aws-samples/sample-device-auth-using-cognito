import {
  AdminInitiateAuthCommand,
  AdminRespondToAuthChallengeCommand,
  AuthenticationResultType,
  CognitoIdentityProviderClient,
} from '@aws-sdk/client-cognito-identity-provider';
import { ApiError } from '../errors';
import { logger } from '../logger';
import { DEVICE_AUTH_TYPE, TokenSet } from '../models';

/** Issues tokens for a user whose device code has been approved. */
export interface TokenIssuer {
  issue(username: string, deviceCode: string): Promise<TokenSet>;
}

export interface CognitoTokenServiceOptions {
  userPoolId: string;
  clientId: string;
}

/**
 * Mints tokens with Cognito custom authentication (CUSTOM_AUTH) through the Admin APIs.
 *
 * 1. AdminInitiateAuth starts the flow. DefineAuthChallenge returns CUSTOM_CHALLENGE and
 *    CreateAuthChallenge returns an empty challenge.
 * 2. AdminRespondToAuthChallenge answers with the device code. VerifyAuthChallengeResponse checks the
 *    code against the table and redeems it. DefineAuthChallenge then issues tokens.
 *
 * Cognito passes ClientMetadata from AdminInitiateAuth only to the pre sign-up, pre authentication and user
 * migration triggers, so the marker goes on the second call. ClientMetadata is not encrypted, so the device
 * code travels only as the challenge answer.
 *
 * Pass a client built with cross-account credentials if the user pool lives in another account.
 */
export class CognitoTokenService implements TokenIssuer {
  constructor(
    private readonly client: CognitoIdentityProviderClient,
    private readonly options: CognitoTokenServiceOptions,
  ) {}

  async issue(username: string, deviceCode: string): Promise<TokenSet> {
    try {
      const initiated = await this.client.send(
        new AdminInitiateAuthCommand({
          UserPoolId: this.options.userPoolId,
          ClientId: this.options.clientId,
          AuthFlow: 'CUSTOM_AUTH',
          AuthParameters: { USERNAME: username },
        }),
      );

      if (initiated.AuthenticationResult) {
        return toTokenSet(initiated.AuthenticationResult);
      }
      if (initiated.ChallengeName !== 'CUSTOM_CHALLENGE' || !initiated.Session) {
        logger.error('Cognito did not return a custom challenge', { challenge: initiated.ChallengeName });
        throw ApiError.server();
      }

      const responded = await this.client.send(
        new AdminRespondToAuthChallengeCommand({
          UserPoolId: this.options.userPoolId,
          ClientId: this.options.clientId,
          ChallengeName: 'CUSTOM_CHALLENGE',
          Session: initiated.Session,
          ChallengeResponses: { USERNAME: username, ANSWER: deviceCode },
          ClientMetadata: { authType: DEVICE_AUTH_TYPE },
        }),
      );

      if (!responded.AuthenticationResult) {
        // The verify trigger rejected the answer, for example because the code was already redeemed.
        throw ApiError.invalidGrant();
      }
      return toTokenSet(responded.AuthenticationResult);
    } catch (error) {
      if (error instanceof ApiError) {
        throw error;
      }
      const name = (error as Error).name;
      if (name === 'NotAuthorizedException' || name === 'UserNotFoundException') {
        logger.warn('Cognito rejected the device authentication', { errorName: name });
        throw ApiError.invalidGrant();
      }
      if (name === 'TooManyRequestsException' || name === 'LimitExceededException') {
        logger.warn('Cognito throttled the request', { errorName: name });
        throw ApiError.unavailable();
      }
      logger.error('Cognito token issuance failed', { errorName: name, errorMessage: (error as Error).message });
      throw ApiError.server();
    }
  }
}

function toTokenSet(result: AuthenticationResultType): TokenSet {
  if (!result.AccessToken || !result.IdToken || !result.RefreshToken) {
    logger.error('Cognito returned an incomplete authentication result');
    throw ApiError.server();
  }
  return {
    accessToken: result.AccessToken,
    idToken: result.IdToken,
    refreshToken: result.RefreshToken,
    expiresIn: result.ExpiresIn ?? 3600,
  };
}
