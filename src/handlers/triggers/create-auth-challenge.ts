import { CreateAuthChallengeTriggerEvent } from 'aws-lambda';
import { DEVICE_AUTH_TYPE } from '../../models';

/**
 * Cognito CreateAuthChallenge trigger. The caller answers the challenge with the device code, and
 * VerifyAuthChallengeResponse checks that code against the table.
 *
 * Cognito does not pass AdminInitiateAuth ClientMetadata to this trigger, so the device code cannot be read
 * here. The challenge name marks the session as a device sign-in for DefineAuthChallenge.
 *
 * Cognito rejects a challenge whose parameter maps are empty (the sign-in fails with "Incorrect username or
 * password"), so each map carries one fixed, non-secret entry that names the kind of answer expected.
 */
export const handler = async (event: CreateAuthChallengeTriggerEvent): Promise<CreateAuthChallengeTriggerEvent> => {
  event.response.publicChallengeParameters = { answerType: 'DEVICE_CODE' };
  event.response.privateChallengeParameters = { answerType: 'DEVICE_CODE' };
  event.response.challengeMetadata = DEVICE_AUTH_TYPE;
  return event;
};
