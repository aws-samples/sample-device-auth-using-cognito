import { VerifyAuthChallengeResponseTriggerEvent } from 'aws-lambda';
import { DEVICE_CODE_PATTERN, hashDeviceCode } from '../../crypto';
import { logger } from '../../logger';
import { DEVICE_AUTH_TYPE, codeKey } from '../../models';
import { DeviceAuthStore } from '../../store/device-auth.store';
import { getStore } from '../../store/store-factory';

/**
 * Cognito VerifyAuthChallengeResponse trigger. This is where the device code turns into a sign-in.
 *
 * The challenge answer is the device code. The answer is correct only when all of these hold:
 *   - the request is marked as a device sign-in (ClientMetadata `authType`),
 *   - the code was APPROVED through the native path (federated approvals never use CUSTOM_AUTH),
 *   - the code was APPROVED by the same user who is signing in,
 *   - the code was issued to the app client that is signing in,
 *   - the code has not expired and has not been redeemed.
 * Redemption is a single conditional write, so one code produces tokens at most once.
 */
export function createHandler(getDeviceAuthStore: () => DeviceAuthStore, now: () => number = Date.now) {
  return async (
    event: VerifyAuthChallengeResponseTriggerEvent,
  ): Promise<VerifyAuthChallengeResponseTriggerEvent> => {
    event.response.answerCorrect = false;

    const answer = event.request.challengeAnswer;
    const userId = event.request.userAttributes?.['sub'];

    if (
      event.request.clientMetadata?.['authType'] !== DEVICE_AUTH_TYPE ||
      typeof answer !== 'string' ||
      !DEVICE_CODE_PATTERN.test(answer) ||
      !userId ||
      event.request.userNotFound
    ) {
      return event;
    }

    const redeemed = await getDeviceAuthStore().redeem({
      pk: codeKey(hashDeviceCode(answer)),
      userId,
      clientId: event.callerContext.clientId,
      nowEpochSeconds: Math.floor(now() / 1000),
    });

    if (!redeemed) {
      logger.warn('Device code could not be redeemed');
    }
    event.response.answerCorrect = redeemed;
    return event;
  };
}

export const handler = createHandler(getStore);
