import { DefineAuthChallengeTriggerEvent } from 'aws-lambda';
import { DEVICE_AUTH_TYPE } from '../../models';

/**
 * Cognito DefineAuthChallenge trigger. It decides the sequence and never decides who is allowed in:
 * VerifyAuthChallengeResponse does that.
 *
 * Cognito does not pass the ClientMetadata of AdminInitiateAuth to this trigger, so the first call cannot
 * be told apart from any other custom sign-in. That is safe because tokens are issued only after
 * VerifyAuthChallengeResponse accepted a device code, and only app clients that enable ALLOW_CUSTOM_AUTH
 * can reach this trigger at all.
 *
 * Sequence:
 *   1. empty session                 -> issue one CUSTOM_CHALLENGE
 *   2. that challenge answered right -> issue tokens
 *   3. anything else                 -> fail
 */
export const handler = async (event: DefineAuthChallengeTriggerEvent): Promise<DefineAuthChallengeTriggerEvent> => {
  const session = event.request.session ?? [];
  event.response.issueTokens = false;
  event.response.failAuthentication = true;

  if (session.length === 0) {
    event.response.challengeName = 'CUSTOM_CHALLENGE';
    event.response.failAuthentication = false;
    return event;
  }

  const last = session[session.length - 1];
  if (
    session.length === 1 &&
    last.challengeName === 'CUSTOM_CHALLENGE' &&
    last.challengeMetadata === DEVICE_AUTH_TYPE &&
    last.challengeResult === true
  ) {
    event.response.issueTokens = true;
    event.response.failAuthentication = false;
  }
  return event;
};
