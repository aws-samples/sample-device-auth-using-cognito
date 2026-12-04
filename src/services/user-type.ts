import { AuthMethod, AuthenticatedUser } from '../models';

/**
 * Decides whether a signed-in user is a local Cognito user or an unlinked federated user.
 *
 * Cognito adds every federated user profile that it creates automatically to a group named
 * `<userPoolId>_<IdP name>`, and the access token lists the user's groups in `cognito:groups`.
 * Local users are never in such a group unless an administrator adds them, so do not create
 * your own groups with this prefix.
 *
 * This only chooses the token path. The federated path still proves the identity: the ID token
 * returned by the code exchange must carry the approver's `sub`.
 */
export function authMethodFor(user: AuthenticatedUser, userPoolId: string): AuthMethod {
  const prefix = `${userPoolId}_`;
  return user.groups.some((group) => group.startsWith(prefix) && group.length > prefix.length)
    ? AuthMethod.FEDERATED
    : AuthMethod.NATIVE;
}
