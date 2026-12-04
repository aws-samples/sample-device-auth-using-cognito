import { AuthMethod, TokenSet } from './models';

export interface TokenIssueContext {
  userId: string;
  username: string;
  clientId: string;
  /** NATIVE or FEDERATED: which path mints the tokens. */
  authMethod: AuthMethod;
  deviceId?: string;
  deviceName?: string;
}

/**
 * Extension points for behavior that belongs to your application, for example
 * limiting active devices per user, saving a device session, or publishing an event.
 */
export interface DeviceAuthHooks {
  /**
   * Runs before tokens are minted. Throw an `ApiError` to refuse, for example
   * `new ApiError(409, 'access_denied', 'Device limit reached')`.
   *
   * NATIVE users: runs when the device polls after approval. A refusal goes to the device, and the
   * approved code stays usable until it expires.
   * FEDERATED users: runs during approval, before the authorization code is exchanged. A refusal
   * goes to the approving user, and the request stays pending.
   */
  beforeTokenIssue?(context: TokenIssueContext): Promise<void>;

  /**
   * Runs after the device has received tokens and the code is redeemed, for both user types.
   * This hook is best effort: errors are logged and not returned to the device, because the code
   * cannot be reused.
   */
  onTokensIssued?(context: TokenIssueContext, tokens: TokenSet): Promise<void>;
}
