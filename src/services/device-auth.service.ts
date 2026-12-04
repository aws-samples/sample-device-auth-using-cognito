import {
  DEVICE_CODE_PATTERN,
  formatUserCode,
  generateDeviceCode,
  generateUserCode,
  hashDeviceCode,
  parseUserCode,
} from '../crypto';
import { ApiError } from '../errors';
import { DeviceAuthHooks, TokenIssueContext } from '../hooks';
import { logger } from '../logger';
import {
  AuthMethod,
  AuthenticatedUser,
  DeviceAuthRecord,
  DeviceAuthStatus,
  DeviceCodeResponse,
  TokenSet,
  codeKey,
  deviceKey,
} from '../models';
import { DeviceAuthStore } from '../store/device-auth.store';
import { TokenIssuer } from './cognito-token.service';
import { FederatedTokenExchanger, issuerForUserPool, readIdTokenFromTokenEndpoint } from './federated-token.service';
import { TokenVault } from './kms-token-vault';
import { authMethodFor } from './user-type';

export interface DeviceAuthSettings {
  userPoolId: string;
  deviceClientId: string;
  verificationUri: string;
  deviceCodeTtlSeconds: number;
  pollIntervalSeconds: number;
  cleanupTtlSeconds: number;
}

/** Present only when federated users are enabled. */
export interface FederatedDependencies {
  exchanger: FederatedTokenExchanger;
  vault: TokenVault;
}

export interface DeviceAuthDependencies {
  store: DeviceAuthStore;
  /** NATIVE path: mints tokens with CUSTOM_AUTH. */
  tokenIssuer: TokenIssuer;
  /** FEDERATED path. Without it, federated users cannot approve devices. */
  federated?: FederatedDependencies;
  settings: DeviceAuthSettings;
  hooks?: DeviceAuthHooks;
  /** Returns epoch milliseconds. Replace in tests. */
  now?: () => number;
}

export interface DeviceCodeRequest {
  clientId: string;
  /** Stable device identifier. When set, a new code supersedes the device's previous code. */
  deviceId?: string;
  deviceName?: string;
}

export interface TokenRequest {
  clientId: string;
  deviceCode: string;
}

export interface DenyRequest {
  userCode: string;
  user: AuthenticatedUser;
}

export interface ApproveRequest extends DenyRequest {
  deviceName?: string;
  /**
   * FEDERATED users only: an authorization code that the user's app obtained from the Cognito
   * authorize endpoint for the device client, with PKCE.
   */
  authorizationCode?: string;
  /** FEDERATED users only: the PKCE code verifier for `authorizationCode`. */
  codeVerifier?: string;
}

/** RFC 8628 section 3.5: add 5 seconds to the interval each time the device polls too fast. */
const SLOW_DOWN_STEP_SECONDS = 5;
const MAX_ATTEMPTS = 3;
const USER_CODE_ATTEMPTS = 5;

export class DeviceAuthService {
  private readonly store: DeviceAuthStore;
  private readonly tokenIssuer: TokenIssuer;
  private readonly federated?: FederatedDependencies;
  private readonly settings: DeviceAuthSettings;
  private readonly hooks: DeviceAuthHooks;
  private readonly now: () => number;

  constructor(deps: DeviceAuthDependencies) {
    this.store = deps.store;
    this.tokenIssuer = deps.tokenIssuer;
    this.federated = deps.federated;
    this.settings = deps.settings;
    this.hooks = deps.hooks ?? {};
    this.now = deps.now ?? Date.now;
  }

  /** RFC 8628 section 3.1 and 3.2: the device asks for a device code and a user code. */
  async requestDeviceCode(request: DeviceCodeRequest): Promise<DeviceCodeResponse> {
    this.assertClient(request.clientId);

    const nowSeconds = this.nowSeconds();
    const deviceCode = generateDeviceCode();
    const userCode = await this.generateUniqueUserCode(nowSeconds);
    const expiresAt = nowSeconds + this.settings.deviceCodeTtlSeconds;

    const record: DeviceAuthRecord = {
      pk: codeKey(hashDeviceCode(deviceCode)),
      recordType: 'DEVICE_CODE',
      userCode,
      clientId: request.clientId,
      ...(request.deviceId && { deviceId: request.deviceId }),
      ...(request.deviceName && { deviceName: request.deviceName }),
      status: DeviceAuthStatus.PENDING,
      interval: this.settings.pollIntervalSeconds,
      createdAt: new Date(nowSeconds * 1000).toISOString(),
      expiresAt,
      ttl: expiresAt + this.settings.cleanupTtlSeconds,
    };

    if (!request.deviceId) {
      await this.store.createCode(record);
    } else {
      await this.replaceDeviceCode(record, request.deviceId);
    }

    logger.info('Device code issued', { hasDeviceId: Boolean(request.deviceId) });

    const formatted = formatUserCode(userCode);
    return {
      device_code: deviceCode,
      user_code: formatted,
      verification_uri: this.settings.verificationUri,
      verification_uri_complete: `${this.settings.verificationUri}?user_code=${encodeURIComponent(formatted)}`,
      expires_in: this.settings.deviceCodeTtlSeconds,
      interval: this.settings.pollIntervalSeconds,
    };
  }

  /** RFC 8628 section 3.4 and 3.5: the device polls until the user decides. */
  async pollToken(request: TokenRequest): Promise<TokenSet> {
    this.assertClient(request.clientId);
    if (!DEVICE_CODE_PATTERN.test(request.deviceCode)) {
      throw ApiError.invalidGrant();
    }

    const pk = codeKey(hashDeviceCode(request.deviceCode));
    const nowMillis = this.now();
    const record = await this.store.touchForPoll(pk, nowMillis);

    if (!record || record.clientId !== request.clientId) {
      throw ApiError.invalidGrant();
    }
    if (Math.floor(nowMillis / 1000) >= record.expiresAt) {
      throw new ApiError(400, 'expired_token', 'The device code has expired');
    }

    switch (record.status) {
      case DeviceAuthStatus.SUPERSEDED:
        throw new ApiError(400, 'expired_token', 'A newer device code was issued for this device');
      case DeviceAuthStatus.DENIED:
        throw new ApiError(400, 'access_denied', 'The user denied the request');
      case DeviceAuthStatus.REDEEMED:
        throw ApiError.invalidGrant('The device code was already used');
      case DeviceAuthStatus.PENDING:
        // touchForPoll returns the previous value, so this compares against the previous poll.
        if (record.lastPolledAt !== undefined && nowMillis - record.lastPolledAt < record.interval * 1000) {
          await this.store.increaseInterval(pk, SLOW_DOWN_STEP_SECONDS);
          throw new ApiError(400, 'slow_down', 'Polling too frequently');
        }
        throw new ApiError(400, 'authorization_pending', 'The user has not approved the request yet');
      case DeviceAuthStatus.APPROVED:
        return record.authMethod === AuthMethod.FEDERATED
          ? this.collectFederatedTokens(record)
          : this.issueNativeTokens(record, request.deviceCode);
      default:
        throw ApiError.server();
    }
  }

  /**
   * The signed-in user approves the request that shows this user code.
   * The user type decides how the device will get its tokens.
   */
  async approve(request: ApproveRequest): Promise<void> {
    const record = await this.findPendingRecord(request.userCode);
    const authMethod = authMethodFor(request.user, this.settings.userPoolId);

    if (authMethod === AuthMethod.NATIVE) {
      await this.approveNative(record, request);
    } else {
      await this.approveFederated(record, request);
    }
    logger.info('Device authorization approved', { authMethod });
  }

  /** The signed-in user rejects the request that shows this user code. Works the same for both user types. */
  async deny(request: DenyRequest): Promise<void> {
    const record = await this.findPendingRecord(request.userCode);
    const decided = await this.store.decide({
      pk: record.pk,
      decision: 'DENIED',
      userId: request.user.userId,
      username: request.user.username,
      nowEpochSeconds: this.nowSeconds(),
    });
    if (!decided) {
      throw ApiError.invalidUserCode();
    }
    logger.info('Device authorization denied');
  }

  /** NATIVE: record the approval only. Tokens are minted with CUSTOM_AUTH when the device polls. */
  private async approveNative(record: DeviceAuthRecord, request: ApproveRequest): Promise<void> {
    if (request.authorizationCode || request.codeVerifier) {
      throw ApiError.invalidRequest('authorization_code and code_verifier are only accepted for federated users');
    }
    const decided = await this.store.decide({
      pk: record.pk,
      decision: 'APPROVED',
      authMethod: AuthMethod.NATIVE,
      userId: request.user.userId,
      username: request.user.username,
      deviceName: request.deviceName,
      nowEpochSeconds: this.nowSeconds(),
    });
    if (!decided) {
      throw ApiError.invalidUserCode();
    }
  }

  /**
   * FEDERATED: Cognito cannot run CUSTOM_AUTH for a user who is not linked to a local user, so tokens
   * come from the authorization code that the user's app obtained for the device client. The code is
   * exchanged now, while the approver is present, so a failure is reported to the approver and no
   * replayable code is stored. The tokens wait sealed with KMS until the device collects them.
   */
  private async approveFederated(record: DeviceAuthRecord, request: ApproveRequest): Promise<void> {
    if (!this.federated) {
      throw new ApiError(400, 'invalid_request', 'Federated users cannot approve devices on this deployment');
    }
    if (!request.authorizationCode || !request.codeVerifier) {
      throw ApiError.invalidRequest('Federated users must send authorization_code and code_verifier');
    }

    await this.hooks.beforeTokenIssue?.(
      this.issueContext(record, AuthMethod.FEDERATED, request.user.userId, request.user.username, request.deviceName),
    );

    const tokens = await this.federated.exchanger.exchange(request.authorizationCode, request.codeVerifier);

    try {
      this.assertTokensBelongTo(tokens, request.user);
    } catch (error) {
      await this.federated.exchanger.revoke(tokens.refreshToken);
      throw error;
    }

    const sealedTokens = await this.federated.vault.seal(tokens, record.pk);
    const decided = await this.store.decide({
      pk: record.pk,
      decision: 'APPROVED',
      authMethod: AuthMethod.FEDERATED,
      sealedTokens,
      userId: request.user.userId,
      username: request.user.username,
      deviceName: request.deviceName,
      nowEpochSeconds: this.nowSeconds(),
    });
    if (!decided) {
      // Someone else decided first, or the code expired during the exchange.
      await this.federated.exchanger.revoke(tokens.refreshToken);
      throw ApiError.invalidUserCode();
    }
  }

  /**
   * The authorization code must belong to the user who is approving, and must have been issued to the
   * device client by this user pool. Without this check, a user could approve with someone else's code.
   */
  private assertTokensBelongTo(tokens: TokenSet, user: AuthenticatedUser): void {
    let claims;
    try {
      claims = readIdTokenFromTokenEndpoint(tokens.idToken);
    } catch {
      logger.error('Cognito returned an unreadable ID token');
      throw ApiError.server();
    }
    const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (
      claims.token_use !== 'id' ||
      claims.iss !== issuerForUserPool(this.settings.userPoolId) ||
      !audience.includes(this.settings.deviceClientId)
    ) {
      logger.error('Exchanged ID token does not match the device client or user pool');
      throw ApiError.server();
    }
    if (claims.sub !== user.userId) {
      logger.warn('Authorization code belongs to a different user than the approver');
      throw new ApiError(403, 'access_denied', 'The authorization code was issued to a different user');
    }
  }

  private async findPendingRecord(rawUserCode: string): Promise<DeviceAuthRecord> {
    const userCode = parseUserCode(rawUserCode);
    if (!userCode) {
      throw ApiError.invalidUserCode();
    }
    const matches = await this.store.findActiveByUserCode(userCode, this.nowSeconds());
    // Zero matches means unknown or expired. More than one is a collision that must not be resolved by guessing.
    if (matches.length !== 1) {
      throw ApiError.invalidUserCode();
    }
    return matches[0];
  }

  /** NATIVE: mint tokens with CUSTOM_AUTH. The Verify trigger redeems the code, so concurrent polls get tokens once. */
  private async issueNativeTokens(record: DeviceAuthRecord, deviceCode: string): Promise<TokenSet> {
    if (!record.decidedByUserId || !record.decidedByUsername) {
      logger.error('Approved record has no approving user');
      throw ApiError.server();
    }
    const context = this.issueContext(record, AuthMethod.NATIVE, record.decidedByUserId, record.decidedByUsername);

    await this.hooks.beforeTokenIssue?.(context);
    const tokens = await this.tokenIssuer.issue(record.decidedByUsername, deviceCode);
    await this.notifyIssued(context, tokens);
    return tokens;
  }

  /** FEDERATED: claim the sealed tokens with one conditional write, so concurrent polls get them once. */
  private async collectFederatedTokens(record: DeviceAuthRecord): Promise<TokenSet> {
    if (!this.federated || !record.decidedByUserId || !record.decidedByUsername) {
      logger.error('Federated record cannot be redeemed on this deployment');
      throw ApiError.server();
    }

    const sealed = await this.store.redeemSealed({
      pk: record.pk,
      clientId: record.clientId,
      nowEpochSeconds: this.nowSeconds(),
    });
    if (!sealed) {
      throw ApiError.invalidGrant('The device code was already used');
    }

    let tokens: TokenSet;
    try {
      tokens = await this.federated.vault.open(sealed, record.pk);
    } catch (error) {
      // The code is already spent. That is the safe direction: the device requests a new code.
      logger.error('Sealed tokens could not be opened', { errorMessage: (error as Error).message });
      throw ApiError.server();
    }

    const context = this.issueContext(record, AuthMethod.FEDERATED, record.decidedByUserId, record.decidedByUsername);
    await this.notifyIssued(context, tokens);
    return tokens;
  }

  private issueContext(
    record: DeviceAuthRecord,
    authMethod: AuthMethod,
    userId: string,
    username: string,
    deviceName = record.deviceName,
  ): TokenIssueContext {
    return {
      userId,
      username,
      clientId: record.clientId,
      authMethod,
      ...(record.deviceId && { deviceId: record.deviceId }),
      ...(deviceName && { deviceName }),
    };
  }

  private async notifyIssued(context: TokenIssueContext, tokens: TokenSet): Promise<void> {
    try {
      await this.hooks.onTokensIssued?.(context, tokens);
    } catch (error) {
      logger.error('onTokensIssued hook failed', { errorMessage: (error as Error).message });
    }
  }

  /**
   * Stores the record as the device's only active code. A conflict means another request for the same
   * device won the race, so reload the guard and try again.
   */
  private async replaceDeviceCode(record: DeviceAuthRecord, deviceId: string): Promise<void> {
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
      const guard = await this.store.getDeviceGuard(deviceId);
      const previous = guard ? await this.store.getByPk(guard.activePk) : null;
      if (await this.store.replaceActiveCode(record, guard, previous)) {
        return;
      }
    }
    logger.warn('Could not replace the active device code', { guardKey: deviceKey(deviceId) });
    throw ApiError.unavailable();
  }

  private async generateUniqueUserCode(nowSeconds: number): Promise<string> {
    for (let attempt = 0; attempt < USER_CODE_ATTEMPTS; attempt++) {
      const candidate = generateUserCode();
      const existing = await this.store.findActiveByUserCode(candidate, nowSeconds);
      if (existing.length === 0) {
        return candidate;
      }
    }
    throw ApiError.unavailable();
  }

  private assertClient(clientId: string): void {
    if (clientId !== this.settings.deviceClientId) {
      throw ApiError.invalidClient();
    }
  }

  private nowSeconds(): number {
    return Math.floor(this.now() / 1000);
  }
}
