/** Grant type value defined by RFC 8628 section 3.4. */
export const DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

/** Marker that identifies a device sign-in: sent as ClientMetadata `authType` and used as the challenge metadata. */
export const DEVICE_AUTH_TYPE = 'DEVICE_AUTH';

export const DeviceAuthStatus = {
  /** Code issued, waiting for the user to approve or deny. */
  PENDING: 'PENDING',
  /** User approved. Tokens have not been issued yet. */
  APPROVED: 'APPROVED',
  /** User denied the request. */
  DENIED: 'DENIED',
  /** Tokens were issued. The code can never be used again. */
  REDEEMED: 'REDEEMED',
  /** A newer code was issued for the same device. */
  SUPERSEDED: 'SUPERSEDED',
} as const;

export type DeviceAuthStatus = (typeof DeviceAuthStatus)[keyof typeof DeviceAuthStatus];

/**
 * How the approving user signs in, which decides how the device gets its tokens.
 * NATIVE: a local Cognito user. Tokens are minted with CUSTOM_AUTH when the device polls.
 * FEDERATED: a user from a SAML, OIDC or social IdP who is not linked to a local user.
 *   Cognito cannot run CUSTOM_AUTH for them, so the user's app obtains an authorization code for the
 *   device client, the API exchanges it at approval, and the device collects the sealed tokens.
 */
export const AuthMethod = {
  NATIVE: 'NATIVE',
  FEDERATED: 'FEDERATED',
} as const;

export type AuthMethod = (typeof AuthMethod)[keyof typeof AuthMethod];

/** A token set encrypted with a KMS data key (envelope encryption, AES-256-GCM). */
export interface SealedTokens {
  version: 1;
  /** Data key encrypted by KMS, base64. */
  encryptedKey: string;
  /** 12-byte GCM nonce, base64. */
  iv: string;
  /** GCM authentication tag, base64. */
  tag: string;
  /** Encrypted JSON of the TokenSet, base64. */
  ciphertext: string;
}

/**
 * DynamoDB item for one device authorization request.
 * The partition key is derived from a SHA-256 hash of the device code, so the
 * table never stores a value that can be replayed against the token endpoint.
 */
export interface DeviceAuthRecord {
  /** `CODE#<sha256(deviceCode)>` */
  pk: string;
  recordType: 'DEVICE_CODE';
  /** Normalized user code (8 characters, no separator). Indexed by `userCode-index`. */
  userCode: string;
  /** Cognito app client the device must present at the token endpoint. */
  clientId: string;
  /** Optional stable device identifier. Only one active code exists per device. */
  deviceId?: string;
  deviceName?: string;
  status: DeviceAuthStatus;
  /** Minimum seconds between polls. Increases by 5 each time the device polls too fast. */
  interval: number;
  /** Epoch milliseconds of the most recent poll. */
  lastPolledAt?: number;
  /** Cognito `sub` of the user who approved or denied. */
  decidedByUserId?: string;
  /** Cognito username of the user who approved or denied. Used for CUSTOM_AUTH. */
  decidedByUsername?: string;
  /** Set on approval. Selects the token path when the device polls. */
  authMethod?: AuthMethod;
  /** FEDERATED only: tokens minted at approval, removed on redemption. */
  sealedTokens?: SealedTokens;
  decidedAt?: string;
  redeemedAt?: string;
  createdAt: string;
  /** Epoch seconds after which the code is rejected. */
  expiresAt: number;
  /** Epoch seconds. DynamoDB deletes the item after this time. */
  ttl: number;
}

/** Item that points at the one active code for a device. */
export interface DeviceGuard {
  /** `DEVICE#<deviceId>` */
  pk: string;
  recordType: 'DEVICE_GUARD';
  activePk: string;
  expiresAt: number;
  ttl: number;
}

export interface TokenSet {
  accessToken: string;
  idToken: string;
  refreshToken: string;
  expiresIn: number;
}

export interface AuthenticatedUser {
  /** Cognito `sub` claim. */
  userId: string;
  /** Cognito `username` claim. */
  username: string;
  /** Cognito `cognito:groups` claim. Unlinked federated users are in the `<userPoolId>_<IdP>` group. */
  groups: string[];
}

/** RFC 8628 section 3.2 response. */
export interface DeviceCodeResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

/** RFC 6749 section 5.1 response. */
export interface TokenResponse {
  access_token: string;
  id_token: string;
  refresh_token: string;
  token_type: 'Bearer';
  expires_in: number;
}

export const codeKey = (deviceCodeHash: string): string => `CODE#${deviceCodeHash}`;
export const deviceKey = (deviceId: string): string => `DEVICE#${deviceId}`;
