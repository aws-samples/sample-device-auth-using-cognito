import { ApiError } from '../../src/errors';
import { SealedTokens, TokenSet } from '../../src/models';
import { FederatedTokenExchanger, issuerForUserPool } from '../../src/services/federated-token.service';
import { TokenVault } from '../../src/services/kms-token-vault';

export const USER_POOL_ID = 'eu-west-1_TestPool';

/** Builds an unsigned JWT. The service reads ID tokens from the token endpoint without checking signatures. */
export function fakeJwt(claims: Record<string, unknown>): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${encode({ alg: 'none' })}.${encode(claims)}.sig`;
}

interface IssuedCode {
  sub: string;
  codeVerifier: string;
  /** Overrides for the ID token claims, to simulate a token for another client or pool. */
  claims?: Record<string, unknown>;
}

/** Stands in for the Cognito token and revocation endpoints. Codes work once, like real codes. */
export class FakeExchanger implements FederatedTokenExchanger {
  private readonly codes = new Map<string, IssuedCode>();
  readonly revoked: string[] = [];
  exchanges = 0;

  constructor(private readonly deviceClientId: string) {}

  /** Simulates the user's app completing /oauth2/authorize for the device client. */
  issueCode(code: string, issued: IssuedCode): void {
    this.codes.set(code, issued);
  }

  async exchange(authorizationCode: string, codeVerifier: string): Promise<TokenSet> {
    this.exchanges++;
    const issued = this.codes.get(authorizationCode);
    this.codes.delete(authorizationCode);
    if (!issued || issued.codeVerifier !== codeVerifier) {
      throw ApiError.invalidRequest('The authorization code or code verifier is invalid or expired');
    }
    const idToken = fakeJwt({
      sub: issued.sub,
      aud: this.deviceClientId,
      iss: issuerForUserPool(USER_POOL_ID),
      token_use: 'id',
      ...issued.claims,
    });
    return {
      accessToken: `fed-access-${issued.sub}`,
      idToken,
      refreshToken: `fed-refresh-${issued.sub}-${authorizationCode}`,
      expiresIn: 3600,
    };
  }

  async revoke(refreshToken: string): Promise<void> {
    this.revoked.push(refreshToken);
  }
}

/** Reversible stand-in for KMS envelope encryption that still enforces the record binding. */
export class FakeVault implements TokenVault {
  async seal(tokens: TokenSet, recordKey: string): Promise<SealedTokens> {
    return {
      version: 1,
      encryptedKey: Buffer.from(recordKey).toString('base64'),
      iv: 'iv',
      tag: 'tag',
      ciphertext: Buffer.from(JSON.stringify(tokens)).toString('base64'),
    };
  }

  async open(sealed: SealedTokens, recordKey: string): Promise<TokenSet> {
    if (Buffer.from(sealed.encryptedKey, 'base64').toString() !== recordKey) {
      throw new Error('Record binding mismatch');
    }
    return JSON.parse(Buffer.from(sealed.ciphertext, 'base64').toString()) as TokenSet;
  }
}
