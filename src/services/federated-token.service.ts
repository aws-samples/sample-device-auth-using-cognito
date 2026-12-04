import { ApiError } from '../errors';
import { logger } from '../logger';
import { TokenSet } from '../models';

/** Turns an authorization code for the device client into tokens, and revokes tokens that must not be used. */
export interface FederatedTokenExchanger {
  exchange(authorizationCode: string, codeVerifier: string): Promise<TokenSet>;
  revoke(refreshToken: string): Promise<void>;
}

export interface CognitoOAuthOptions {
  /** `https://<prefix>.auth.<region>.amazoncognito.com` or your custom domain. */
  cognitoDomain: string;
  /** The device app client. It is public, so PKCE replaces the client secret. */
  clientId: string;
  redirectUri: string;
  /** Replace in tests. */
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

interface TokenEndpointResponse {
  access_token?: string;
  id_token?: string;
  refresh_token?: string;
  expires_in?: number;
  error?: string;
}

/**
 * Calls the Cognito OAuth 2.0 token and revocation endpoints for the device client.
 *
 * The user's app starts the authorization code grant with PKCE against the device client
 * (`/oauth2/authorize?client_id=<device client>&identity_provider=<IdP>&code_challenge=...`), so the
 * resulting tokens belong to the device client, the same as tokens from the native path.
 */
export class CognitoOAuthTokenService implements FederatedTokenExchanger {
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;

  constructor(private readonly options: CognitoOAuthOptions) {
    this.fetchFn = options.fetchFn ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 5000;
  }

  async exchange(authorizationCode: string, codeVerifier: string): Promise<TokenSet> {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: this.options.clientId,
      code: authorizationCode,
      code_verifier: codeVerifier,
      redirect_uri: this.options.redirectUri,
    });

    let response: Response;
    try {
      response = await this.post('/oauth2/token', body);
    } catch (error) {
      logger.error('Cognito token endpoint unreachable', { errorMessage: (error as Error).message });
      throw ApiError.unavailable();
    }

    const payload = (await response.json().catch(() => ({}))) as TokenEndpointResponse;
    if (!response.ok) {
      // invalid_grant covers an expired, reused or mismatched code, or a wrong code_verifier.
      logger.warn('Authorization code exchange rejected', { status: response.status, error: payload.error });
      if (response.status >= 500 || response.status === 429) {
        throw ApiError.unavailable();
      }
      throw ApiError.invalidRequest('The authorization code or code verifier is invalid or expired');
    }

    if (!payload.access_token || !payload.id_token || !payload.refresh_token) {
      logger.error('Cognito token endpoint returned an incomplete token set');
      throw ApiError.server();
    }
    return {
      accessToken: payload.access_token,
      idToken: payload.id_token,
      refreshToken: payload.refresh_token,
      expiresIn: payload.expires_in ?? 3600,
    };
  }

  /** Revoking the refresh token also invalidates the access and ID tokens issued with it. Best effort. */
  async revoke(refreshToken: string): Promise<void> {
    try {
      const response = await this.post(
        '/oauth2/revoke',
        new URLSearchParams({ token: refreshToken, client_id: this.options.clientId }),
      );
      if (!response.ok) {
        logger.error('Token revocation failed', { status: response.status });
      }
    } catch (error) {
      logger.error('Token revocation failed', { errorMessage: (error as Error).message });
    }
  }

  private post(path: string, body: URLSearchParams): Promise<Response> {
    return this.fetchFn(`${this.options.cognitoDomain}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
  }
}

/** Claims this API reads from an ID token. */
export interface IdTokenClaims {
  sub?: unknown;
  aud?: unknown;
  iss?: unknown;
  token_use?: unknown;
}

/**
 * Reads the payload of an ID token without checking the signature. Use this only for a token received
 * directly from the Cognito token endpoint over TLS, where the server is authenticated by the connection
 * (OpenID Connect Core 1.0, section 3.1.3.7). Never use it for a token supplied by a caller.
 */
export function readIdTokenFromTokenEndpoint(idToken: string): IdTokenClaims {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed ID token');
  }
  const claims: unknown = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  if (claims === null || typeof claims !== 'object') {
    throw new Error('Malformed ID token payload');
  }
  return claims as IdTokenClaims;
}

/** `us-east-1_AbC123` becomes `https://cognito-idp.us-east-1.amazonaws.com/us-east-1_AbC123`. */
export function issuerForUserPool(userPoolId: string): string {
  const region = userPoolId.split('_')[0];
  return `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
}
