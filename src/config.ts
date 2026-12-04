export interface StoreConfig {
  tableName: string;
}

export interface ApiConfig extends StoreConfig {
  userPoolId: string;
  /** Cognito app client used by devices. Must allow ALLOW_CUSTOM_AUTH. */
  deviceClientId: string;
  /** Page where the user enters or confirms the code (RFC 8628 `verification_uri`). */
  verificationUri: string;
  deviceCodeTtlSeconds: number;
  pollIntervalSeconds: number;
  /** How long an expired or finished record stays in the table before DynamoDB TTL removes it. */
  cleanupTtlSeconds: number;
  /** Present only when federated users are enabled. */
  federation?: FederationConfig;
}

export interface FederationConfig {
  /** Cognito domain base URL, for example `https://example.auth.us-east-1.amazoncognito.com`. */
  cognitoDomain: string;
  /** Redirect URI registered on the device client that the user's app used to get the authorization code. */
  redirectUri: string;
  /** KMS key that protects tokens between approval and redemption. */
  tokenKmsKeyId: string;
}

type Env = Record<string, string | undefined>;

function requireEnv(env: Env, name: string): string {
  const value = env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable ${name}`);
  }
  return value;
}

function intEnv(env: Env, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name]?.trim();
  if (!raw) {
    return fallback;
  }
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}, got "${raw}"`);
  }
  return value;
}

export function loadStoreConfig(env: Env = process.env): StoreConfig {
  return { tableName: requireEnv(env, 'DEVICE_AUTH_TABLE') };
}

export function loadApiConfig(env: Env = process.env): ApiConfig {
  const verificationUri = requireEnv(env, 'VERIFICATION_URI');
  if (!/^https:\/\//.test(verificationUri)) {
    throw new Error('VERIFICATION_URI must start with https://');
  }
  const federation = loadFederationConfig(env);
  return {
    ...loadStoreConfig(env),
    userPoolId: requireEnv(env, 'USER_POOL_ID'),
    deviceClientId: requireEnv(env, 'DEVICE_CLIENT_ID'),
    verificationUri,
    deviceCodeTtlSeconds: intEnv(env, 'DEVICE_CODE_TTL_SECONDS', 300, 60, 1800),
    pollIntervalSeconds: intEnv(env, 'POLL_INTERVAL_SECONDS', 5, 1, 60),
    cleanupTtlSeconds: intEnv(env, 'CLEANUP_TTL_SECONDS', 86400, 60, 604800),
    ...(federation && { federation }),
  };
}

const FEDERATION_VARIABLES = ['COGNITO_DOMAIN', 'FEDERATED_REDIRECT_URI', 'TOKEN_KMS_KEY_ID'] as const;

/** All three variables enable federated users. None leaves them disabled. A partial set is a mistake. */
function loadFederationConfig(env: Env): FederationConfig | undefined {
  const present = FEDERATION_VARIABLES.filter((name) => env[name]?.trim());
  if (present.length === 0) {
    return undefined;
  }
  if (present.length !== FEDERATION_VARIABLES.length) {
    const missing = FEDERATION_VARIABLES.filter((name) => !present.includes(name));
    throw new Error(`Federated sign-in is partly configured. Missing: ${missing.join(', ')}`);
  }
  const cognitoDomain = requireEnv(env, 'COGNITO_DOMAIN').replace(/\/+$/, '');
  if (!/^https:\/\//.test(cognitoDomain)) {
    throw new Error('COGNITO_DOMAIN must start with https://');
  }
  return {
    cognitoDomain,
    redirectUri: requireEnv(env, 'FEDERATED_REDIRECT_URI'),
    tokenKmsKeyId: requireEnv(env, 'TOKEN_KMS_KEY_ID'),
  };
}
