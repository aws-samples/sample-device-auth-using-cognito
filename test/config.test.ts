import { loadApiConfig, loadStoreConfig } from '../src/config';

const valid = {
  DEVICE_AUTH_TABLE: 'table',
  USER_POOL_ID: 'eu-west-1_abc',
  DEVICE_CLIENT_ID: 'client',
  VERIFICATION_URI: 'https://auth.example.com/device',
};

describe('configuration', () => {
  it('applies defaults', () => {
    expect(loadApiConfig(valid)).toEqual({
      tableName: 'table',
      userPoolId: 'eu-west-1_abc',
      deviceClientId: 'client',
      verificationUri: 'https://auth.example.com/device',
      deviceCodeTtlSeconds: 300,
      pollIntervalSeconds: 5,
      cleanupTtlSeconds: 86400,
    });
  });

  it('reads overrides', () => {
    const config = loadApiConfig({ ...valid, DEVICE_CODE_TTL_SECONDS: '600', POLL_INTERVAL_SECONDS: '10' });
    expect(config.deviceCodeTtlSeconds).toBe(600);
    expect(config.pollIntervalSeconds).toBe(10);
  });

  it('fails fast on missing variables', () => {
    expect(() => loadApiConfig({ ...valid, USER_POOL_ID: '' })).toThrow('USER_POOL_ID');
    expect(() => loadStoreConfig({})).toThrow('DEVICE_AUTH_TABLE');
  });

  it('rejects a verification URI that is not https', () => {
    expect(() => loadApiConfig({ ...valid, VERIFICATION_URI: 'http://auth.example.com' })).toThrow('https');
  });

  it('rejects out-of-range numbers', () => {
    expect(() => loadApiConfig({ ...valid, DEVICE_CODE_TTL_SECONDS: '5' })).toThrow('DEVICE_CODE_TTL_SECONDS');
    expect(() => loadApiConfig({ ...valid, POLL_INTERVAL_SECONDS: 'abc' })).toThrow('POLL_INTERVAL_SECONDS');
  });

  describe('federation', () => {
    const federation = {
      COGNITO_DOMAIN: 'https://example.auth.eu-west-1.amazoncognito.com/',
      FEDERATED_REDIRECT_URI: 'myapp://device-pair',
      TOKEN_KMS_KEY_ID: 'alias/device-auth',
    };

    it('is disabled when no federation variable is set', () => {
      expect(loadApiConfig(valid).federation).toBeUndefined();
    });

    it('is enabled when all variables are set, and trims a trailing slash from the domain', () => {
      expect(loadApiConfig({ ...valid, ...federation }).federation).toEqual({
        cognitoDomain: 'https://example.auth.eu-west-1.amazoncognito.com',
        redirectUri: 'myapp://device-pair',
        tokenKmsKeyId: 'alias/device-auth',
      });
    });

    it('fails fast on a partial configuration', () => {
      expect(() => loadApiConfig({ ...valid, COGNITO_DOMAIN: federation.COGNITO_DOMAIN })).toThrow(
        'Missing: FEDERATED_REDIRECT_URI, TOKEN_KMS_KEY_ID',
      );
    });

    it('requires an https Cognito domain', () => {
      expect(() => loadApiConfig({ ...valid, ...federation, COGNITO_DOMAIN: 'http://example.com' })).toThrow('https');
    });
  });
});
