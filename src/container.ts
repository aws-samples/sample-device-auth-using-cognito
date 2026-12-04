import { CognitoIdentityProviderClient } from '@aws-sdk/client-cognito-identity-provider';
import { KMSClient } from '@aws-sdk/client-kms';
import { loadApiConfig } from './config';
import { DeviceAuthHooks } from './hooks';
import { CognitoTokenService } from './services/cognito-token.service';
import { DeviceAuthService, FederatedDependencies } from './services/device-auth.service';
import { CognitoOAuthTokenService } from './services/federated-token.service';
import { KmsTokenVault } from './services/kms-token-vault';
import { getStore } from './store/store-factory';

/**
 * Register your own hooks here (device limits, session records, events).
 * See `DeviceAuthHooks` and the "Extending the pattern" section of the README.
 */
const hooks: DeviceAuthHooks = {};

let service: DeviceAuthService | undefined;

/** Created on first use and reused across invocations of the same Lambda container. */
export function getDeviceAuthService(): DeviceAuthService {
  if (!service) {
    const config = loadApiConfig();

    const federated: FederatedDependencies | undefined = config.federation && {
      exchanger: new CognitoOAuthTokenService({
        cognitoDomain: config.federation.cognitoDomain,
        clientId: config.deviceClientId,
        redirectUri: config.federation.redirectUri,
      }),
      vault: new KmsTokenVault(new KMSClient({}), config.federation.tokenKmsKeyId),
    };

    service = new DeviceAuthService({
      store: getStore(),
      tokenIssuer: new CognitoTokenService(new CognitoIdentityProviderClient({}), {
        userPoolId: config.userPoolId,
        clientId: config.deviceClientId,
      }),
      federated,
      settings: config,
      hooks,
    });
  }
  return service;
}
