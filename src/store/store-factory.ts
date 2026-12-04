import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';
import { loadStoreConfig } from '../config';
import { DeviceAuthStore } from './device-auth.store';
import { DynamoDeviceAuthStore } from './dynamo-device-auth.store';

let store: DeviceAuthStore | undefined;

/**
 * Shared by the API functions and the Cognito triggers. Created on first use and reused across invocations.
 * Kept apart from the service wiring so the triggers do not load the Cognito SDK.
 */
export function getStore(): DeviceAuthStore {
  store ??= new DynamoDeviceAuthStore(
    DynamoDBDocumentClient.from(new DynamoDBClient({}), { marshallOptions: { removeUndefinedValues: true } }),
    loadStoreConfig().tableName,
  );
  return store;
}
