import {
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
  QueryCommand,
  TransactWriteCommand,
  TransactWriteCommandInput,
  UpdateCommand,
} from '@aws-sdk/lib-dynamodb';
import { AuthMethod, DeviceAuthRecord, DeviceAuthStatus, DeviceGuard, SealedTokens, deviceKey } from '../models';
import { DecisionInput, DeviceAuthStore, RedeemInput, RedeemSealedInput } from './device-auth.store';

export const USER_CODE_INDEX = 'userCode-index';

/**
 * Single-table layout, partition key `pk` only:
 *   CODE#<sha256(deviceCode)>  one item per device authorization request
 *   DEVICE#<deviceId>          guard item that names the active code of a device
 * `userCode-index` is a GSI on `userCode`. Guard items have no `userCode`, so they are not indexed.
 */
export class DynamoDeviceAuthStore implements DeviceAuthStore {
  constructor(
    private readonly client: DynamoDBDocumentClient,
    private readonly tableName: string,
  ) {}

  async createCode(record: DeviceAuthRecord): Promise<void> {
    await this.client.send(
      new PutCommand({
        TableName: this.tableName,
        Item: record,
        ConditionExpression: 'attribute_not_exists(pk)',
      }),
    );
  }

  async getDeviceGuard(deviceId: string): Promise<DeviceGuard | null> {
    const result = await this.client.send(
      new GetCommand({
        TableName: this.tableName,
        Key: { pk: deviceKey(deviceId) },
        ConsistentRead: true,
      }),
    );
    return (result.Item as DeviceGuard | undefined) ?? null;
  }

  async getByPk(pk: string): Promise<DeviceAuthRecord | null> {
    const result = await this.client.send(
      new GetCommand({ TableName: this.tableName, Key: { pk }, ConsistentRead: true }),
    );
    return (result.Item as DeviceAuthRecord | undefined) ?? null;
  }

  async replaceActiveCode(
    record: DeviceAuthRecord,
    guard: DeviceGuard | null,
    previous: DeviceAuthRecord | null,
  ): Promise<boolean> {
    if (!record.deviceId) {
      throw new Error('replaceActiveCode requires a record with a deviceId');
    }

    const newGuard: DeviceGuard = {
      pk: deviceKey(record.deviceId),
      recordType: 'DEVICE_GUARD',
      activePk: record.pk,
      expiresAt: record.expiresAt,
      ttl: record.ttl,
    };

    const items: NonNullable<TransactWriteCommandInput['TransactItems']> = [
      {
        Put: {
          TableName: this.tableName,
          Item: record,
          ConditionExpression: 'attribute_not_exists(pk)',
        },
      },
      guard
        ? {
            Put: {
              TableName: this.tableName,
              Item: newGuard,
              // Fails if another request replaced the code after we read the guard.
              ConditionExpression: 'activePk = :previousPk',
              ExpressionAttributeValues: { ':previousPk': guard.activePk },
            },
          }
        : {
            Put: {
              TableName: this.tableName,
              Item: newGuard,
              ConditionExpression: 'attribute_not_exists(pk)',
            },
          },
    ];

    // Only a code that can still be redeemed needs to be marked. The condition pins the status we
    // observed, so a concurrent approval or redemption cancels the transaction instead of being lost.
    if (
      previous &&
      (previous.status === DeviceAuthStatus.PENDING || previous.status === DeviceAuthStatus.APPROVED)
    ) {
      items.push({
        Update: {
          TableName: this.tableName,
          Key: { pk: previous.pk },
          // Sealed tokens of an approved federated request must not outlive the request.
          UpdateExpression: 'SET #status = :superseded, #ttl = :ttl REMOVE sealedTokens',
          ConditionExpression: '#status = :observed',
          ExpressionAttributeNames: { '#status': 'status', '#ttl': 'ttl' },
          ExpressionAttributeValues: {
            ':superseded': DeviceAuthStatus.SUPERSEDED,
            ':observed': previous.status,
            ':ttl': record.ttl,
          },
        },
      });
    }

    try {
      await this.client.send(new TransactWriteCommand({ TransactItems: items }));
      return true;
    } catch (error) {
      if (isTransactionConflict(error)) {
        return false;
      }
      throw error;
    }
  }

  async findActiveByUserCode(userCode: string, nowEpochSeconds: number): Promise<DeviceAuthRecord[]> {
    const result = await this.client.send(
      new QueryCommand({
        TableName: this.tableName,
        IndexName: USER_CODE_INDEX,
        KeyConditionExpression: 'userCode = :userCode',
        FilterExpression: '#status = :pending AND expiresAt > :now',
        ExpressionAttributeNames: { '#status': 'status' },
        ExpressionAttributeValues: {
          ':userCode': userCode,
          ':pending': DeviceAuthStatus.PENDING,
          ':now': nowEpochSeconds,
        },
      }),
    );
    return (result.Items ?? []) as DeviceAuthRecord[];
  }

  async touchForPoll(pk: string, nowEpochMillis: number): Promise<DeviceAuthRecord | null> {
    try {
      const result = await this.client.send(
        new UpdateCommand({
          TableName: this.tableName,
          Key: { pk },
          UpdateExpression: 'SET lastPolledAt = :now',
          ConditionExpression: 'attribute_exists(pk)',
          ExpressionAttributeValues: { ':now': nowEpochMillis },
          ReturnValues: 'ALL_OLD',
        }),
      );
      return (result.Attributes as DeviceAuthRecord | undefined) ?? null;
    } catch (error) {
      if (isConditionalFailure(error)) {
        return null;
      }
      throw error;
    }
  }

  async increaseInterval(pk: string, seconds: number): Promise<void> {
    await this.client.send(
      new UpdateCommand({
        TableName: this.tableName,
        Key: { pk },
        UpdateExpression: 'SET #interval = #interval + :step',
        ConditionExpression: 'attribute_exists(pk)',
        ExpressionAttributeNames: { '#interval': 'interval' },
        ExpressionAttributeValues: { ':step': seconds },
      }),
    );
  }

  async decide(input: DecisionInput): Promise<boolean> {
    const values: Record<string, unknown> = {
      ':decision': input.decision,
      ':pending': DeviceAuthStatus.PENDING,
      ':userId': input.userId,
      ':username': input.username,
      ':at': new Date(input.nowEpochSeconds * 1000).toISOString(),
      ':now': input.nowEpochSeconds,
    };
    let update =
      'SET #status = :decision, decidedByUserId = :userId, decidedByUsername = :username, decidedAt = :at';

    if (input.decision === 'APPROVED') {
      if (input.authMethod === AuthMethod.FEDERATED && !input.sealedTokens) {
        throw new Error('A federated approval requires sealed tokens');
      }
      update += ', authMethod = :authMethod';
      values[':authMethod'] = input.authMethod;
      if (input.sealedTokens) {
        update += ', sealedTokens = :sealedTokens';
        values[':sealedTokens'] = input.sealedTokens;
      }
      if (input.deviceName) {
        update += ', deviceName = :deviceName';
        values[':deviceName'] = input.deviceName;
      }
    }

    return this.conditionalUpdate({
      TableName: this.tableName,
      Key: { pk: input.pk },
      UpdateExpression: update,
      ConditionExpression: '#status = :pending AND expiresAt > :now',
      ExpressionAttributeNames: { '#status': 'status' },
      ExpressionAttributeValues: values,
    });
  }

  async redeem(input: RedeemInput): Promise<boolean> {
    return this.conditionalUpdate({
      TableName: this.tableName,
      Key: { pk: input.pk },
      UpdateExpression: 'SET #status = :redeemed, redeemedAt = :at',
      ConditionExpression:
        '#status = :approved AND authMethod = :native AND decidedByUserId = :userId AND clientId = :clientId AND expiresAt > :now',
      ExpressionAttributeNames: { '#status': 'status' },
      ExpressionAttributeValues: {
        ':redeemed': DeviceAuthStatus.REDEEMED,
        ':approved': DeviceAuthStatus.APPROVED,
        ':native': AuthMethod.NATIVE,
        ':userId': input.userId,
        ':clientId': input.clientId,
        ':now': input.nowEpochSeconds,
        ':at': new Date(input.nowEpochSeconds * 1000).toISOString(),
      },
    });
  }

  async redeemSealed(input: RedeemSealedInput): Promise<SealedTokens | null> {
    try {
      const result = await this.client.send(
        new UpdateCommand({
          TableName: this.tableName,
          Key: { pk: input.pk },
          UpdateExpression: 'SET #status = :redeemed, redeemedAt = :at REMOVE sealedTokens',
          ConditionExpression:
            '#status = :approved AND authMethod = :federated AND clientId = :clientId AND expiresAt > :now AND attribute_exists(sealedTokens)',
          ExpressionAttributeNames: { '#status': 'status' },
          ExpressionAttributeValues: {
            ':redeemed': DeviceAuthStatus.REDEEMED,
            ':approved': DeviceAuthStatus.APPROVED,
            ':federated': AuthMethod.FEDERATED,
            ':clientId': input.clientId,
            ':now': input.nowEpochSeconds,
            ':at': new Date(input.nowEpochSeconds * 1000).toISOString(),
          },
          ReturnValues: 'ALL_OLD',
        }),
      );
      return ((result.Attributes as DeviceAuthRecord | undefined)?.sealedTokens) ?? null;
    } catch (error) {
      if (isConditionalFailure(error)) {
        return null;
      }
      throw error;
    }
  }

  private async conditionalUpdate(input: ConstructorParameters<typeof UpdateCommand>[0]): Promise<boolean> {
    try {
      await this.client.send(new UpdateCommand(input));
      return true;
    } catch (error) {
      if (isConditionalFailure(error)) {
        return false;
      }
      throw error;
    }
  }
}

function isConditionalFailure(error: unknown): boolean {
  return error instanceof Error && error.name === 'ConditionalCheckFailedException';
}

/** True when a transaction was cancelled because a condition failed or another transaction touched the same item. */
function isTransactionConflict(error: unknown): boolean {
  if (!(error instanceof Error) || error.name !== 'TransactionCanceledException') {
    return false;
  }
  const reasons = (error as { CancellationReasons?: { Code?: string }[] }).CancellationReasons ?? [];
  return reasons.some((reason) => reason.Code === 'ConditionalCheckFailed' || reason.Code === 'TransactionConflict');
}
