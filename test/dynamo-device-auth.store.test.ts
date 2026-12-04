import {
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
  QueryCommand,
  TransactWriteCommand,
  UpdateCommand,
} from '@aws-sdk/lib-dynamodb';
import { mockClient } from 'aws-sdk-client-mock';
import { AuthMethod, DeviceAuthRecord, DeviceAuthStatus, DeviceGuard, SealedTokens } from '../src/models';
import { DynamoDeviceAuthStore, USER_CODE_INDEX } from '../src/store/dynamo-device-auth.store';

const ddb = mockClient(DynamoDBDocumentClient);
const store = new DynamoDeviceAuthStore(ddb as unknown as DynamoDBDocumentClient, 'table');

const record = (overrides: Partial<DeviceAuthRecord> = {}): DeviceAuthRecord => ({
  pk: 'CODE#new',
  recordType: 'DEVICE_CODE',
  userCode: 'ABCD2345',
  clientId: 'client',
  deviceId: 'vin-1',
  status: DeviceAuthStatus.PENDING,
  interval: 5,
  createdAt: '2025-01-01T12:00:00.000Z',
  expiresAt: 1000,
  ttl: 2000,
  ...overrides,
});

const guard: DeviceGuard = { pk: 'DEVICE#vin-1', recordType: 'DEVICE_GUARD', activePk: 'CODE#old', expiresAt: 900, ttl: 1900 };

function conditionalFailure(): Error {
  const error = new Error('conditional');
  error.name = 'ConditionalCheckFailedException';
  return error;
}

function transactionCancelled(...codes: string[]): Error {
  const error = new Error('cancelled') as Error & { CancellationReasons: { Code: string }[] };
  error.name = 'TransactionCanceledException';
  error.CancellationReasons = codes.map((Code) => ({ Code }));
  return error;
}

beforeEach(() => ddb.reset());

describe('createCode', () => {
  it('refuses to overwrite an existing item', async () => {
    ddb.on(PutCommand).resolves({});
    await store.createCode(record());
    expect(ddb.commandCalls(PutCommand)[0].args[0].input).toMatchObject({
      TableName: 'table',
      ConditionExpression: 'attribute_not_exists(pk)',
    });
  });
});

describe('reads', () => {
  it('reads the device guard and the record with strong consistency', async () => {
    ddb.on(GetCommand).resolves({ Item: guard });
    await expect(store.getDeviceGuard('vin-1')).resolves.toEqual(guard);
    await store.getByPk('CODE#old');

    const [first, second] = ddb.commandCalls(GetCommand).map((c) => c.args[0].input);
    expect(first).toMatchObject({ Key: { pk: 'DEVICE#vin-1' }, ConsistentRead: true });
    expect(second).toMatchObject({ Key: { pk: 'CODE#old' }, ConsistentRead: true });
  });

  it('returns null when nothing is stored', async () => {
    ddb.on(GetCommand).resolves({});
    await expect(store.getDeviceGuard('x')).resolves.toBeNull();
    await expect(store.getByPk('x')).resolves.toBeNull();
  });

  it('queries the user code index for pending, unexpired records only', async () => {
    ddb.on(QueryCommand).resolves({ Items: [record()] });
    await expect(store.findActiveByUserCode('ABCD2345', 500)).resolves.toHaveLength(1);

    expect(ddb.commandCalls(QueryCommand)[0].args[0].input).toMatchObject({
      IndexName: USER_CODE_INDEX,
      KeyConditionExpression: 'userCode = :userCode',
      FilterExpression: '#status = :pending AND expiresAt > :now',
      ExpressionAttributeValues: { ':userCode': 'ABCD2345', ':pending': 'PENDING', ':now': 500 },
    });
  });
});

describe('replaceActiveCode', () => {
  it('creates the first code with a guard that must not exist', async () => {
    ddb.on(TransactWriteCommand).resolves({});

    await expect(store.replaceActiveCode(record(), null, null)).resolves.toBe(true);

    const items = ddb.commandCalls(TransactWriteCommand)[0].args[0].input.TransactItems ?? [];
    expect(items).toHaveLength(2);
    expect(items[0].Put).toMatchObject({ ConditionExpression: 'attribute_not_exists(pk)' });
    expect(items[1].Put).toMatchObject({
      ConditionExpression: 'attribute_not_exists(pk)',
      Item: { pk: 'DEVICE#vin-1', activePk: 'CODE#new', recordType: 'DEVICE_GUARD' },
    });
  });

  it('replaces the guard only if it still points at the code we read, and supersedes a pending code', async () => {
    ddb.on(TransactWriteCommand).resolves({});
    const previous = record({ pk: 'CODE#old', status: DeviceAuthStatus.PENDING });

    await store.replaceActiveCode(record(), guard, previous);

    const items = ddb.commandCalls(TransactWriteCommand)[0].args[0].input.TransactItems ?? [];
    expect(items).toHaveLength(3);
    expect(items[1].Put).toMatchObject({
      ConditionExpression: 'activePk = :previousPk',
      ExpressionAttributeValues: { ':previousPk': 'CODE#old' },
    });
    expect(items[2].Update).toMatchObject({
      Key: { pk: 'CODE#old' },
      UpdateExpression: 'SET #status = :superseded, #ttl = :ttl REMOVE sealedTokens',
      ConditionExpression: '#status = :observed',
      ExpressionAttributeValues: { ':superseded': 'SUPERSEDED', ':observed': 'PENDING', ':ttl': 2000 },
    });
  });

  it('also supersedes an approved code that was never redeemed', async () => {
    ddb.on(TransactWriteCommand).resolves({});
    await store.replaceActiveCode(record(), guard, record({ pk: 'CODE#old', status: DeviceAuthStatus.APPROVED }));

    const items = ddb.commandCalls(TransactWriteCommand)[0].args[0].input.TransactItems ?? [];
    expect(items[2].Update?.ExpressionAttributeValues).toMatchObject({ ':observed': 'APPROVED' });
  });

  it.each([DeviceAuthStatus.REDEEMED, DeviceAuthStatus.DENIED, DeviceAuthStatus.SUPERSEDED])(
    'leaves a %s previous code untouched',
    async (status) => {
      ddb.on(TransactWriteCommand).resolves({});
      await store.replaceActiveCode(record(), guard, record({ pk: 'CODE#old', status }));
      expect(ddb.commandCalls(TransactWriteCommand)[0].args[0].input.TransactItems).toHaveLength(2);
    },
  );

  it('skips the update when the previous record was already deleted', async () => {
    ddb.on(TransactWriteCommand).resolves({});
    await store.replaceActiveCode(record(), guard, null);
    expect(ddb.commandCalls(TransactWriteCommand)[0].args[0].input.TransactItems).toHaveLength(2);
  });

  it.each([['ConditionalCheckFailed'], ['TransactionConflict']])('returns false on %s', async (code) => {
    ddb.on(TransactWriteCommand).rejects(transactionCancelled('None', code));
    await expect(store.replaceActiveCode(record(), guard, null)).resolves.toBe(false);
  });

  it('rethrows other failures', async () => {
    ddb.on(TransactWriteCommand).rejects(transactionCancelled('ValidationError'));
    await expect(store.replaceActiveCode(record(), guard, null)).rejects.toThrow('cancelled');

    ddb.on(TransactWriteCommand).rejects(new Error('boom'));
    await expect(store.replaceActiveCode(record(), guard, null)).rejects.toThrow('boom');
  });

  it('requires a device id', async () => {
    await expect(store.replaceActiveCode(record({ deviceId: undefined }), null, null)).rejects.toThrow('deviceId');
  });
});

describe('touchForPoll', () => {
  it('returns the record as it was before the poll', async () => {
    ddb.on(UpdateCommand).resolves({ Attributes: record({ lastPolledAt: 1 }) });
    const before = await store.touchForPoll('CODE#new', 99);

    expect(before?.lastPolledAt).toBe(1);
    expect(ddb.commandCalls(UpdateCommand)[0].args[0].input).toMatchObject({
      ReturnValues: 'ALL_OLD',
      ConditionExpression: 'attribute_exists(pk)',
      ExpressionAttributeValues: { ':now': 99 },
    });
  });

  it('returns null for an unknown code', async () => {
    ddb.on(UpdateCommand).rejects(conditionalFailure());
    await expect(store.touchForPoll('CODE#missing', 1)).resolves.toBeNull();
  });
});

describe('decide', () => {
  const base = { pk: 'CODE#new', userId: 'sub', username: 'alice', nowEpochSeconds: 500 };
  const native = { ...base, decision: 'APPROVED' as const, authMethod: AuthMethod.NATIVE };
  const sealed: SealedTokens = { version: 1, encryptedKey: 'k', iv: 'i', tag: 't', ciphertext: 'c' };

  it('only moves a pending, unexpired record and records the auth method', async () => {
    ddb.on(UpdateCommand).resolves({});
    await expect(store.decide({ ...native, deviceName: 'TV' })).resolves.toBe(true);

    const sent = ddb.commandCalls(UpdateCommand)[0].args[0].input;
    expect(sent.ConditionExpression).toBe('#status = :pending AND expiresAt > :now');
    expect(sent.UpdateExpression).toContain('authMethod = :authMethod');
    expect(sent.UpdateExpression).toContain('deviceName = :deviceName');
    expect(sent.UpdateExpression).not.toContain('sealedTokens');
    expect(sent.ExpressionAttributeValues).toMatchObject({
      ':decision': 'APPROVED',
      ':authMethod': 'NATIVE',
      ':userId': 'sub',
      ':now': 500,
    });
  });

  it('stores sealed tokens for a federated approval', async () => {
    ddb.on(UpdateCommand).resolves({});
    await store.decide({ ...base, decision: 'APPROVED', authMethod: AuthMethod.FEDERATED, sealedTokens: sealed });

    const sent = ddb.commandCalls(UpdateCommand)[0].args[0].input;
    expect(sent.UpdateExpression).toContain('sealedTokens = :sealedTokens');
    expect(sent.ExpressionAttributeValues).toMatchObject({ ':authMethod': 'FEDERATED', ':sealedTokens': sealed });
  });

  it('refuses a federated approval without sealed tokens', async () => {
    await expect(
      store.decide({ ...base, decision: 'APPROVED', authMethod: AuthMethod.FEDERATED }),
    ).rejects.toThrow('sealed tokens');
    expect(ddb.commandCalls(UpdateCommand)).toHaveLength(0);
  });

  it('records a denial without an auth method or device name', async () => {
    ddb.on(UpdateCommand).resolves({});
    await store.decide({ ...base, decision: 'DENIED' });

    const sent = ddb.commandCalls(UpdateCommand)[0].args[0].input;
    expect(sent.UpdateExpression).not.toContain('authMethod');
    expect(sent.UpdateExpression).not.toContain('deviceName');
    expect(sent.ExpressionAttributeValues).toMatchObject({ ':decision': 'DENIED' });
  });

  it('returns false when the condition fails and rethrows other errors', async () => {
    ddb.on(UpdateCommand).rejects(conditionalFailure());
    await expect(store.decide(native)).resolves.toBe(false);

    ddb.on(UpdateCommand).rejects(new Error('boom'));
    await expect(store.decide(native)).rejects.toThrow('boom');
  });
});

describe('redeem', () => {
  const input = { pk: 'CODE#new', userId: 'sub', clientId: 'client', nowEpochSeconds: 500 };

  it('requires approval by the same user for the same client before expiry', async () => {
    ddb.on(UpdateCommand).resolves({});
    await expect(store.redeem(input)).resolves.toBe(true);

    expect(ddb.commandCalls(UpdateCommand)[0].args[0].input).toMatchObject({
      ConditionExpression:
        '#status = :approved AND authMethod = :native AND decidedByUserId = :userId AND clientId = :clientId AND expiresAt > :now',
      ExpressionAttributeValues: expect.objectContaining({
        ':native': 'NATIVE',
        ':userId': 'sub',
        ':clientId': 'client',
        ':redeemed': 'REDEEMED',
      }),
    });
  });

  it('returns false when another caller redeemed first', async () => {
    ddb.on(UpdateCommand).rejects(conditionalFailure());
    await expect(store.redeem(input)).resolves.toBe(false);
  });
});

describe('redeemSealed', () => {
  const input = { pk: 'CODE#new', clientId: 'client', nowEpochSeconds: 500 };
  const sealed: SealedTokens = { version: 1, encryptedKey: 'k', iv: 'i', tag: 't', ciphertext: 'c' };

  it('claims an approved federated record, removes the tokens and returns them', async () => {
    ddb.on(UpdateCommand).resolves({ Attributes: { ...record(), sealedTokens: sealed } });

    await expect(store.redeemSealed(input)).resolves.toEqual(sealed);
    expect(ddb.commandCalls(UpdateCommand)[0].args[0].input).toMatchObject({
      UpdateExpression: 'SET #status = :redeemed, redeemedAt = :at REMOVE sealedTokens',
      ConditionExpression:
        '#status = :approved AND authMethod = :federated AND clientId = :clientId AND expiresAt > :now AND attribute_exists(sealedTokens)',
      ExpressionAttributeValues: expect.objectContaining({ ':federated': 'FEDERATED', ':clientId': 'client', ':now': 500 }),
      ReturnValues: 'ALL_OLD',
    });
  });

  it('returns null when another caller redeemed first', async () => {
    ddb.on(UpdateCommand).rejects(conditionalFailure());
    await expect(store.redeemSealed(input)).resolves.toBeNull();
  });

  it('rethrows other errors', async () => {
    ddb.on(UpdateCommand).rejects(new Error('boom'));
    await expect(store.redeemSealed(input)).rejects.toThrow('boom');
  });
});

describe('increaseInterval', () => {
  it('adds to the stored interval', async () => {
    ddb.on(UpdateCommand).resolves({});
    await store.increaseInterval('CODE#new', 5);
    expect(ddb.commandCalls(UpdateCommand)[0].args[0].input).toMatchObject({
      UpdateExpression: 'SET #interval = #interval + :step',
      ExpressionAttributeValues: { ':step': 5 },
    });
  });
});
