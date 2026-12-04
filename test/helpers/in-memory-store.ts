import { AuthMethod, DeviceAuthRecord, DeviceAuthStatus, DeviceGuard, SealedTokens, deviceKey } from '../../src/models';
import { DecisionInput, DeviceAuthStore, RedeemInput, RedeemSealedInput } from '../../src/store/device-auth.store';

/** Mirrors the conditions of DynamoDeviceAuthStore so service tests exercise the same rules. */
export class InMemoryStore implements DeviceAuthStore {
  readonly records = new Map<string, DeviceAuthRecord>();
  readonly guards = new Map<string, DeviceGuard>();
  /** Number of replaceActiveCode calls to reject before accepting, to simulate lost races. */
  conflictsToSimulate = 0;

  async createCode(record: DeviceAuthRecord): Promise<void> {
    if (this.records.has(record.pk)) {
      throw new Error('ConditionalCheckFailedException');
    }
    this.records.set(record.pk, { ...record });
  }

  async getDeviceGuard(deviceId: string): Promise<DeviceGuard | null> {
    return this.guards.get(deviceKey(deviceId)) ?? null;
  }

  async getByPk(pk: string): Promise<DeviceAuthRecord | null> {
    const record = this.records.get(pk);
    return record ? { ...record } : null;
  }

  async replaceActiveCode(
    record: DeviceAuthRecord,
    guard: DeviceGuard | null,
    previous: DeviceAuthRecord | null,
  ): Promise<boolean> {
    if (this.conflictsToSimulate > 0) {
      this.conflictsToSimulate--;
      return false;
    }
    const key = deviceKey(record.deviceId as string);
    const current = this.guards.get(key);
    if (guard ? current?.activePk !== guard.activePk : current !== undefined) {
      return false;
    }
    if (previous) {
      const stored = this.records.get(previous.pk);
      if (
        stored &&
        (previous.status === DeviceAuthStatus.PENDING || previous.status === DeviceAuthStatus.APPROVED)
      ) {
        if (stored.status !== previous.status) {
          return false;
        }
        stored.status = DeviceAuthStatus.SUPERSEDED;
        delete stored.sealedTokens;
      }
    }
    this.records.set(record.pk, { ...record });
    this.guards.set(key, {
      pk: key,
      recordType: 'DEVICE_GUARD',
      activePk: record.pk,
      expiresAt: record.expiresAt,
      ttl: record.ttl,
    });
    return true;
  }

  async findActiveByUserCode(userCode: string, nowEpochSeconds: number): Promise<DeviceAuthRecord[]> {
    return [...this.records.values()]
      .filter((r) => r.userCode === userCode && r.status === DeviceAuthStatus.PENDING && r.expiresAt > nowEpochSeconds)
      .map((r) => ({ ...r }));
  }

  async touchForPoll(pk: string, nowEpochMillis: number): Promise<DeviceAuthRecord | null> {
    const record = this.records.get(pk);
    if (!record) {
      return null;
    }
    const before = { ...record };
    record.lastPolledAt = nowEpochMillis;
    return before;
  }

  async increaseInterval(pk: string, seconds: number): Promise<void> {
    const record = this.records.get(pk);
    if (record) {
      record.interval += seconds;
    }
  }

  async decide(input: DecisionInput): Promise<boolean> {
    const record = this.records.get(input.pk);
    if (!record || record.status !== DeviceAuthStatus.PENDING || record.expiresAt <= input.nowEpochSeconds) {
      return false;
    }
    record.status = input.decision;
    record.decidedByUserId = input.userId;
    record.decidedByUsername = input.username;
    record.decidedAt = new Date(input.nowEpochSeconds * 1000).toISOString();
    if (input.decision === 'APPROVED') {
      record.authMethod = input.authMethod;
      if (input.sealedTokens) {
        record.sealedTokens = input.sealedTokens;
      }
      if (input.deviceName) {
        record.deviceName = input.deviceName;
      }
    }
    return true;
  }

  async redeem(input: RedeemInput): Promise<boolean> {
    const record = this.records.get(input.pk);
    if (
      !record ||
      record.status !== DeviceAuthStatus.APPROVED ||
      record.authMethod !== AuthMethod.NATIVE ||
      record.decidedByUserId !== input.userId ||
      record.clientId !== input.clientId ||
      record.expiresAt <= input.nowEpochSeconds
    ) {
      return false;
    }
    record.status = DeviceAuthStatus.REDEEMED;
    return true;
  }

  async redeemSealed(input: RedeemSealedInput): Promise<SealedTokens | null> {
    const record = this.records.get(input.pk);
    if (
      !record ||
      record.status !== DeviceAuthStatus.APPROVED ||
      record.authMethod !== AuthMethod.FEDERATED ||
      record.clientId !== input.clientId ||
      record.expiresAt <= input.nowEpochSeconds ||
      !record.sealedTokens
    ) {
      return null;
    }
    const sealed = record.sealedTokens;
    record.status = DeviceAuthStatus.REDEEMED;
    delete record.sealedTokens;
    return sealed;
  }
}
