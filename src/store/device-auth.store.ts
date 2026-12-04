import { AuthMethod, DeviceAuthRecord, DeviceGuard, SealedTokens } from '../models';

export type DecisionInput =
  | {
      pk: string;
      decision: 'APPROVED';
      authMethod: AuthMethod;
      /** Required when authMethod is FEDERATED: tokens minted at approval. */
      sealedTokens?: SealedTokens;
      userId: string;
      username: string;
      /** Replaces the device name supplied by the device, if the approver provides one. */
      deviceName?: string;
      nowEpochSeconds: number;
    }
  | {
      pk: string;
      decision: 'DENIED';
      userId: string;
      username: string;
      nowEpochSeconds: number;
    };

export interface RedeemInput {
  pk: string;
  userId: string;
  clientId: string;
  nowEpochSeconds: number;
}

export interface RedeemSealedInput {
  pk: string;
  clientId: string;
  nowEpochSeconds: number;
}

/** Persistence contract for the device authorization flow. */
export interface DeviceAuthStore {
  /** Stores a code that is not tied to a device. */
  createCode(record: DeviceAuthRecord): Promise<void>;

  /** Returns the guard that names the active code for a device, using a strongly consistent read. */
  getDeviceGuard(deviceId: string): Promise<DeviceGuard | null>;

  getByPk(pk: string): Promise<DeviceAuthRecord | null>;

  /**
   * Atomically stores `record` as the one active code for its device and supersedes
   * `previous` (if any), discarding any tokens it holds. Returns false when another request
   * changed the device state first. The caller should reload and retry.
   */
  replaceActiveCode(
    record: DeviceAuthRecord,
    guard: DeviceGuard | null,
    previous: DeviceAuthRecord | null,
  ): Promise<boolean>;

  /** Returns every unexpired PENDING record that carries this user code. */
  findActiveByUserCode(userCode: string, nowEpochSeconds: number): Promise<DeviceAuthRecord[]>;

  /**
   * Records a poll and returns the record as it was before this poll,
   * or null when the code does not exist.
   */
  touchForPoll(pk: string, nowEpochMillis: number): Promise<DeviceAuthRecord | null>;

  /** Adds `seconds` to the record's polling interval (RFC 8628 `slow_down`). */
  increaseInterval(pk: string, seconds: number): Promise<void>;

  /** Moves PENDING to APPROVED or DENIED. Returns false if the record is no longer pending or has expired. */
  decide(input: DecisionInput): Promise<boolean>;

  /**
   * NATIVE path. Moves APPROVED to REDEEMED for the approving user and client. Returns true for exactly
   * one caller. Called from the Cognito VerifyAuthChallengeResponse trigger, so a code yields tokens once.
   */
  redeem(input: RedeemInput): Promise<boolean>;

  /**
   * FEDERATED path. Moves APPROVED to REDEEMED, removes the sealed tokens and returns them.
   * Returns them to exactly one caller, and null to every other caller.
   */
  redeemSealed(input: RedeemSealedInput): Promise<SealedTokens | null>;
}
