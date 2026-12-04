import { createHash, randomBytes, randomInt } from 'crypto';

/** 32 characters without 0, O, 1 and I, which are easy to confuse when typed from a screen. */
export const USER_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
export const USER_CODE_LENGTH = 8;

/** Accepted shape of a device code sent by a client. Rejects oversized input before hashing. */
export const DEVICE_CODE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

/** 256 bits of entropy, URL-safe. RFC 8628 section 5.2 requires an unguessable device code. */
export function generateDeviceCode(): string {
  return randomBytes(32).toString('base64url');
}

/** 8 characters, about 40 bits of entropy. `randomInt` avoids modulo bias. */
export function generateUserCode(): string {
  let code = '';
  for (let i = 0; i < USER_CODE_LENGTH; i++) {
    code += USER_CODE_ALPHABET[randomInt(USER_CODE_ALPHABET.length)];
  }
  return code;
}

/**
 * Normalizes what a user typed or scanned: case-insensitive, ignores spaces and dashes.
 * Returns null when the result is not a valid user code.
 */
export function parseUserCode(input: string): string | null {
  const normalized = input.toUpperCase().replace(/[\s-]/g, '');
  if (normalized.length !== USER_CODE_LENGTH) {
    return null;
  }
  for (const char of normalized) {
    if (!USER_CODE_ALPHABET.includes(char)) {
      return null;
    }
  }
  return normalized;
}

/** `ABCD2345` becomes `ABCD-2345` for display. */
export function formatUserCode(userCode: string): string {
  return `${userCode.slice(0, 4)}-${userCode.slice(4)}`;
}

export function hashDeviceCode(deviceCode: string): string {
  return createHash('sha256').update(deviceCode, 'utf8').digest('hex');
}
