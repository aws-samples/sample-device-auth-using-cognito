import {
  DEVICE_CODE_PATTERN,
  USER_CODE_ALPHABET,
  formatUserCode,
  generateDeviceCode,
  generateUserCode,
  hashDeviceCode,
  parseUserCode,
} from '../src/crypto';

describe('crypto helpers', () => {
  it('generates unique 256-bit device codes that match the accepted pattern', () => {
    const codes = new Set(Array.from({ length: 200 }, generateDeviceCode));
    expect(codes.size).toBe(200);
    for (const code of codes) {
      expect(code).toMatch(DEVICE_CODE_PATTERN);
      expect(Buffer.from(code, 'base64url')).toHaveLength(32);
    }
  });

  it('generates user codes from the unambiguous alphabet', () => {
    for (let i = 0; i < 500; i++) {
      const code = generateUserCode();
      expect(code).toHaveLength(8);
      for (const char of code) {
        expect(USER_CODE_ALPHABET).toContain(char);
      }
    }
    expect(USER_CODE_ALPHABET).not.toMatch(/[01OI]/);
  });

  it('normalizes user codes typed by people', () => {
    expect(parseUserCode('abcd-2345')).toBe('ABCD2345');
    expect(parseUserCode(' ABCD 2345 ')).toBe('ABCD2345');
    expect(parseUserCode('ABCD2345')).toBe('ABCD2345');
  });

  it('rejects user codes of the wrong length or with characters outside the alphabet', () => {
    expect(parseUserCode('ABC')).toBeNull();
    expect(parseUserCode('ABCD23456')).toBeNull();
    expect(parseUserCode('ABCD-OOOO')).toBeNull();
    expect(parseUserCode('')).toBeNull();
  });

  it('formats a user code for display', () => {
    expect(formatUserCode('ABCD2345')).toBe('ABCD-2345');
  });

  it('hashes deterministically and never returns the input', () => {
    const hash = hashDeviceCode('secret');
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hashDeviceCode('secret')).toBe(hash);
    expect(hashDeviceCode('secret2')).not.toBe(hash);
  });

});
