import { randomBytes } from 'crypto';
import { DecryptCommand, GenerateDataKeyCommand, KMSClient } from '@aws-sdk/client-kms';
import { mockClient } from 'aws-sdk-client-mock';
import { TokenSet } from '../src/models';
import { KmsTokenVault } from '../src/services/kms-token-vault';

const kms = mockClient(KMSClient);
const vault = new KmsTokenVault(kms as unknown as KMSClient, 'alias/device-auth');
const tokens: TokenSet = { accessToken: 'a'.repeat(1500), idToken: 'i'.repeat(1500), refreshToken: 'r'.repeat(1800), expiresIn: 3600 };

/** Simulates KMS: the "encrypted" key is the plaintext key prefixed with the encryption context. */
function fakeKms(): void {
  kms.on(GenerateDataKeyCommand).callsFake((input) => {
    const key = randomBytes(32);
    return {
      Plaintext: new Uint8Array(key),
      CiphertextBlob: new Uint8Array(Buffer.concat([Buffer.from(`${input.EncryptionContext.recordKey}|`), key])),
    };
  });
  kms.on(DecryptCommand).callsFake((input) => {
    const blob = Buffer.from(input.CiphertextBlob as Uint8Array);
    const separator = blob.indexOf('|');
    if (blob.subarray(0, separator).toString() !== input.EncryptionContext.recordKey) {
      const error = new Error('Invalid encryption context');
      error.name = 'InvalidCiphertextException';
      throw error;
    }
    return { Plaintext: new Uint8Array(blob.subarray(separator + 1)) };
  });
}

beforeEach(() => {
  kms.reset();
  fakeKms();
});

describe('KmsTokenVault', () => {
  it('round-trips a token set larger than the 4 KB KMS Encrypt limit', async () => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    expect(sealed.version).toBe(1);
    await expect(vault.open(sealed, 'CODE#abc')).resolves.toEqual(tokens);
  });

  it('never stores the tokens in clear text', async () => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    expect(JSON.stringify(sealed)).not.toContain('aaaaaaaaaa');
  });

  it('asks KMS for a 256-bit key bound to the record', async () => {
    await vault.seal(tokens, 'CODE#abc');
    expect(kms.commandCalls(GenerateDataKeyCommand)[0].args[0].input).toEqual({
      KeyId: 'alias/device-auth',
      KeySpec: 'AES_256',
      EncryptionContext: { recordKey: 'CODE#abc' },
    });
  });

  it('uses a new nonce for every seal', async () => {
    const first = await vault.seal(tokens, 'CODE#abc');
    const second = await vault.seal(tokens, 'CODE#abc');
    expect(first.iv).not.toBe(second.iv);
    expect(first.ciphertext).not.toBe(second.ciphertext);
  });

  it('refuses to open a value sealed for another record', async () => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    await expect(vault.open(sealed, 'CODE#other')).rejects.toThrow('Invalid encryption context');
  });

  it('detects a modified ciphertext', async () => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    const bytes = Buffer.from(sealed.ciphertext, 'base64');
    bytes[0] ^= 0xff;
    await expect(vault.open({ ...sealed, ciphertext: bytes.toString('base64') }, 'CODE#abc')).rejects.toThrow();
  });

  it('detects a modified authentication tag', async () => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    await expect(
      vault.open({ ...sealed, tag: Buffer.alloc(16).toString('base64') }, 'CODE#abc'),
    ).rejects.toThrow();
  });

  it.each([4, 8, 12])('rejects a tag truncated to %i bytes', async (bytes) => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    const truncated = Buffer.from(sealed.tag, 'base64').subarray(0, bytes).toString('base64');
    await expect(vault.open({ ...sealed, tag: truncated }, 'CODE#abc')).rejects.toThrow();
  });

  it('produces a 16-byte tag', async () => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    expect(Buffer.from(sealed.tag, 'base64')).toHaveLength(16);
  });

  it('rejects an unknown format version', async () => {
    const sealed = await vault.seal(tokens, 'CODE#abc');
    await expect(vault.open({ ...sealed, version: 2 as unknown as 1 }, 'CODE#abc')).rejects.toThrow('version');
  });

  it('fails when KMS returns no key', async () => {
    kms.on(GenerateDataKeyCommand).resolves({});
    await expect(vault.seal(tokens, 'CODE#abc')).rejects.toThrow('no data key');
  });
});
