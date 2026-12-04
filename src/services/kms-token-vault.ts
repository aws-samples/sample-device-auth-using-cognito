import { createCipheriv, createDecipheriv, randomBytes } from 'crypto';
import { DecryptCommand, GenerateDataKeyCommand, KMSClient } from '@aws-sdk/client-kms';
import { SealedTokens, TokenSet } from '../models';

/**
 * GCM tag length in bytes. Set it on both cipher and decipher: without it, Node.js accepts tags as short as
 * 4 bytes when decrypting, which would cut the cost of forging a sealed value from 2^128 to about 2^32.
 */
const GCM_TAG_LENGTH = 16;

/** Keeps a token set encrypted while it waits in the table for the device. */
export interface TokenVault {
  /** `recordKey` is bound to the ciphertext, so a sealed value only opens for the record that holds it. */
  seal(tokens: TokenSet, recordKey: string): Promise<SealedTokens>;
  open(sealed: SealedTokens, recordKey: string): Promise<TokenSet>;
}

/**
 * Envelope encryption: KMS issues a fresh AES-256 data key per token set, and AES-256-GCM encrypts the
 * tokens locally. A token set can be larger than the 4 KB that KMS Encrypt accepts directly.
 * The record key is used both as the KMS encryption context and as GCM additional data.
 */
export class KmsTokenVault implements TokenVault {
  constructor(
    private readonly kms: KMSClient,
    private readonly keyId: string,
  ) {}

  async seal(tokens: TokenSet, recordKey: string): Promise<SealedTokens> {
    const dataKey = await this.kms.send(
      new GenerateDataKeyCommand({
        KeyId: this.keyId,
        KeySpec: 'AES_256',
        EncryptionContext: { recordKey },
      }),
    );
    if (!dataKey.Plaintext || !dataKey.CiphertextBlob) {
      throw new Error('KMS returned no data key');
    }

    const key = Buffer.from(dataKey.Plaintext);
    try {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: GCM_TAG_LENGTH });
      cipher.setAAD(Buffer.from(recordKey, 'utf8'));
      const ciphertext = Buffer.concat([cipher.update(JSON.stringify(tokens), 'utf8'), cipher.final()]);
      return {
        version: 1,
        encryptedKey: Buffer.from(dataKey.CiphertextBlob).toString('base64'),
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        ciphertext: ciphertext.toString('base64'),
      };
    } finally {
      key.fill(0);
    }
  }

  async open(sealed: SealedTokens, recordKey: string): Promise<TokenSet> {
    if (sealed.version !== 1) {
      throw new Error(`Unsupported sealed token version ${String(sealed.version)}`);
    }
    const dataKey = await this.kms.send(
      new DecryptCommand({
        KeyId: this.keyId,
        CiphertextBlob: Buffer.from(sealed.encryptedKey, 'base64'),
        EncryptionContext: { recordKey },
      }),
    );
    if (!dataKey.Plaintext) {
      throw new Error('KMS returned no plaintext key');
    }

    const key = Buffer.from(dataKey.Plaintext);
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'base64'), {
        authTagLength: GCM_TAG_LENGTH,
      });
      decipher.setAAD(Buffer.from(recordKey, 'utf8'));
      decipher.setAuthTag(Buffer.from(sealed.tag, 'base64'));
      const plaintext = Buffer.concat([
        decipher.update(Buffer.from(sealed.ciphertext, 'base64')),
        decipher.final(),
      ]).toString('utf8');
      return JSON.parse(plaintext) as TokenSet;
    } finally {
      key.fill(0);
    }
  }
}
