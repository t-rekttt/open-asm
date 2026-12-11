import { ApiKeyType } from '@/common/enums/enum';
import { decrypt, encrypt } from '@/common/utils/encryption.util';
import { hashSecretToken } from '@/common/utils/secret-token.util';
import type { Repository } from 'typeorm';
import { ApiKeysService } from './apikeys.service';
import type { ApiKey } from './entities/apikey.entity';

describe('ApiKeysService', () => {
  const qb = {
    update: jest.fn().mockReturnThis(),
    set: jest.fn().mockReturnThis(),
    where: jest.fn().mockReturnThis(),
    updateEntity: jest.fn().mockReturnThis(),
    execute: jest.fn(),
  };
  const repo = {
    findOne: jest.fn(),
    save: jest.fn((entity: ApiKey) => Promise.resolve({ ...entity, id: 'k1' })),
    update: jest.fn(),
    createQueryBuilder: jest.fn(() => qb),
  };
  const service = new ApiKeysService(repo as unknown as Repository<ApiKey>);

  beforeEach(() => jest.clearAllMocks());

  it('stores a new key encrypted with its hash, and returns it once in plain', async () => {
    const created = await service.create({
      name: 'ws key',
      type: ApiKeyType.WORKSPACE,
      ref: 'ws-1',
    });

    const stored = repo.save.mock.calls[0][0];
    expect(created.key).toHaveLength(36);
    expect(stored.key).not.toBe(created.key);
    expect(decrypt(stored.key)).toBe(created.key);
    expect(stored.keyHash).toBe(hashSecretToken(created.key));
  });

  it('looks keys up by hash and never echoes the key in its error', async () => {
    repo.findOne.mockResolvedValue(null);

    await expect(service.findByKey('secret-key-value')).rejects.toThrow(
      'API key not found',
    );
    await expect(service.findByKey('secret-key-value')).rejects.not.toThrow(
      /secret-key-value/,
    );
    expect(repo.findOne).toHaveBeenCalledWith({
      where: { keyHash: hashSecretToken('secret-key-value'), isRevoked: false },
    });
  });

  it('decrypts the current key for display', async () => {
    repo.findOne.mockResolvedValue({ id: 'k1', key: encrypt('plain-key') });

    const current = await service.getCurrentApiKey(
      ApiKeyType.WORKSPACE,
      'ws-1',
    );

    expect(current?.key).toBe('plain-key');
    expect(repo.update).not.toHaveBeenCalled();
  });

  it('encrypts a key stored before encryption the first time it is read', async () => {
    repo.findOne.mockResolvedValue({
      id: 'k1',
      key: 'legacyplainkey0123456789abcdefghijkl',
    });

    const current = await service.getCurrentApiKey(
      ApiKeyType.WORKSPACE,
      'ws-1',
    );

    expect(current?.key).toBe('legacyplainkey0123456789abcdefghijkl');
    const [criteria, patch] = repo.update.mock.calls[0] as [
      unknown,
      { key: string },
    ];
    expect(criteria).toEqual({
      id: 'k1',
      key: 'legacyplainkey0123456789abcdefghijkl',
    });
    expect(decrypt(patch.key)).toBe('legacyplainkey0123456789abcdefghijkl');
  });
});
