import { ServerCredentials } from '@grpc/grpc-js';
import { grpcReflectionEnabled, grpcServerCredentials } from './grpc-server';

describe('grpcReflectionEnabled', () => {
  it('defaults on locally and off when deployed', () => {
    expect(grpcReflectionEnabled({ NODE_ENV: 'development' })).toBe(true);
    expect(grpcReflectionEnabled({ NODE_ENV: 'test' })).toBe(true);
    expect(grpcReflectionEnabled({})).toBe(false);
    expect(grpcReflectionEnabled({ NODE_ENV: 'production' })).toBe(false);
  });

  it('follows GRPC_REFLECTION when set', () => {
    expect(grpcReflectionEnabled({ GRPC_REFLECTION: 'true' })).toBe(true);
    expect(
      grpcReflectionEnabled({
        NODE_ENV: 'development',
        GRPC_REFLECTION: 'false',
      }),
    ).toBe(false);
  });
});

describe('grpcServerCredentials', () => {
  const createSsl = jest
    .spyOn(ServerCredentials, 'createSsl')
    .mockReturnValue({} as ServerCredentials);
  const read = (file: string) => Buffer.from(`pem:${file}`);

  beforeEach(() => createSsl.mockClear());

  it('stays plaintext with no TLS files', () => {
    expect(grpcServerCredentials({}, read)).toBeUndefined();
    expect(createSsl).not.toHaveBeenCalled();
  });

  it('serves TLS from a certificate and key', () => {
    grpcServerCredentials(
      { GRPC_TLS_CERT_FILE: 'c', GRPC_TLS_KEY_FILE: 'k' },
      read,
    );
    expect(createSsl).toHaveBeenCalledWith(
      null,
      [{ cert_chain: read('c'), private_key: read('k') }],
      false,
    );
  });

  it('requires client certificates when a CA is given', () => {
    grpcServerCredentials(
      {
        GRPC_TLS_CERT_FILE: 'c',
        GRPC_TLS_KEY_FILE: 'k',
        GRPC_TLS_CA_FILE: 'a',
      },
      read,
    );
    expect(createSsl).toHaveBeenCalledWith(read('a'), expect.any(Array), true);
  });

  it('refuses a half configuration', () => {
    expect(() =>
      grpcServerCredentials({ GRPC_TLS_CERT_FILE: 'c' }, read),
    ).toThrow(/set together/);
    expect(() =>
      grpcServerCredentials({ GRPC_TLS_CA_FILE: 'a' }, read),
    ).toThrow(/needs/);
  });
});
