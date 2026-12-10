import * as dns from 'node:dns';

import { isFetchableIp } from '@/common/utils/ip-range.util';
import { BlockedAddressError, publicOnlyLookup } from './public-http';

describe('isFetchableIp', () => {
  it.each([
    '127.0.0.1',
    '10.1.2.3',
    '172.16.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '100.64.0.1',
    '198.18.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '::1',
    '::',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:a9fe:a9fe',
    '64:ff9b::a9fe:a9fe',
    '2002:a9fe:a9fe::1',
    'fd00::1',
    'fe80::1',
    '[::1]',
    'not-an-ip',
  ])('refuses %s', (ip) => {
    expect(isFetchableIp(ip)).toBe(false);
  });

  it.each([
    '8.8.8.8',
    '93.184.216.34',
    '2606:4700:4700::1111',
    '::ffff:8.8.8.8',
  ])('allows %s', (ip) => {
    expect(isFetchableIp(ip)).toBe(true);
  });
});

describe('publicOnlyLookup', () => {
  afterEach(() => jest.restoreAllMocks());

  function mockResolve(addresses: dns.LookupAddress[]) {
    jest
      .spyOn(dns, 'lookup')
      .mockImplementation(((
        _host: string,
        _options: unknown,
        callback: (err: null, addresses: dns.LookupAddress[]) => void,
      ) => callback(null, addresses)) as unknown as typeof dns.lookup);
  }

  function lookup(options: { all?: boolean; family?: number }) {
    return new Promise<{ error: Error | null; result: unknown }>((resolve) => {
      publicOnlyLookup('example.test', options, (error, result) =>
        resolve({ error, result }),
      );
    });
  }

  it('returns the public address the socket will connect to', async () => {
    mockResolve([{ address: '93.184.216.34', family: 4 }]);
    await expect(lookup({})).resolves.toEqual({
      error: null,
      result: '93.184.216.34',
    });
    await expect(lookup({ all: true })).resolves.toEqual({
      error: null,
      result: [{ address: '93.184.216.34', family: 4 }],
    });
  });

  it('refuses a name with any private address (DNS rebinding)', async () => {
    mockResolve([
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ]);
    const { error } = await lookup({});
    expect(error).toBeInstanceOf(BlockedAddressError);
  });
});
