import { DiscordConnector } from './discord.connector';

// guardedFetch's address policy has its own spec; here it delegates to the
// global fetch these tests stub.
jest.mock('@/common/http/guarded-fetch', () => ({
  ...jest.requireActual<object>('@/common/http/guarded-fetch'),
  guardedFetch: (input: string, init?: RequestInit) => global.fetch(input, init),
}));

describe('DiscordConnector', () => {
  const webhookUrl = 'https://discord.com/api/webhooks/1/token';
  let fetchMock: jest.Mock;

  beforeEach(() => {
    fetchMock = jest.fn().mockResolvedValue({ ok: true });
    global.fetch = fetchMock;
  });

  const sentBody = () =>
    JSON.parse((fetchMock.mock.calls[0] as [string, RequestInit])[1].body as string) as Record<string, unknown>;

  it('posts content (not text) with mentions disabled', async () => {
    await new DiscordConnector().push({ webhookUrl, username: 'OASM', text: 'hi @everyone' });

    expect(fetchMock).toHaveBeenCalledWith(webhookUrl, expect.objectContaining({ method: 'POST' }));
    expect(sentBody()).toEqual({
      content: 'hi @everyone',
      username: 'OASM',
      allowed_mentions: { parse: [] },
    });
  });

  it('truncates content to the 2000 character limit', async () => {
    await new DiscordConnector().push({ webhookUrl, text: 'x'.repeat(2500) });

    expect((sentBody().content as string).length).toBe(2000);
  });

  it('throws on a non-2xx response', async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 400, text: () => Promise.resolve('bad') });

    const push = new DiscordConnector().push({ webhookUrl, text: 'hi' });
    await expect(push).rejects.toThrow('Discord webhook returned 400');
    // The response body is logged, never returned: the error reaches users.
    await expect(push).rejects.not.toThrow('bad');
  });

  it('requires webhookUrl and text', async () => {
    await expect(new DiscordConnector().push({ webhookUrl })).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
