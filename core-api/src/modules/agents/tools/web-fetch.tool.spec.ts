import * as guarded from '@/common/http/guarded-fetch';

import { agentFunctionWith } from '../agents.tools.testing';
import { WebFetchTools } from './web-fetch.tool';

jest.mock('@/common/http/guarded-fetch', () => ({
  ...jest.requireActual<object>('@/common/http/guarded-fetch'),
  guardedFetch: jest.fn(),
}));

const actual = jest.requireActual<typeof guarded>(
  '@/common/http/guarded-fetch',
);
const guardedFetch = guarded.guardedFetch as jest.MockedFunction<
  typeof guarded.guardedFetch
>;

const redirect = (location: string) =>
  new Response(null, { status: 302, headers: { location } });

const run = () =>
  agentFunctionWith(WebFetchTools, 'retrieve_web_page', {}).execute as (
    input: unknown,
    options: unknown,
  ) => Promise<Record<string, unknown>>;

// The upstream proxy refusal is AgentTool's (networkEgress), see
// agents.tools.spec.ts.
describe('WebFetchTools retrieve_web_page', () => {
  beforeEach(() => {
    guardedFetch.mockReset();
    guardedFetch.mockImplementation(actual.guardedFetch);
  });

  it('returns the status and body of a public URL', async () => {
    guardedFetch.mockResolvedValue(new Response('hello', { status: 200 }));
    await expect(
      run()({ url: 'http://93.184.216.34/' }, { toolCallId: 't1' }),
    ).resolves.toMatchObject({ statusCode: 200, body: 'hello' });
    expect(guardedFetch).toHaveBeenCalledTimes(1);
    // Never the operator's allow list: the URL comes from the model.
    expect(guardedFetch.mock.calls[0][2]).toEqual({ allowPrivate: [] });
  });

  it('follows a redirect, checking each hop', async () => {
    guardedFetch
      .mockResolvedValueOnce(redirect('/next'))
      .mockResolvedValueOnce(new Response('done', { status: 200 }));
    await expect(
      run()({ url: 'http://93.184.216.34/start' }, { toolCallId: 't1' }),
    ).resolves.toMatchObject({
      statusCode: 200,
      body: 'done',
      finalUrl: 'http://93.184.216.34/next',
    });
    expect((guardedFetch.mock.calls[1][0] as URL).href).toBe(
      'http://93.184.216.34/next',
    );
  });

  it.each([
    'http://127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:a9fe:a9fe]/',
    'http://[::1]/',
    'http://localhost/',
  ])('blocks %s', async (url) => {
    await expect(run()({ url }, { toolCallId: 't1' })).resolves.toMatchObject({
      error: 'Request blocked: target address is not publicly accessible',
    });
  });

  it('blocks a redirect to a private address', async () => {
    guardedFetch.mockResolvedValueOnce(redirect('http://169.254.169.254/'));
    await expect(
      run()({ url: 'http://93.184.216.34/' }, { toolCallId: 't1' }),
    ).resolves.toMatchObject({
      error: 'Request blocked: target address is not publicly accessible',
    });
  });
});
