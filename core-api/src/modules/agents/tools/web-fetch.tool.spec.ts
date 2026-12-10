import { agentFunctionWith } from '../agents.tools.testing';
import * as publicHttp from './public-http';
import { WebFetchTools } from './web-fetch.tool';

jest.mock('./public-http', () => ({
  ...jest.requireActual<object>('./public-http'),
  publicGet: jest.fn(),
}));

const actual = jest.requireActual<typeof publicHttp>('./public-http');
const publicGet = publicHttp.publicGet as jest.MockedFunction<
  typeof publicHttp.publicGet
>;

function response(
  status: number,
  body = '',
  location: string | null = null,
): publicHttp.PublicResponse {
  return {
    status,
    location,
    readBody: jest.fn().mockResolvedValue(body),
    discard: jest.fn(),
  };
}

const run = () =>
  agentFunctionWith(WebFetchTools, 'retrieve_web_page', {}).execute as (
    input: unknown,
    options: unknown,
  ) => Promise<Record<string, unknown>>;

// The upstream proxy refusal is AgentTool's (networkEgress), see
// agents.tools.spec.ts.
describe('WebFetchTools retrieve_web_page', () => {
  beforeEach(() => {
    publicGet.mockReset();
    publicGet.mockImplementation(actual.publicGet);
  });

  it('returns the status and body of a public URL', async () => {
    const get = publicGet.mockResolvedValue(response(200, 'hello'));
    await expect(
      run()({ url: 'http://93.184.216.34/' }, { toolCallId: 't1' }),
    ).resolves.toMatchObject({ statusCode: 200, body: 'hello' });
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('follows a redirect through the same public-only client', async () => {
    const get = publicGet
      .mockResolvedValueOnce(response(302, '', '/next'))
      .mockResolvedValueOnce(response(200, 'done'));
    await expect(
      run()({ url: 'http://93.184.216.34/start' }, { toolCallId: 't1' }),
    ).resolves.toMatchObject({
      statusCode: 200,
      body: 'done',
      finalUrl: 'http://93.184.216.34/next',
    });
    expect(get).toHaveBeenCalledTimes(2);
    expect(get.mock.calls[1][0].href).toBe('http://93.184.216.34/next');
  });

  it.each([
    'http://127.0.0.1/',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:a9fe:a9fe]/',
    'http://[::1]/',
  ])('blocks %s before connecting', async (url) => {
    await expect(run()({ url }, { toolCallId: 't1' })).resolves.toMatchObject({
      error: 'Request blocked: target address is not publicly accessible',
    });
  });

  it('blocks a redirect to a private address', async () => {
    publicGet.mockResolvedValueOnce(
      response(302, '', 'http://169.254.169.254/'),
    );
    await expect(
      run()({ url: 'http://93.184.216.34/' }, { toolCallId: 't1' }),
    ).resolves.toMatchObject({
      error: 'Request blocked: target address is not publicly accessible',
    });
  });
});
