import type { AgentTool } from '@/modules/agents/agents.tools';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { tool } from 'ai';
import { z } from 'zod';
import { McpService } from './mcp.service';

describe('McpService', () => {
  it('publishes AI SDK input schemas and rejects invalid tool arguments', async () => {
    const execute = jest.fn(({ target }: { target: string }) =>
      Promise.resolve({ target }),
    );
    const agentTool = {
      getMcpTools: jest.fn().mockReturnValue({
        scan_target: tool({
          description: 'Scan one target',
          inputSchema: z.object({ target: z.string() }),
          execute,
        }),
      }),
    } as unknown as AgentTool;
    const service = new McpService(agentTool);
    const server = (
      service as unknown as {
        createMcpServer(workspaceId: string): McpServer;
      }
    ).createMcpServer('workspace-1');
    const client = new Client({ name: 'mcp-service-test', version: '1.0.0' });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();

    await server.connect(serverTransport);
    await client.connect(clientTransport);

    try {
      const { tools } = await client.listTools();
      const registeredTool = tools.find(({ name }) => name === 'scan_target');

      expect(registeredTool?.inputSchema).toMatchObject({
        type: 'object',
        properties: { target: { type: 'string' } },
        required: ['target'],
      });

      const invalidResult = await client.callTool({
        name: 'scan_target',
        arguments: { target: 42 },
      });

      expect(invalidResult).toMatchObject({
        isError: true,
        content: [
          expect.objectContaining({
            text: expect.stringContaining('Input validation error'),
          }),
        ],
      });
      expect(execute).not.toHaveBeenCalled();
    } finally {
      await client.close();
      await server.close();
    }
  });
});

describe('McpService sessions', () => {
  const agentTool = {
    getMcpTools: jest.fn().mockReturnValue({}),
  } as unknown as AgentTool;

  const sseResponse = () => {
    const res = {
      writeHead: jest.fn().mockReturnThis(),
      write: jest.fn().mockReturnValue(true),
      end: jest.fn(),
      on: jest.fn(),
      status: jest.fn().mockReturnThis(),
      json: jest.fn(),
    };
    return res;
  };

  const open = async (service: McpService, workspaceId: string) => {
    const res = sseResponse();
    await service.handleSSEConnection(workspaceId, {} as never, res as never);
    const sessions = (service as unknown as { sessions: Map<string, unknown> })
      .sessions;
    return { id: [...sessions.keys()].pop()!, res, sessions };
  };

  it("refuses a message for another workspace's session", async () => {
    const service = new McpService(agentTool);
    const { id } = await open(service, 'workspace-a');
    const res = sseResponse();

    await service.handleMessage(
      'workspace-b',
      { query: { sessionId: id } } as never,
      res as never,
    );

    expect(res.status).toHaveBeenCalledWith(404);
    service.onModuleDestroy();
  });

  it('caps sessions per workspace and closes the ones it drops', async () => {
    const service = new McpService(agentTool);
    const first = await open(service, 'workspace-a');
    for (let i = 0; i < 10; i++) {
      await open(service, 'workspace-a');
    }
    const other = await open(service, 'workspace-b');

    const owners = [...first.sessions.values()].map(
      (s) => (s as { workspaceId: string }).workspaceId,
    );
    expect(owners.filter((w) => w === 'workspace-a')).toHaveLength(10);
    expect(first.sessions.has(first.id)).toBe(false);
    expect(first.res.end).toHaveBeenCalled();
    expect(first.sessions.has(other.id)).toBe(true);
    service.onModuleDestroy();
  });
});
