import { API_GLOBAL_PREFIX } from '@/common/constants/app.constants';
import { AgentTool } from '@/modules/agents/agents.tools';
import { Injectable, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import type { NodeRequest, NodeResponse } from '@nestjs/platform-node';
import { z } from 'zod';

interface AiToolLike {
  description: string;
  inputSchema: z.ZodTypeAny;
  execute: (
    args: unknown,
    options?: { toolCallId?: string },
  ) => Promise<unknown>;
}

interface McpSession {
  transport: SSEServerTransport;
  server: McpServer;
  workspaceId: string;
  lastUsedAt: number;
}

/** Extracts the raw object shape expected by the MCP SDK tool API. */
function schemaToShape(schema: z.ZodTypeAny): Record<string, unknown> {
  if (schema instanceof z.ZodObject) {
    return schema.shape as Record<string, unknown>;
  }
  return {};
}

@Injectable()
export class McpService implements OnModuleInit, OnModuleDestroy {
  private readonly sessions = new Map<string, McpSession>();

  /** A session unused for this long is closed. */
  private static readonly SESSION_TTL = 30 * 60 * 1000;
  private static readonly MAX_SESSIONS = 100;
  /** One workspace cannot crowd every other tenant out of MAX_SESSIONS. */
  private static readonly MAX_SESSIONS_PER_WORKSPACE = 10;
  private static readonly CLEANUP_INTERVAL = 5 * 60 * 1000;

  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly agentTool: AgentTool) {}

  onModuleInit(): void {
    this.cleanupTimer = setInterval(() => {
      this.evictStaleSessions();
    }, McpService.CLEANUP_INTERVAL);
  }

  onModuleDestroy(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    for (const id of [...this.sessions.keys()]) {
      this.closeSession(id);
    }
  }

  /** Drops a session and closes its stream, so the client sees it end. */
  private closeSession(id: string): void {
    const session = this.sessions.get(id);
    if (!session) return;
    this.sessions.delete(id);
    session.server.close().catch(() => undefined);
  }

  private evictStaleSessions(): void {
    const now = Date.now();
    for (const [id, session] of [...this.sessions.entries()]) {
      if (now - session.lastUsedAt > McpService.SESSION_TTL) {
        this.closeSession(id);
      }
    }
  }

  /** Makes room for one more session of this workspace, or returns false. */
  private reserveSlot(workspaceId: string): boolean {
    const own = [...this.sessions.entries()]
      .filter(([, session]) => session.workspaceId === workspaceId)
      .sort(([, a], [, b]) => a.lastUsedAt - b.lastUsedAt);
    // Past its own quota a workspace replaces its least recently used session.
    while (own.length >= McpService.MAX_SESSIONS_PER_WORKSPACE) {
      const [id] = own.shift()!;
      this.closeSession(id);
    }
    if (this.sessions.size >= McpService.MAX_SESSIONS) {
      this.evictStaleSessions();
    }
    return this.sessions.size < McpService.MAX_SESSIONS;
  }

  async handleSSEConnection(
    workspaceId: string,
    _req: NodeRequest,
    res: NodeResponse,
  ): Promise<void> {
    if (!this.reserveSlot(workspaceId)) {
      res.status(503).json({ error: 'Too many MCP sessions, try again later' });
      return;
    }

    const messageEndpoint = `/${API_GLOBAL_PREFIX}/mcp/message`;
    const transport = new SSEServerTransport(messageEndpoint, res);
    const server = this.createMcpServer(workspaceId);

    this.sessions.set(transport.sessionId, {
      transport,
      server,
      workspaceId,
      lastUsedAt: Date.now(),
    });

    transport.onclose = () => {
      this.sessions.delete(transport.sessionId);
    };

    transport.onerror = () => {};

    await server.connect(transport);
  }

  /**
   * Routes a client message to its session. The session must belong to the
   * workspace of the API key on this request: the session id travels in the
   * URL, and any workspace key used to drive any open session.
   */
  async handleMessage(
    workspaceId: string,
    req: NodeRequest,
    res: NodeResponse,
  ): Promise<void> {
    const sessionId: unknown = req.query.sessionId;
    const session =
      typeof sessionId === 'string' ? this.sessions.get(sessionId) : undefined;

    if (!session || session.workspaceId !== workspaceId) {
      res.status(404).json({ error: 'MCP session not found' });
      return;
    }
    session.lastUsedAt = Date.now();

    // Body is parsed by express.json() middleware (configured in McpServerModule)
    await session.transport.handlePostMessage(
      req,
      res,
      (req as unknown as Record<string, unknown>).body,
    );
  }

  private createMcpServer(workspaceId: string): McpServer {
    const server = new McpServer({
      name: 'oasm-server',
      version: '1.0.0',
    });

    this.registerTools(server, workspaceId);

    return server;
  }

  private registerTools(server: McpServer, workspaceId: string): void {
    const allTools = this.agentTool.getMcpTools(workspaceId);

    for (const [name, toolInstance] of Object.entries(allTools)) {
      try {
        // Through unknown: comparing the AI SDK's Tool type is too deep
        this.registerToolOnServer(
          server,
          name,
          toolInstance as unknown as AiToolLike,
        );
      } catch {
        // skip
      }
    }
  }


  private registerToolOnServer(server: McpServer, name: string, aiTool: AiToolLike): void {
    try {
      const execute = aiTool.execute;

      const shape = schemaToShape(aiTool.inputSchema);

      server.tool(name, aiTool.description, shape, async (...args: unknown[]) => {
        try {
          const result = await execute(args[0]);
          return {
            content: [{ type: 'text' as const, text: JSON.stringify(result) }],
          };
        } catch {
          return {
            content: [{ type: 'text' as const, text: 'Error: Internal error' }],
            isError: true,
          };
        }
      });
    } catch {
      // skip
    }
  }
}
