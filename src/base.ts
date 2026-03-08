/**
 * MCPAuthClientBase
 *
 * The core 401 → RFC 9728 discovery → auth flow → retry engine.
 *
 * This is the novel piece of this package. No existing SDK implements the
 * "MCP server returns 401 → discover auth server via RFC 9728 → acquire token
 * via any auth method → retry with Bearer" chain.
 *
 * Subclasses implement acquireToken() using whichever auth method they own:
 *   - PKCEMCPClient: authorization code + PKCE (browser redirect)
 *   - DaVinciMCPClient: DaVinci headless flow + code exchange
 */

import { EventEmitter } from 'events';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { discoverFromChallenge } from './discovery.js';
import type { AuthServerMetadata, TokenSet } from './types.js';

interface MCPRequest {
  jsonrpc: '2.0';
  id: number;
  method: string;
  params?: unknown;
}

interface MCPResponse {
  jsonrpc: '2.0';
  id: number;
  result?: unknown;
  error?: { code: number; message: string };
}

export abstract class MCPAuthClientBase extends EventEmitter {
  private requestId = 0;

  /**
   * The current token set. Subclasses write this during acquireToken()
   * so future calls can check isTokenValid() without another round-trip.
   */
  protected tokenSet: TokenSet | null = null;

  constructor(readonly endpoint: string) {
    super();
  }

  /**
   * Acquire a fresh access token for the given authorization server.
   *
   * Called automatically when the MCP server returns a 401. The implementation
   * MUST set this.tokenSet before resolving so that isTokenValid() works on
   * subsequent calls.
   *
   * @returns The access_token string for immediate use in the retry request.
   */
  protected abstract acquireToken(asMetadata: AuthServerMetadata): Promise<string>;

  /**
   * Returns true if the stored token is not expired (with a 60-second buffer).
   * Returns false if no token is stored.
   */
  isTokenValid(): boolean {
    if (!this.tokenSet) return false;
    if (!this.tokenSet.expires_in) return true;
    return Date.now() < this.tokenSet.obtained_at + this.tokenSet.expires_in * 1000 - 60_000;
  }

  /** Discard the stored token (e.g. on logout or 401 with a valid-looking token). */
  clearToken(): void {
    this.tokenSet = null;
  }

  // ── HTTP layer ─────────────────────────────────────────────────────────────

  private async sendRequest(
    method: string,
    params: unknown,
    token: string | undefined,
  ): Promise<Response> {
    const body: MCPRequest = {
      jsonrpc: '2.0',
      id: ++this.requestId,
      method,
      params,
    };

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    };

    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    return fetch(this.endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  }

  /**
   * Make an MCP JSON-RPC call with automatic auth handling.
   *
   * On 401: runs the full RFC 9728 discovery chain, calls acquireToken(),
   * then retries the original request exactly once with the new token.
   */
  protected async call(method: string, params?: unknown): Promise<unknown> {
    // Use stored token if valid; let 401 handle the case where we have no token.
    const token = this.isTokenValid() ? this.tokenSet!.access_token : undefined;
    let res = await this.sendRequest(method, params, token);

    if (res.status === 401) {
      const wwwAuth = res.headers.get('WWW-Authenticate') ?? '';
      this.emit('auth:start');

      const asMetadata = await discoverFromChallenge(wwwAuth);
      const newToken = await this.acquireToken(asMetadata);

      res = await this.sendRequest(method, params, newToken);
    }

    if (!res.ok) {
      throw new Error(`MCP server returned HTTP ${res.status}: ${await res.text()}`);
    }

    const data = (await res.json()) as MCPResponse;
    if (data.error) {
      throw new Error(`MCP error ${data.error.code}: ${data.error.message}`);
    }

    return data.result;
  }

  // ── MCP protocol methods ────────────────────────────────────────────────────

  /**
   * Send an MCP initialize request. Call this once before making tool calls.
   * Triggers the auth flow if the server requires it.
   */
  async connect(): Promise<void> {
    await this.call('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: '@pingidentity/mcp-auth-client', version: '0.1.0' },
    });
  }

  async listTools(): Promise<{
    tools: Array<{ name: string; description?: string; inputSchema: unknown }>;
  }> {
    return this.call('tools/list') as Promise<{
      tools: Array<{ name: string; description?: string; inputSchema: unknown }>;
    }>;
  }

  async callTool(name: string, args?: Record<string, unknown>): Promise<CallToolResult> {
    return this.call('tools/call', { name, arguments: args ?? {} }) as Promise<CallToolResult>;
  }

  async listResources(): Promise<{
    resources: Array<{ uri: string; name?: string; mimeType?: string }>;
  }> {
    return this.call('resources/list') as Promise<{
      resources: Array<{ uri: string; name?: string; mimeType?: string }>;
    }>;
  }

  async readResource(uri: string): Promise<unknown> {
    return this.call('resources/read', { uri });
  }
}
