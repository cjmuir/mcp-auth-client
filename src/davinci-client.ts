/**
 * DaVinciMCPClient
 *
 * MCPAuthClientBase implementation using PingOne DaVinci headless flows.
 * Uses @forgerock/davinci-client for flow orchestration (collector model),
 * then exchanges the resulting authorization code for tokens via PKCE.
 *
 * Flow:
 *   1. MCP call returns 401 → base class runs RFC 9728 discovery → calls acquireToken()
 *   2. Creates a fresh DaVinci client configured from the discovered issuer
 *   3. Starts the DaVinci policy with a PKCE code_challenge
 *   4. Emits 'auth:collectors' with the first step's collector array
 *   5. Host application renders the form (e.g. inside a chat window)
 *   6. User fills in username/password (and any MFA steps)
 *   7. Host calls client.submitStep(values) for each step
 *   8. On SuccessNode: exchanges the authorization code for tokens (server-side)
 *   9. Pending MCP call retries with the new Bearer token
 *
 * Events emitted:
 *   'auth:start'      — fired by base class on every 401
 *   'auth:collectors' — { collectors: Collectors[], step: number }
 *   'auth:complete'   — { scope?: string }
 */

import { davinci } from '@forgerock/davinci-client';
import type { SuccessNode, ContinueNode } from '@forgerock/davinci-client/types';
import { MCPAuthClientBase } from './base.js';
import {
  generateCodeVerifier,
  generateCodeChallenge,
  generateNonce,
} from './pkce.js';
import type {
  AuthServerMetadata,
  TokenSet,
  CollectorSubmission,
  AuthCollectorsEvent,
} from './types.js';

type DaVinciClientInstance = Awaited<ReturnType<typeof davinci>>;

interface ActiveFlow {
  davinciClient: DaVinciClientInstance;
  codeVerifier: string;
  asMetadata: AuthServerMetadata;
  step: number;
  resolve: (token: string) => void;
  reject: (err: Error) => void;
}

export interface DaVinciClientOptions {
  /** OAuth2 client_id of the DaVinci application in PingOne */
  clientId: string;
  /**
   * Redirect URI registered in the DaVinci application.
   * In headless mode DaVinci returns the code in the API response rather
   * than performing a real redirect, but a registered URI is still required.
   */
  redirectUri: string;
  /** Space-delimited scopes to request */
  scope?: string;
}

export class DaVinciMCPClient extends MCPAuthClientBase {
  private activeFlow: ActiveFlow | null = null;

  /**
   * @param endpoint - The MCP server HTTP endpoint
   * @param options  - DaVinci application credentials and redirect URI
   */
  constructor(
    endpoint: string,
    private readonly options: DaVinciClientOptions,
  ) {
    super(endpoint);
  }

  protected async acquireToken(asMetadata: AuthServerMetadata): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      void this.startFlow(asMetadata, resolve, reject);
    });
  }

  private async startFlow(
    asMetadata: AuthServerMetadata,
    resolve: (token: string) => void,
    reject: (err: Error) => void,
  ): Promise<void> {
    try {
      const codeVerifier = generateCodeVerifier();
      const nonce = generateNonce();

      const davinciClient = await davinci({
        config: {
          serverConfig: {
            // DaVinci SDK loads the well-known document to configure itself
            wellknown: `${asMetadata.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`,
          },
          clientId: this.options.clientId,
          redirectUri: this.options.redirectUri,
          scope: this.options.scope ?? 'openid profile',
        },
      });

      this.activeFlow = {
        davinciClient,
        codeVerifier,
        asMetadata,
        step: 0,
        resolve,
        reject,
      };

      const node = await davinciClient.start({
        query: {
          code_challenge: generateCodeChallenge(codeVerifier),
          code_challenge_method: 'S256',
          nonce,
        },
      });

      this.handleNode(node as ContinueNode | SuccessNode);
    } catch (err) {
      this.failFlow(err instanceof Error ? err : new Error(String(err)));
    }
  }

  /**
   * Submit the current step's collector values to DaVinci and advance the flow.
   *
   * Call this from your form submission handler (chat message handler, UI event, etc.)
   * after receiving an 'auth:collectors' event.
   *
   * @param values - Array of { id, value } pairs matching the emitted collectors
   */
  async submitStep(values: CollectorSubmission[]): Promise<void> {
    if (!this.activeFlow) {
      throw new Error('No active DaVinci flow — cannot submit step');
    }

    const { davinciClient } = this.activeFlow;

    try {
      const collectors = davinciClient.getCollectors();

      for (const { id, value } of values) {
        // Find the live collector object by id so the SDK can update its Redux state
        const collector = collectors.find((c) => c.id === id);
        if (collector) {
          // update() returns a typed updater function; we pass value through
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          davinciClient.update(collector as any)(value as any);
        }
      }

      const node = await davinciClient.next();
      this.handleNode(node as ContinueNode | SuccessNode);
    } catch (err) {
      this.failFlow(err instanceof Error ? err : new Error(String(err)));
    }
  }

  // ── Internal node routing ──────────────────────────────────────────────────

  private handleNode(node: ContinueNode | SuccessNode | { status: string }): void {
    if (!this.activeFlow) return;

    if (node.status === 'success') {
      void this.exchangeCode(node as SuccessNode);
    } else if (node.status === 'continue') {
      this.activeFlow.step += 1;
      const event: AuthCollectorsEvent = {
        collectors: this.activeFlow.davinciClient.getCollectors(),
        step: this.activeFlow.step - 1,
      };
      this.emit('auth:collectors', event);
    } else {
      const errorNode = node as { status: string; error?: { message?: string } };
      this.failFlow(
        new Error(`DaVinci flow ended with status '${errorNode.status}': ${errorNode.error?.message ?? 'unknown error'}`),
      );
    }
  }

  private async exchangeCode(node: SuccessNode): Promise<void> {
    if (!this.activeFlow) return;

    const { codeVerifier, asMetadata, resolve, reject } = this.activeFlow;
    this.activeFlow = null;

    const code = node.client?.authorization?.code;
    if (!code) {
      reject(new Error('DaVinci SuccessNode is missing authorization.code'));
      return;
    }

    try {
      const res = await fetch(asMetadata.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: this.options.clientId,
          redirect_uri: this.options.redirectUri,
          code,
          code_verifier: codeVerifier,
        }).toString(),
      });

      if (!res.ok) {
        const body = await res.text();
        throw new Error(`Token exchange after DaVinci flow failed (HTTP ${res.status}): ${body}`);
      }

      const tokens = (await res.json()) as Record<string, unknown>;

      this.tokenSet = {
        access_token: tokens['access_token'] as string,
        token_type: (tokens['token_type'] as string) ?? 'Bearer',
        expires_in: tokens['expires_in'] as number | undefined,
        id_token: tokens['id_token'] as string | undefined,
        refresh_token: tokens['refresh_token'] as string | undefined,
        scope: tokens['scope'] as string | undefined,
        obtained_at: Date.now(),
      } satisfies TokenSet;

      this.emit('auth:complete', { scope: this.tokenSet.scope });
      resolve(this.tokenSet.access_token);
    } catch (err) {
      reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private failFlow(err: Error): void {
    const flow = this.activeFlow;
    this.activeFlow = null;
    flow?.reject(err);
  }
}
