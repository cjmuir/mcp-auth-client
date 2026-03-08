/**
 * PKCEMCPClient
 *
 * MCPAuthClientBase implementation using standard OAuth 2.1 Authorization Code
 * + PKCE (RFC 7636). Suitable for any OIDC-compliant authorization server.
 *
 * Flow:
 *   1. MCP call returns 401 → base class runs RFC 9728 discovery → calls acquireToken()
 *   2. Generates PKCE verifier/challenge, state, nonce
 *   3. Emits 'auth:redirect' with the authorization URL
 *   4. Host application redirects the browser (or opens a window) to that URL
 *   5. User authenticates; AS redirects to redirectUri with ?code=&state=
 *   6. Host calls client.receiveAuthCode(code, state) from its callback handler
 *   7. Token exchange happens here (server-side — browser never sees the token)
 *   8. Pending MCP call retries with the new Bearer token
 *
 * Events emitted:
 *   'auth:start'      — fired by base class on every 401
 *   'auth:redirect'   — { authorizationUrl: string, state: string }
 *   'auth:complete'   — { scope?: string }
 */

import { jwtVerify, createRemoteJWKSet } from 'jose';
import { MCPAuthClientBase } from './base.js';
import { generateCodeVerifier, generateCodeChallenge, generateState, generateNonce } from './pkce.js';
import type { AuthServerMetadata, TokenSet, AuthRedirectEvent } from './types.js';

interface PendingPKCE {
  codeVerifier: string;
  state: string;
  nonce: string;
  asMetadata: AuthServerMetadata;
}

export class PKCEMCPClient extends MCPAuthClientBase {
  private pendingPKCE: PendingPKCE | null = null;
  private pendingCallbacks: Map<string, (token: string) => void> = new Map();

  /**
   * @param endpoint     - The MCP server HTTP endpoint (e.g. https://mcp.example.com/mcp)
   * @param clientId     - OAuth2 client_id registered in PingOne
   * @param redirectUri  - The callback URI registered in PingOne (must match exactly)
   * @param scope        - Space-delimited scopes to request
   */
  constructor(
    endpoint: string,
    private readonly clientId: string,
    private readonly redirectUri: string,
    private readonly scope: string = 'openid profile',
  ) {
    super(endpoint);
  }

  protected async acquireToken(asMetadata: AuthServerMetadata): Promise<string> {
    const codeVerifier = generateCodeVerifier();
    const state = generateState();
    const nonce = generateNonce();

    this.pendingPKCE = { codeVerifier, state, nonce, asMetadata };

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      scope: this.scope,
      state,
      nonce,
      code_challenge: generateCodeChallenge(codeVerifier),
      code_challenge_method: 'S256',
    });

    const event: AuthRedirectEvent = {
      authorizationUrl: `${asMetadata.authorization_endpoint}?${params.toString()}`,
      state,
    };
    this.emit('auth:redirect', event);

    return new Promise<string>((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.pendingCallbacks.delete(state);
        this.pendingPKCE = null;
        reject(new Error('Authentication timed out after 5 minutes'));
      }, 5 * 60 * 1000);

      this.pendingCallbacks.set(state, (token) => {
        clearTimeout(timeout);
        resolve(token);
      });
    });
  }

  /**
   * Call this from your /oauth/callback route handler.
   *
   * Validates the CSRF state, exchanges the authorization code for tokens
   * server-side, verifies the ID token signature + nonce via JWKS, then
   * resolves the pending MCP call with the access token.
   *
   * @throws if state mismatches (CSRF), token exchange fails, or nonce is invalid
   */
  async receiveAuthCode(code: string, returnedState: string): Promise<void> {
    if (!this.pendingPKCE) {
      throw new Error('No pending PKCE state — unexpected authorization callback');
    }

    // CSRF protection
    if (returnedState !== this.pendingPKCE.state) {
      throw new Error('State parameter mismatch — possible CSRF attack, discarding');
    }

    const { codeVerifier, nonce, asMetadata, state } = this.pendingPKCE;
    this.pendingPKCE = null;

    const res = await fetch(asMetadata.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: this.clientId,
        redirect_uri: this.redirectUri,
        code,
        code_verifier: codeVerifier,
      }).toString(),
    });

    if (!res.ok) {
      const body = await res.text();
      throw new Error(`Token exchange failed (HTTP ${res.status}): ${body}`);
    }

    const tokens = (await res.json()) as Record<string, unknown>;

    // Verify ID token signature and nonce using the authorization server's JWKS
    if (tokens['id_token'] && asMetadata.jwks_uri) {
      const JWKS = createRemoteJWKSet(new URL(asMetadata.jwks_uri));
      const { payload } = await jwtVerify(tokens['id_token'] as string, JWKS, {
        issuer: asMetadata.issuer,
        audience: this.clientId,
      });
      if (payload['nonce'] !== nonce) {
        throw new Error('ID token nonce mismatch — possible replay attack, discarding tokens');
      }
    }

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

    const callback = this.pendingCallbacks.get(state);
    if (callback) {
      this.pendingCallbacks.delete(state);
      callback(this.tokenSet.access_token);
    }
  }
}
