/**
 * Shared types for @pingidentity/mcp-auth-client
 */

/**
 * Normalized subset of an OIDC authorization server metadata document.
 * Populated from /.well-known/openid-configuration after RFC 9728 discovery.
 */
export interface AuthServerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  introspection_endpoint?: string;
  revocation_endpoint?: string;
  end_session_endpoint?: string;
  jwks_uri?: string;
  scopes_supported?: string[];
}

/**
 * RFC 9728 Protected Resource Metadata.
 * Returned from the MCP server's /.well-known/oauth-protected-resource endpoint.
 */
export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  bearer_methods_supported?: string[];
  scopes_supported?: string[];
}

/**
 * An OAuth2 token set stored server-side in the MCP client.
 * The browser never sees this.
 */
export interface TokenSet {
  access_token: string;
  token_type: string;
  expires_in?: number;
  id_token?: string;
  refresh_token?: string;
  scope?: string;
  /** Millisecond timestamp of when the token was obtained. */
  obtained_at: number;
}

/**
 * Emitted by PKCEMCPClient on 'auth:redirect'.
 * The host application should open this URL in a browser.
 */
export interface AuthRedirectEvent {
  authorizationUrl: string;
  state: string;
}

/**
 * Emitted by DaVinciMCPClient on 'auth:collectors'.
 * The host application should render the collectors as a form.
 */
export interface AuthCollectorsEvent {
  /** DaVinci Collectors[] — use @forgerock/davinci-client types for full type info. */
  collectors: unknown[];
  /** 0 for the first step, increments for each subsequent step (e.g. MFA). */
  step: number;
}

/**
 * Emitted by both client types on 'auth:complete'.
 */
export interface AuthCompleteEvent {
  scope?: string;
}

/**
 * A single collector value submission from the UI to DaVinciMCPClient.submitStep().
 */
export interface CollectorSubmission {
  /** collector.id from the AuthCollectorsEvent */
  id: string;
  /** The user-provided value (string for text/password, string[] for multi-select) */
  value: string | string[];
}
