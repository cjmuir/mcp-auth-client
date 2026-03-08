/**
 * @pingidentity/mcp-auth-client
 *
 * MCP client with automatic DaVinci and PKCE authentication.
 *
 * Implements the 401 → RFC 9728 discovery → auth flow → retry chain
 * that no existing SDK provides.
 *
 * Usage:
 *
 * // With DaVinci headless flow:
 * import { DaVinciMCPClient } from '@pingidentity/mcp-auth-client';
 * const client = new DaVinciMCPClient('https://mcp.example.com/mcp', {
 *   clientId: 'c8cb7c88-...',
 *   redirectUri: 'https://agent.example.com/oauth/callback',
 * });
 * client.on('auth:collectors', ({ collectors }) => sendToChat(collectors));
 * // In your chat message handler:
 * await client.submitStep([{ id: 'username', value: 'user@example.com' }, ...]);
 * const result = await client.callTool('get-user-profile', {});
 *
 * // With standard PKCE:
 * import { PKCEMCPClient } from '@pingidentity/mcp-auth-client';
 * const client = new PKCEMCPClient('https://mcp.example.com/mcp', clientId, redirectUri);
 * client.on('auth:redirect', ({ authorizationUrl }) => res.redirect(authorizationUrl));
 * // In your /oauth/callback route:
 * await client.receiveAuthCode(req.query.code, req.query.state);
 */

// Core clients
export { MCPAuthClientBase } from './base.js';
export { PKCEMCPClient } from './pkce-client.js';
export { DaVinciMCPClient } from './davinci-client.js';
export type { DaVinciClientOptions } from './davinci-client.js';

// Discovery utilities (useful for custom implementations)
export {
  discoverFromChallenge,
  fetchAuthServerMetadata,
  fetchProtectedResourceMetadata,
  parseResourceMetadataUrl,
} from './discovery.js';

// PKCE utilities (useful for custom implementations)
export {
  generateCodeVerifier,
  generateCodeChallenge,
  generateState,
  generateNonce,
} from './pkce.js';

// Types
export type {
  AuthServerMetadata,
  ProtectedResourceMetadata,
  TokenSet,
  AuthRedirectEvent,
  AuthCollectorsEvent,
  AuthCompleteEvent,
  CollectorSubmission,
} from './types.js';
