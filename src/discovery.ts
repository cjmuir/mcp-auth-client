/**
 * RFC 9728 + OIDC discovery chain.
 *
 * The full flow:
 *   WWW-Authenticate header
 *     → resource_metadata URL
 *     → Protected Resource Metadata (RFC 9728)
 *     → authorization_servers[0]
 *     → OIDC /.well-known/openid-configuration
 *     → AuthServerMetadata
 */

import type { AuthServerMetadata, ProtectedResourceMetadata } from './types.js';

/**
 * Extract the resource_metadata URL from a WWW-Authenticate: Bearer header.
 *
 * Per MCP Authorization spec, the header looks like:
 *   Bearer realm="mcp", resource_metadata="https://resource.example.com/.well-known/oauth-protected-resource"
 */
export function parseResourceMetadataUrl(wwwAuthenticate: string): string | null {
  const match = wwwAuthenticate.match(/resource_metadata="([^"]+)"/);
  return match ? match[1] : null;
}

/**
 * Fetch Protected Resource Metadata from a resource server.
 * Returns the parsed JSON — caller is responsible for extracting authorization_servers.
 */
export async function fetchProtectedResourceMetadata(url: string): Promise<ProtectedResourceMetadata> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed to fetch Protected Resource Metadata from ${url}: HTTP ${res.status}`);
  }
  return res.json() as Promise<ProtectedResourceMetadata>;
}

/**
 * Fetch OIDC authorization server metadata from an issuer URL.
 * Tries /.well-known/openid-configuration (OIDC).
 */
export async function fetchAuthServerMetadata(issuer: string): Promise<AuthServerMetadata> {
  const base = issuer.endsWith('/') ? issuer.slice(0, -1) : issuer;
  const url = `${base}/.well-known/openid-configuration`;
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed to fetch authorization server metadata from ${url}: HTTP ${res.status}`);
  }
  return res.json() as Promise<AuthServerMetadata>;
}

/**
 * Run the full RFC 9728 discovery chain from a WWW-Authenticate header value.
 *
 * Parses resource_metadata URL → fetches Protected Resource Metadata →
 * fetches OIDC metadata for the first listed authorization server.
 *
 * This is the entry point called by MCPAuthClientBase on every 401.
 */
export async function discoverFromChallenge(wwwAuthenticate: string): Promise<AuthServerMetadata> {
  const metadataUrl = parseResourceMetadataUrl(wwwAuthenticate);
  if (!metadataUrl) {
    throw new Error(
      'WWW-Authenticate header is missing the resource_metadata parameter. ' +
      'The MCP server may not implement RFC 9728.',
    );
  }

  const prm = await fetchProtectedResourceMetadata(metadataUrl);
  const servers = prm.authorization_servers ?? [];
  if (servers.length === 0) {
    throw new Error(
      `Protected Resource Metadata at ${metadataUrl} contains no authorization_servers.`,
    );
  }

  return fetchAuthServerMetadata(servers[0]);
}
