/**
 * PKCE (RFC 7636) helpers using Node.js built-in crypto.
 * No dependencies — pure Node crypto module.
 */

import { randomBytes, createHash } from 'crypto';

/** RFC 7636 §4.1 — 43-128 char Base64URL-encoded random string */
export function generateCodeVerifier(): string {
  return randomBytes(32).toString('base64url');
}

/** RFC 7636 §4.2 — S256 code challenge from verifier */
export function generateCodeChallenge(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

/** CSRF protection state parameter — 32 random bytes */
export function generateState(): string {
  return randomBytes(32).toString('base64url');
}

/** OpenID Connect nonce — 16 random bytes */
export function generateNonce(): string {
  return randomBytes(16).toString('base64url');
}
