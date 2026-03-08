# @cjmuir/mcp-auth-client

> **⚠️ SAMPLE CODE — NOT SUPPORTED**
>
> This is a proof-of-concept / sample implementation. It is **not an official Ping Identity product**, is **not supported**, and is provided **as-is** for demonstration and learning purposes only. Do not use in production without thorough review and testing.

---

MCP client with automatic DaVinci and PKCE authentication for Node.js and React.

Implements the **401 → RFC 9728 discovery → auth flow → retry** chain required by the [MCP Authorization specification](https://spec.modelcontextprotocol.io/specification/2025-03-26/basic/authorization/). No existing SDK covers this end-to-end; this package bridges:

- [`@modelcontextprotocol/sdk`](https://github.com/modelcontextprotocol/typescript-sdk) — MCP protocol
- [`@forgerock/davinci-client`](https://www.npmjs.com/package/@forgerock/davinci-client) — PingOne DaVinci headless flows
- [`jose`](https://github.com/panva/jose) — JWT/JWKS signature verification

## Installation

```bash
npm install @cjmuir/mcp-auth-client
```

> Consumers need a GitHub token with `read:packages` scope and an `.npmrc` pointing `@cjmuir` at GitHub Packages — see [GitHub Packages docs](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-npm-registry).

## Quick start

### DaVinci headless flow (recommended for PingOne)

```typescript
import { DaVinciMCPClient } from '@cjmuir/mcp-auth-client';

const client = new DaVinciMCPClient('https://mcp.example.com/mcp', {
  clientId: process.env.PINGONE_CLIENT_ID!,
  redirectUri: 'https://agent.example.com/oauth/callback',
  scope: 'openid profile',
});

// Fired when DaVinci needs user input (username/password, MFA, etc.)
client.on('auth:collectors', ({ collectors, step }) => {
  // Send collectors to your UI over WebSocket, SSE, etc.
  ws.send(JSON.stringify({ type: 'auth:collectors', collectors, step }));
});

client.on('auth:complete', ({ scope }) => {
  console.log('Authenticated, scopes:', scope);
});

// MCP call — triggers auth automatically on first call
const result = await client.callTool('get-user-profile', {});

// When user submits the form in the UI:
await client.submitStep([
  { id: 'username', value: 'user@example.com' },
  { id: 'password', value: 's3cr3t' },
]);
```

### Standard PKCE (any OIDC server)

```typescript
import { PKCEMCPClient } from '@cjmuir/mcp-auth-client';

const client = new PKCEMCPClient(
  'https://mcp.example.com/mcp',
  process.env.CLIENT_ID!,
  'https://agent.example.com/oauth/callback',
  'openid profile',
);

// Fired when the user needs to log in
client.on('auth:redirect', ({ authorizationUrl }) => {
  res.redirect(authorizationUrl); // Express route, etc.
});

// In your /oauth/callback Express route:
app.get('/oauth/callback', async (req, res) => {
  await client.receiveAuthCode(req.query.code as string, req.query.state as string);
  res.send('Authenticated');
});

const tools = await client.listTools();
```

### React hook

```tsx
import { useAuthMCPClient } from '@cjmuir/mcp-auth-client/react';

function ChatWindow({ client }) {
  const auth = useAuthMCPClient(client);

  if (auth.status === 'auth:collectors') {
    return <DaVinciForm collectors={auth.collectors} onSubmit={client.submitStep} />;
  }
  if (auth.status === 'auth:redirect') {
    return <a href={auth.authorizationUrl}>Log in to continue</a>;
  }
  return <Chat />;
}
```

## How it works

```
MCP tool call
  → 401 Unauthorized + WWW-Authenticate: Bearer resource_metadata="..."
  → GET /.well-known/oauth-protected-resource  (RFC 9728)
  → extract authorization_servers[0]
  → GET {issuer}/.well-known/openid-configuration
  → acquireToken()   ← DaVinci flow or PKCE redirect
  → retry original call with Bearer token
```

## API

### `MCPAuthClientBase` (abstract)

| Method | Description |
|---|---|
| `connect()` | Send MCP `initialize` (triggers auth if needed) |
| `listTools()` | MCP `tools/list` |
| `callTool(name, args)` | MCP `tools/call` |
| `listResources()` | MCP `resources/list` |
| `readResource(uri)` | MCP `resources/read` |
| `isTokenValid()` | Check stored token expiry |
| `clearToken()` | Discard stored token |

Events: `auth:start`, `auth:complete`

### `DaVinciMCPClient extends MCPAuthClientBase`

Additional method: `submitStep(values: CollectorSubmission[])` — advance the DaVinci flow with user-provided values.

Additional event: `auth:collectors` — `{ collectors, step }`

### `PKCEMCPClient extends MCPAuthClientBase`

Additional method: `receiveAuthCode(code, state)` — call from your `/oauth/callback` route handler.

Additional event: `auth:redirect` — `{ authorizationUrl, state }`

## License

Apache-2.0
