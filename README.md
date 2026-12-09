# @agentregistrar/elysia-wag

ElysiaJS plugin for **Workload Authorization Grant (WAG / RFC 7523 `jwt-bearer`)**, **RFC 9068 `at+jwt` access token verification**, **RFC 9728 Protected Resource Metadata**, and an optional **OAuth 2.0 Authorization Server (`POST /token`)** built on [`@agentregistrar/wag`](https://github.com/agentregistrar/wag).

Because ElysiaJS is Bun-first and Web Standard `Request`/`Response` native, `@agentregistrar/elysia-wag` runs with pure WebCrypto across Bun and Node.js with zero extra runtime dependencies beyond `@agentregistrar/wag` and `elysia`.

## Installation

```bash
bun add @agentregistrar/elysia-wag @agentregistrar/wag elysia
# or
pnpm add @agentregistrar/elysia-wag @agentregistrar/wag elysia
```

## Quick Start

### 1. Scoped WAG Resource Server (`wag()`)

Verifies `Authorization: Bearer <wag>` assertions, enforces single-use `jti` replay protection, returns RFC 6750 / RFC 9728 `WWW-Authenticate` challenges on `401`/`403`, and injects strictly typed `wag` (`VerifiedWagAssertion`) and `wagToken` (`string`) into the Elysia context.

```ts
import { Elysia } from "elysia";
import { wag } from "@agentregistrar/elysia-wag";

const app = new Elysia()
  .use(
    wag({
      expectedAudience: "https://mcp.example.com/mcp",
      providers: [
        {
          id: "widp-main",
          issuer: "https://widp.example.com",
        },
      ],
      protectedResource: {
        metadata: {
          resource: "https://mcp.example.com/mcp",
          authorizationServers: ["https://auth.example.com"],
          scopesSupported: ["tools:read", "tools:write"],
        },
      },
    }),
  )
  .get("/whoami", ({ wag }) => ({
    principalKey: wag.principalKey,
    subject: wag.subject,
    scopes: wag.scopes,
  }));
```

By default `wag()` uses `as: "scoped"`, so it applies to the mounting instance and its children without leaking globally. Pass `as: "global"` or `as: "local"` to customize propagation.

### 2. Per-Route Opt-In (`wagMacro()`)

Use `wagMacro()` when you want public and protected routes side-by-side, with per-route scope overrides:

```ts
import { Elysia } from "elysia";
import { wagMacro } from "@agentregistrar/elysia-wag";

const app = new Elysia()
  .use(
    wagMacro({
      expectedAudience: "https://mcp.example.com/mcp",
      providers: [{ id: "widp-main", issuer: "https://widp.example.com" }],
    }),
  )
  .get("/health", () => ({ ok: true }))
  .get("/tools", ({ wag }) => ({ principal: wag.principalKey }), {
    wag: true,
  })
  .post("/tools/run", ({ wag }) => ({ actor: wag.subject }), {
    wag: { requiredScopes: ["tools:write"] },
  });
```

### 3. RFC 9068 Access Token Verification (`wagAccessToken()`)

For two-hop deployments where an Authorization Server exchanges a single-use WAG assertion for a reusable RFC 9068 `at+jwt` access token:

```ts
import { Elysia } from "elysia";
import { wagAccessToken } from "@agentregistrar/elysia-wag";

const app = new Elysia()
  .use(
    wagAccessToken({
      expectedIssuer: "https://auth.example.com",
      expectedAudience: "https://mcp.example.com/mcp",
      requiredScopes: ["mcp:read"],
    }),
  )
  .get("/resource", ({ accessToken }) => ({
    sub: accessToken.subject,
    scopes: accessToken.scopes,
  }));
```

### 4. Optional Authorization Server (`wagAuthorizationServer()`)

Mounts `POST /token` (with Elysia `{ parse: "none" }` so the bounded `application/x-www-form-urlencoded` stream is read directly by `@agentregistrar/wag`), plus optional `GET /.well-known/oauth-authorization-server` and `GET /.well-known/jwks.json`:

```ts
import { Elysia } from "elysia";
import { wagAuthorizationServer } from "@agentregistrar/elysia-wag";

const authApp = new Elysia().use(
  wagAuthorizationServer({
    expectedAudience: "https://auth.example.com/token",
    providers: [{ id: "widp-main", issuer: "https://widp.example.com" }],
    allowedResources: ["https://mcp.example.com/mcp"],
    requireResource: true,
    allowedScopes: ["mcp:read", "mcp:write"],
    accessTokenSigner: {
      issuer: "https://auth.example.com",
      key: asPrivateJwk,
      alg: "ES256",
      kid: "as-key-1",
    },
    metadata: {
      issuer: "https://auth.example.com",
      scopesSupported: ["mcp:read", "mcp:write"],
    },
    jwks: { keys: [asPublicJwk] },
  }),
);
```

## License

Apache-2.0
