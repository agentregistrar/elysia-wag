import {
  exportPublicJwk,
  generateWagKeyPair,
  signAccessToken,
  signWagToken,
  WAG_GRANT_TYPE_JWT_BEARER,
} from "@agentregistrar/wag";
import { Elysia } from "elysia";
import { describe, expect, it } from "vitest";
import {
  wag,
  wagAccessToken,
  wagAuthorizationServer,
  wagMacro,
} from "../src/index.js";

const WIRP_ISSUER = "https://widp.example.com";
const RS_AUDIENCE = "https://mcp.example.com/mcp";
const AS_ISSUER = "https://auth.example.com";

async function setupKeys() {
  const widpKeys = await generateWagKeyPair("EdDSA", { kid: "widp-key-1" });
  const widpPublicJwk = await exportPublicJwk(widpKeys.publicKey, {
    kid: "widp-key-1",
    alg: "EdDSA",
  });

  const asKeys = await generateWagKeyPair("ES256", { kid: "as-key-1" });
  const asPublicJwk = await exportPublicJwk(asKeys.publicKey, {
    kid: "as-key-1",
    alg: "ES256",
  });

  return { widpKeys, widpPublicJwk, asKeys, asPublicJwk };
}

describe("@agentregistrar/elysia-wag", () => {
  describe("wag() scoped plugin", () => {
    it("verifies valid WAG Bearer token and injects typed wag + wagToken", async () => {
      const { widpKeys, widpPublicJwk } = await setupKeys();

      const app = new Elysia()
        .use(
          wag({
            expectedAudience: RS_AUDIENCE,
            providers: [
              {
                id: "widp-main",
                issuer: WIRP_ISSUER,
                jwks: { keys: [widpPublicJwk] },
              },
            ],
            protectedResource: {
              metadata: {
                resource: RS_AUDIENCE,
                authorizationServers: [AS_ISSUER],
                scopesSupported: ["tools:read", "tools:write"],
              },
            },
          }),
        )
        .get("/whoami", ({ wag: assertion, wagToken }) => {
          // Compile-time check: `wag` and `wagToken` are strictly typed & non-optional.
          const principalKey: string = assertion.principalKey;
          const rawToken: string = wagToken;
          return {
            principalKey,
            subject: assertion.subject,
            scopes: assertion.scopes,
            issuer: assertion.issuer,
            tokenLength: rawToken.length,
          };
        });

      // Public RFC 9728 Protected Resource Metadata route works without Authorization.
      const prmRes = await app.handle(
        new Request(
          "https://mcp.example.com/.well-known/oauth-protected-resource",
        ),
      );
      expect(prmRes.status).toBe(200);
      const prmBody = (await prmRes.json()) as {
        resource: string;
        authorization_servers: string[];
        scopes_supported: string[];
      };
      expect(prmBody.resource).toBe(RS_AUDIENCE);
      expect(prmBody.authorization_servers).toEqual([AS_ISSUER]);
      expect(prmBody.scopes_supported).toEqual(["tools:read", "tools:write"]);

      const token = await signWagToken({
        key: widpKeys.privateKey,
        alg: "EdDSA",
        kid: "widp-key-1",
        issuer: WIRP_ISSUER,
        subject: "agent-alpha",
        audience: RS_AUDIENCE,
        scope: "tools:read",
        jti: "jti-whoami-1",
      });

      const res = await app.handle(
        new Request("https://mcp.example.com/whoami", {
          headers: { authorization: `Bearer ${token}` },
        }),
      );
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        principalKey: "widp-main:agent-alpha",
        subject: "agent-alpha",
        scopes: ["tools:read"],
        issuer: WIRP_ISSUER,
        tokenLength: token.length,
      });

      // Single-use `jti` replay is rejected on the second request.
      const replayRes = await app.handle(
        new Request("https://mcp.example.com/whoami", {
          headers: { authorization: `Bearer ${token}` },
        }),
      );
      expect(replayRes.status).toBe(401);
      expect(replayRes.headers.get("www-authenticate")).toContain(
        'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"',
      );
      expect(replayRes.headers.get("cache-control")).toBe("no-store");
    });

    it("returns 401 with WWW-Authenticate on missing or invalid tokens and 403 on insufficient scope", async () => {
      const { widpKeys, widpPublicJwk } = await setupKeys();
      const otherKeys = await generateWagKeyPair("EdDSA", { kid: "other" });

      const app = new Elysia()
        .use(
          wag({
            expectedAudience: RS_AUDIENCE,
            requiredScopes: ["tools:write"],
            resourceMetadataUrl:
              "https://mcp.example.com/.well-known/oauth-protected-resource",
            providers: [
              {
                id: "widp-main",
                issuer: WIRP_ISSUER,
                jwks: { keys: [widpPublicJwk] },
              },
            ],
          }),
        )
        .post("/tools", ({ wag: assertion }) => ({ ok: true, sub: assertion.subject }));

      // Missing Authorization header -> 401 with resource_metadata
      const missingRes = await app.handle(
        new Request("https://mcp.example.com/tools", { method: "POST" }),
      );
      expect(missingRes.status).toBe(401);
      expect(missingRes.headers.get("www-authenticate")).toBe(
        'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"',
      );
      expect(missingRes.headers.get("cache-control")).toBe("no-store");

      // Invalid signature -> 401 with error="invalid_grant" or "invalid_token"
      const badSigToken = await signWagToken({
        key: otherKeys.privateKey,
        alg: "EdDSA",
        kid: "widp-key-1",
        issuer: WIRP_ISSUER,
        subject: "agent-alpha",
        audience: RS_AUDIENCE,
        scope: "tools:write",
      });
      const badSigRes = await app.handle(
        new Request("https://mcp.example.com/tools", {
          method: "POST",
          headers: { authorization: `Bearer ${badSigToken}` },
        }),
      );
      expect(badSigRes.status).toBe(401);
      expect(badSigRes.headers.get("www-authenticate")).toContain("error=");

      // Wrong audience -> 401
      const wrongAudToken = await signWagToken({
        key: widpKeys.privateKey,
        alg: "EdDSA",
        kid: "widp-key-1",
        issuer: WIRP_ISSUER,
        subject: "agent-alpha",
        audience: "https://other.example.com",
        scope: "tools:write",
      });
      const wrongAudRes = await app.handle(
        new Request("https://mcp.example.com/tools", {
          method: "POST",
          headers: { authorization: `Bearer ${wrongAudToken}` },
        }),
      );
      expect(wrongAudRes.status).toBe(401);

      // Missing required scope -> 403 insufficient_scope
      const readOnlyToken = await signWagToken({
        key: widpKeys.privateKey,
        alg: "EdDSA",
        kid: "widp-key-1",
        issuer: WIRP_ISSUER,
        subject: "agent-alpha",
        audience: RS_AUDIENCE,
        scope: "tools:read",
      });
      const scopeRes = await app.handle(
        new Request("https://mcp.example.com/tools", {
          method: "POST",
          headers: { authorization: `Bearer ${readOnlyToken}` },
        }),
      );
      expect(scopeRes.status).toBe(403);
      const wwwAuth = scopeRes.headers.get("www-authenticate") ?? "";
      expect(wwwAuth).toContain('error="insufficient_scope"');
      expect(wwwAuth).toContain('scope="tools:write"');
      expect(await scopeRes.json()).toMatchObject({
        error: "invalid_scope",
      });
    });

    it("keeps scoped isolation when mounted inside a group or sub-instance", async () => {
      const { widpPublicJwk } = await setupKeys();

      const protectedRoutes = new Elysia({ prefix: "/api" })
        .use(
          wag({
            expectedAudience: RS_AUDIENCE,
            providers: [
              {
                id: "widp-main",
                issuer: WIRP_ISSUER,
                jwks: { keys: [widpPublicJwk] },
              },
            ],
          }),
        )
        .get("/secret", ({ wag: assertion }) => ({ sub: assertion.subject }));

      const app = new Elysia()
        .get("/health", () => ({ status: "ok" }))
        .use(protectedRoutes);

      const healthRes = await app.handle(
        new Request("https://mcp.example.com/health"),
      );
      expect(healthRes.status).toBe(200);
      expect(await healthRes.json()).toEqual({ status: "ok" });

      const secretRes = await app.handle(
        new Request("https://mcp.example.com/api/secret"),
      );
      expect(secretRes.status).toBe(401);
    });
  });

  describe("wagMacro() plugin", () => {
    it("protects only opted-in routes and enforces per-route overrides", async () => {
      const { widpKeys, widpPublicJwk } = await setupKeys();

      const app = new Elysia()
        .use(
          wagMacro({
            expectedAudience: RS_AUDIENCE,
            providers: [
              {
                id: "widp-main",
                issuer: WIRP_ISSUER,
                jwks: { keys: [widpPublicJwk] },
              },
            ],
          }),
        )
        .get("/public", () => ({ public: true }))
        .get(
          "/protected",
          ({ wag: assertion }) => {
            const key: string = assertion.principalKey;
            return { principalKey: key };
          },
          { wag: true },
        )
        .post(
          "/admin",
          ({ wag: assertion }) => ({ admin: assertion.subject }),
          { wag: { requiredScopes: ["tools:write"] } },
        );

      const pubRes = await app.handle(
        new Request("https://mcp.example.com/public"),
      );
      expect(pubRes.status).toBe(200);
      expect(await pubRes.json()).toEqual({ public: true });

      const unauthRes = await app.handle(
        new Request("https://mcp.example.com/protected"),
      );
      expect(unauthRes.status).toBe(401);

      const readToken = await signWagToken({
        key: widpKeys.privateKey,
        alg: "EdDSA",
        kid: "widp-key-1",
        issuer: WIRP_ISSUER,
        subject: "agent-beta",
        audience: RS_AUDIENCE,
        scope: "tools:read",
      });

      const protectedRes = await app.handle(
        new Request("https://mcp.example.com/protected", {
          headers: { authorization: `Bearer ${readToken}` },
        }),
      );
      expect(protectedRes.status).toBe(200);
      expect(await protectedRes.json()).toEqual({
        principalKey: "widp-main:agent-beta",
      });

      const adminDenied = await app.handle(
        new Request("https://mcp.example.com/admin", {
          method: "POST",
          headers: { authorization: `Bearer ${readToken}` },
        }),
      );
      expect(adminDenied.status).toBe(403);

      const writeToken = await signWagToken({
        key: widpKeys.privateKey,
        alg: "EdDSA",
        kid: "widp-key-1",
        issuer: WIRP_ISSUER,
        subject: "agent-beta",
        audience: RS_AUDIENCE,
        scope: "tools:write",
      });
      const adminAllowed = await app.handle(
        new Request("https://mcp.example.com/admin", {
          method: "POST",
          headers: { authorization: `Bearer ${writeToken}` },
        }),
      );
      expect(adminAllowed.status).toBe(200);
      expect(await adminAllowed.json()).toEqual({ admin: "agent-beta" });
    });
  });

  describe("wagAccessToken() plugin", () => {
    it("verifies reusable RFC 9068 at+jwt access tokens", async () => {
      const { asKeys, asPublicJwk } = await setupKeys();

      const app = new Elysia()
        .use(
          wagAccessToken({
            expectedIssuer: AS_ISSUER,
            expectedAudience: RS_AUDIENCE,
            requiredScopes: ["mcp:read"],
            jwks: { keys: [asPublicJwk] },
          }),
        )
        .get("/data", ({ accessToken, accessTokenRaw }) => {
          const subject: string = accessToken.subject;
          const raw: string = accessTokenRaw;
          return { subject, scopes: accessToken.scopes, rawLen: raw.length };
        });

      const at = await signAccessToken({
        key: asKeys.privateKey,
        alg: "ES256",
        kid: "as-key-1",
        issuer: AS_ISSUER,
        subject: "widp-main:agent-1",
        audience: RS_AUDIENCE,
        scope: "mcp:read",
      });

      // Reusable across multiple requests.
      for (let i = 0; i < 2; i++) {
        const res = await app.handle(
          new Request("https://mcp.example.com/data", {
            headers: { authorization: `Bearer ${at}` },
          }),
        );
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({
          subject: "widp-main:agent-1",
          scopes: ["mcp:read"],
          rawLen: at.length,
        });
      }

      const missing = await app.handle(
        new Request("https://mcp.example.com/data"),
      );
      expect(missing.status).toBe(401);
      expect(missing.headers.get("www-authenticate")).toBe("Bearer");

      const lowScopeAt = await signAccessToken({
        key: asKeys.privateKey,
        alg: "ES256",
        kid: "as-key-1",
        issuer: AS_ISSUER,
        subject: "widp-main:agent-1",
        audience: RS_AUDIENCE,
        scope: "other:read",
      });
      const forbidden = await app.handle(
        new Request("https://mcp.example.com/data", {
          headers: { authorization: `Bearer ${lowScopeAt}` },
        }),
      );
      expect(forbidden.status).toBe(403);
      expect(forbidden.headers.get("www-authenticate")).toContain(
        'error="insufficient_scope"',
      );
    });
  });

  describe("wagAuthorizationServer() two-hop flow", () => {
    it("exchanges a WAG assertion at POST /token and serves discovery + JWKS", async () => {
      const { widpKeys, widpPublicJwk, asKeys, asPublicJwk } =
        await setupKeys();

      const asApp = new Elysia().use(
        wagAuthorizationServer({
          expectedAudience: `${AS_ISSUER}/token`,
          providers: [
            {
              id: "widp-main",
              issuer: WIRP_ISSUER,
              jwks: { keys: [widpPublicJwk] },
            },
          ],
          allowedResources: [RS_AUDIENCE],
          requireResource: true,
          allowedScopes: ["mcp:read", "mcp:write"],
          accessTokenSigner: {
            issuer: AS_ISSUER,
            key: asKeys.privateKey,
            alg: "ES256",
            kid: "as-key-1",
            ttlSeconds: 300,
          },
          metadata: {
            issuer: AS_ISSUER,
            scopesSupported: ["mcp:read", "mcp:write"],
          },
          jwks: { keys: [asPublicJwk] },
        }),
      );

      // 1. Check RFC 8414 metadata & JWKS
      const metaRes = await asApp.handle(
        new Request(
          `${AS_ISSUER}/.well-known/oauth-authorization-server`,
        ),
      );
      expect(metaRes.status).toBe(200);
      expect(await metaRes.json()).toMatchObject({
        issuer: AS_ISSUER,
        token_endpoint: `${AS_ISSUER}/token`,
        jwks_uri: `${AS_ISSUER}/.well-known/jwks.json`,
      });

      const jwksRes = await asApp.handle(
        new Request(`${AS_ISSUER}/.well-known/jwks.json`),
      );
      expect(jwksRes.status).toBe(200);
      expect(jwksRes.headers.get("content-type")).toContain(
        "application/jwk-set+json",
      );
      expect(await jwksRes.json()).toEqual({ keys: [asPublicJwk] });

      // 2. Exchange WAG assertion at POST /token
      const assertion = await signWagToken({
        key: widpKeys.privateKey,
        alg: "EdDSA",
        kid: "widp-key-1",
        issuer: WIRP_ISSUER,
        subject: "agent-two-hop",
        audience: `${AS_ISSUER}/token`,
        scope: "mcp:read",
        jti: "jti-two-hop-1",
      });

      const formBody = new URLSearchParams({
        grant_type: WAG_GRANT_TYPE_JWT_BEARER,
        assertion,
        resource: RS_AUDIENCE,
        scope: "mcp:read",
      });

      const tokenRes = await asApp.handle(
        new Request(`${AS_ISSUER}/token`, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
          },
          body: formBody.toString(),
        }),
      );
      expect(tokenRes.status).toBe(200);
      const tokenBody = (await tokenRes.json()) as {
        access_token: string;
        token_type: string;
        expires_in: number;
        scope: string;
      };
      expect(tokenBody.token_type).toBe("Bearer");
      expect(tokenBody.expires_in).toBe(300);
      expect(tokenBody.scope).toBe("mcp:read");
      expect(typeof tokenBody.access_token).toBe("string");

      // 3. Replaying the same WAG assertion to POST /token is rejected
      const replayTokenRes = await asApp.handle(
        new Request(`${AS_ISSUER}/token`, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
          },
          body: formBody.toString(),
        }),
      );
      expect(replayTokenRes.status).toBe(400);
      expect(await replayTokenRes.json()).toMatchObject({
        error: "invalid_grant",
      });

      // 4. Present the minted access_token to an Elysia RS protected by wagAccessToken()
      const rsApp = new Elysia()
        .use(
          wagAccessToken({
            expectedIssuer: AS_ISSUER,
            expectedAudience: RS_AUDIENCE,
            requiredScopes: ["mcp:read"],
            jwks: { keys: [asPublicJwk] },
          }),
        )
        .get("/resource", ({ accessToken }) => ({
          sub: accessToken.subject,
          aud: accessToken.audience,
          scopes: accessToken.scopes,
        }));

      const rsRes = await rsApp.handle(
        new Request("https://mcp.example.com/resource", {
          headers: {
            authorization: `Bearer ${tokenBody.access_token}`,
          },
        }),
      );
      expect(rsRes.status).toBe(200);
      expect(await rsRes.json()).toEqual({
        sub: "widp-main:agent-two-hop",
        aud: RS_AUDIENCE,
        scopes: ["mcp:read"],
      });
    });
  });
});
