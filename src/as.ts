import {
  buildWagAsMetadata,
  createWagTokenEndpoint,
  extractPublicJwks,
} from "@agentregistrar/wag";
import { Elysia } from "elysia";
import type { ElysiaWagAsOptions } from "./types.js";

const DEFAULT_TOKEN_PATH = "/token";
const DEFAULT_METADATA_PATH = "/.well-known/oauth-authorization-server";
const DEFAULT_JWKS_PATH = "/.well-known/jwks.json";
const DEFAULT_CACHE_CONTROL = "public, max-age=300";

function normalizeRoutePath(path: string): string {
  return path.startsWith("/") ? path : `/${path}`;
}

/**
 * Optional ElysiaJS Authorization Server plugin that mounts:
 * - `POST /token` (`application/x-www-form-urlencoded`, `parse: "none"`)
 *   exchanging Workload Authorization Grants for RFC 9068 access tokens.
 * - Optional `GET /.well-known/oauth-authorization-server` (RFC 8414 metadata).
 * - Optional `GET /.well-known/jwks.json` (public JWKS).
 */
export function wagAuthorizationServer(options: ElysiaWagAsOptions) {
  const endpoint = createWagTokenEndpoint(options);
  const tokenPath = normalizeRoutePath(options.tokenPath ?? DEFAULT_TOKEN_PATH);
  const metadataPath = normalizeRoutePath(
    options.metadataPath ?? DEFAULT_METADATA_PATH,
  );
  const jwksPath = normalizeRoutePath(options.jwksPath ?? DEFAULT_JWKS_PATH);
  const cacheControl = options.metadataCacheControl ?? DEFAULT_CACHE_CONTROL;

  const app = new Elysia({
    name: options.name ?? "@agentregistrar/elysia-wag/as",
    seed: options,
  });

  // `parse: "none"` prevents Elysia from consuming `request.body` before
  // `createWagTokenEndpoint` reads the bounded `application/x-www-form-urlencoded` payload.
  app.post(tokenPath, ({ request }) => endpoint.handle(request), {
    parse: "none",
  });

  if (options.metadata) {
    const issuer = options.metadata.issuer.trim().replace(/\/+$/, "");
    const metadataPayload = JSON.stringify(
      buildWagAsMetadata({
        ...options.metadata,
        tokenEndpoint: options.metadata.tokenEndpoint ?? `${issuer}${tokenPath}`,
        jwksUri:
          options.metadata.jwksUri ??
          (options.jwks ? `${issuer}${jwksPath}` : undefined),
      }),
    );
    app.get(metadataPath, () => {
      return new Response(metadataPayload, {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": cacheControl,
        },
      });
    });
  }

  if (options.jwks) {
    const jwksPayload = JSON.stringify({
      keys: extractPublicJwks(options.jwks),
    });
    app.get(jwksPath, () => {
      return new Response(jwksPayload, {
        status: 200,
        headers: {
          "content-type": "application/jwk-set+json; charset=utf-8",
          "cache-control": cacheControl,
        },
      });
    });
  }

  return app;
}
