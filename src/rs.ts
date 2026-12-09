import {
  buildProtectedResourceMetadata,
  createAccessTokenVerifier,
  createWagVerifier,
} from "@agentregistrar/wag";
import { Elysia, status } from "elysia";
import type {
  ElysiaAccessTokenOptions,
  ElysiaProtectedResourceOptions,
  ElysiaWagOptions,
  ElysiaWagPluginScope,
  ElysiaWagRouteOptions,
} from "./types.js";

const DEFAULT_PROTECTED_RESOURCE_PATH =
  "/.well-known/oauth-protected-resource";
const DEFAULT_CACHE_CONTROL = "public, max-age=300";

function normalizeRoutePath(path: string): string {
  return path.startsWith("/") ? path : `/${path}`;
}

function resolveResourceMetadataUrl(options: {
  resourceMetadataUrl?: string;
  protectedResource?: ElysiaProtectedResourceOptions;
}): string | undefined {
  if (options.resourceMetadataUrl) return options.resourceMetadataUrl;
  const resource = options.protectedResource?.metadata.resource;
  if (!resource) return undefined;
  try {
    const origin = new URL(resource).origin;
    const path = normalizeRoutePath(
      options.protectedResource?.path ?? DEFAULT_PROTECTED_RESOURCE_PATH,
    );
    return `${origin}${path}`;
  } catch {
    return undefined;
  }
}

function attachProtectedResourceRoute(
  app: Elysia<any, any, any, any, any, any, any>,
  protectedResource: ElysiaProtectedResourceOptions,
): void {
  const path = normalizeRoutePath(
    protectedResource.path ?? DEFAULT_PROTECTED_RESOURCE_PATH,
  );
  const cacheControl = protectedResource.cacheControl ?? DEFAULT_CACHE_CONTROL;
  const document = buildProtectedResourceMetadata(protectedResource.metadata);
  const payload = JSON.stringify(document);

  app.get(path, () => {
    return new Response(payload, {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": cacheControl,
      },
    });
  });
}

function applyAuthHeaders(
  response: Response,
  set: { headers: Record<string, string | number> },
): void {
  const wwwAuthenticate = response.headers.get("www-authenticate");
  if (wwwAuthenticate) {
    set.headers["www-authenticate"] = wwwAuthenticate;
  }
  const cacheControl = response.headers.get("cache-control");
  if (cacheControl) {
    set.headers["cache-control"] = cacheControl;
  }
}

/**
 * ElysiaJS plugin that verifies incoming `Authorization: Bearer <wag>`
 * Workload Authorization Grants and injects typed `wag` (`VerifiedWagAssertion`)
 * and `wagToken` (`string`) into the route context.
 */
export function wag<const TScope extends ElysiaWagPluginScope = "scoped">(
  options: ElysiaWagOptions<TScope>,
) {
  const resourceMetadataUrl = resolveResourceMetadataUrl(options);
  const verifier = createWagVerifier({
    ...options,
    resourceMetadataUrl,
  });

  const app = new Elysia({
    name: options.name ?? "@agentregistrar/elysia-wag",
    seed: options,
  });

  if (options.protectedResource) {
    attachProtectedResourceRoute(app, options.protectedResource);
  }

  return app.resolve(
    { as: (options.as ?? "scoped") as TScope },
    async ({ request, set }) => {
      const result = await verifier.verifyRequest(request);
      if (!result.ok) {
        applyAuthHeaders(result.response, set);
        return status(
          result.status as 401 | 403,
          result.error.toOAuthErrorBody(),
        );
      }
      return {
        wag: result.assertion,
        wagToken: result.token,
      };
    },
  );
}

/**
 * ElysiaJS macro plugin that lets individual routes opt into WAG verification
 * via `{ wag: true }` or `{ wag: { requiredScopes: [...] } }`, while leaving
 * sibling routes public.
 */
export function wagMacro(options: ElysiaWagOptions) {
  const resourceMetadataUrl = resolveResourceMetadataUrl(options);
  const verifier = createWagVerifier({
    ...options,
    resourceMetadataUrl,
  });

  const app = new Elysia({
    name: options.name ?? "@agentregistrar/elysia-wag",
    seed: options,
  });

  if (options.protectedResource) {
    attachProtectedResourceRoute(app, options.protectedResource);
  }

  return app.macro({
    wag(routeConfig: true | ElysiaWagRouteOptions) {
      if (!routeConfig) return undefined as never;
      const overrides = routeConfig === true ? undefined : routeConfig;

      return {
        async resolve({ request, set, status }) {
          const result = await verifier.verifyRequest(request, overrides);
          if (!result.ok) {
            applyAuthHeaders(result.response, set);
            return status(
              result.status as 401 | 403,
              result.error.toOAuthErrorBody(),
            );
          }
          return {
            wag: result.assertion,
            wagToken: result.token,
          };
        },
      };
    },
  });
}

/**
 * ElysiaJS plugin that verifies incoming `Authorization: Bearer <at+jwt>`
 * RFC 9068 access tokens (for example minted by `wagAuthorizationServer()`)
 * and injects typed `accessToken` (`VerifiedAccessToken`) and `accessTokenRaw` (`string`).
 */
export function wagAccessToken<
  const TScope extends ElysiaWagPluginScope = "scoped",
>(options: ElysiaAccessTokenOptions<TScope>) {
  const resourceMetadataUrl = resolveResourceMetadataUrl(options);
  const verifier = createAccessTokenVerifier({
    ...options,
    resourceMetadataUrl,
  });

  const app = new Elysia({
    name: options.name ?? "@agentregistrar/elysia-wag/access-token",
    seed: options,
  });

  if (options.protectedResource) {
    attachProtectedResourceRoute(app, options.protectedResource);
  }

  return app.resolve(
    { as: (options.as ?? "scoped") as TScope },
    async ({ request, set }) => {
      const result = await verifier.verifyRequest(request);
      if (!result.ok) {
        applyAuthHeaders(result.response, set);
        return status(
          result.status as 401 | 403,
          result.error.toOAuthErrorBody(),
        );
      }
      return {
        accessToken: result.accessToken,
        accessTokenRaw: result.token,
      };
    },
  );
}
