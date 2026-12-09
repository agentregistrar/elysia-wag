import type {
  AccessTokenVerifierConfig,
  BuildProtectedResourceMetadataOptions,
  BuildWagAsMetadataOptions,
  JwksInput,
  WagTokenEndpointConfig,
  WagVerifierConfig,
} from "@agentregistrar/wag";

/**
 * ElysiaJS plugin propagation scope for `.resolve()` hooks.
 * Defaults to `"scoped"` so auth context flows to the mounting app without leaking globally.
 */
export type ElysiaWagPluginScope = "local" | "scoped" | "global";

/**
 * Options for serving an RFC 9728 OAuth 2.0 Protected Resource Metadata document
 * (`GET /.well-known/oauth-protected-resource`) alongside an Elysia resource server.
 */
export interface ElysiaProtectedResourceOptions {
  /** Metadata options passed to `buildProtectedResourceMetadata()`. */
  metadata: BuildProtectedResourceMetadataOptions;
  /** Route path for the metadata document (defaults to `"/.well-known/oauth-protected-resource"`). */
  path?: string;
  /** `Cache-Control` header value (defaults to `"public, max-age=300"`). */
  cacheControl?: string;
}

/** Configuration for the `wag()` and `wagMacro()` ElysiaJS resource server plugins. */
export interface ElysiaWagOptions<
  TScope extends ElysiaWagPluginScope = ElysiaWagPluginScope,
> extends WagVerifierConfig {
  /** Elysia plugin instance name (defaults to `"@agentregistrar/elysia-wag"`). */
  name?: string;
  /** Elysia hook propagation scope for `wag()` (defaults to `"scoped"`). */
  as?: TScope;
  /** Optional public RFC 9728 Protected Resource Metadata route. */
  protectedResource?: ElysiaProtectedResourceOptions;
}

/** Per-route overrides accepted by the `wagMacro()` route option (`{ wag: ... }`). */
export type ElysiaWagRouteOptions = Partial<WagVerifierConfig>;

/** Configuration for the `wagAccessToken()` ElysiaJS resource server plugin (RFC 9068 `at+jwt`). */
export interface ElysiaAccessTokenOptions<
  TScope extends ElysiaWagPluginScope = ElysiaWagPluginScope,
> extends AccessTokenVerifierConfig {
  /** Elysia plugin instance name (defaults to `"@agentregistrar/elysia-wag/access-token"`). */
  name?: string;
  /** Elysia hook propagation scope (defaults to `"scoped"`). */
  as?: TScope;
  /** Optional public RFC 9728 Protected Resource Metadata route. */
  protectedResource?: ElysiaProtectedResourceOptions;
}

/** Configuration for the optional `wagAuthorizationServer()` ElysiaJS plugin. */
export interface ElysiaWagAsOptions extends WagTokenEndpointConfig {
  /** Elysia plugin instance name (defaults to `"@agentregistrar/elysia-wag/as"`). */
  name?: string;
  /** `POST` token endpoint path (defaults to `"/token"`). */
  tokenPath?: string;
  /** Optional RFC 8414 Authorization Server Metadata options. */
  metadata?: BuildWagAsMetadataOptions;
  /** Metadata route path (defaults to `"/.well-known/oauth-authorization-server"`). */
  metadataPath?: string;
  /** Optional public JWKS document served at `jwksPath`. */
  jwks?: JwksInput;
  /** JWKS route path (defaults to `"/.well-known/jwks.json"`). */
  jwksPath?: string;
  /** `Cache-Control` header for metadata and JWKS responses (defaults to `"public, max-age=300"`). */
  metadataCacheControl?: string;
}
