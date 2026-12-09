export {
  WAG_GRANT_PROFILE,
  WAG_GRANT_TYPE_JWT_BEARER,
  WAG_TYP,
} from "@agentregistrar/wag";
export { wagAuthorizationServer } from "./as.js";
export { wag, wagAccessToken, wagMacro } from "./rs.js";
export type {
  ElysiaAccessTokenOptions,
  ElysiaProtectedResourceOptions,
  ElysiaWagAsOptions,
  ElysiaWagOptions,
  ElysiaWagPluginScope,
  ElysiaWagRouteOptions,
} from "./types.js";
