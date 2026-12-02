import { type JWTPayload, jwtVerify, SignJWT } from "jose";
import * as client from "openid-client";
import { jellyfinHeaders } from "@/lib/jellyfin-auth";

export const OIDC_STATE_COOKIE = "streamystats-oidc-state";
export const OIDC_STATE_MAX_AGE_SECONDS = 10 * 60;
const DISCOVERY_CACHE_TTL_MS = 10 * 60 * 1000;

export interface OidcConfig {
  issuerUrl: URL;
  clientId: string;
  clientSecret?: string;
  redirectUri?: string;
  scopes: string;
  usernameClaim: string;
  providerName: string;
}

export interface OidcPublicConfig {
  enabled: boolean;
  providerName: string;
}

export interface AuthMethodsConfig {
  password: boolean;
  quickConnect: boolean;
  oidc: OidcPublicConfig;
}

export interface OidcStatePayload {
  state: string;
  nonce: string;
  codeVerifier: string;
  serverId: number;
  redirectUri: string;
}

interface OidcStateJwtPayload extends JWTPayload, OidcStatePayload {}

export interface MatchedJellyfinUser {
  id: string;
  name: string;
  isAdmin: boolean;
  isDisabled: boolean;
}

const OIDC_ERROR_MESSAGES: Record<string, string> = {
  oidc_not_configured: "OIDC authentication is not configured.",
  oidc_state_invalid:
    "Your sign-in session expired or is invalid. Please try again.",
  oidc_access_denied:
    "Sign-in was cancelled or denied by the identity provider.",
  oidc_auth_failed: "Failed to complete sign-in with the identity provider.",
  oidc_missing_claim:
    "Your identity provider did not return the expected username claim.",
  oidc_user_not_found:
    "No matching Jellyfin user account was found on this server.",
  oidc_user_disabled: "Your Jellyfin user account is disabled.",
  oidc_user_merged:
    "This Streamystats account was permanently merged. Sign in with the destination account.",
  oidc_jellyfin_unreachable:
    "Could not verify your account with the Jellyfin server.",
};

export type OidcErrorCode = keyof typeof OIDC_ERROR_MESSAGES;

export function getOidcErrorMessage(code?: string): string | null {
  if (!code) return null;
  return OIDC_ERROR_MESSAGES[code] ?? null;
}

function parseHttpUrl(value: string | undefined): URL | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function parseBooleanEnv(
  value: string | undefined,
  defaultValue: boolean,
): boolean {
  if (value === undefined) return defaultValue;
  const normalized = value.trim().toLowerCase();
  if (!normalized) return defaultValue;
  if (
    normalized === "false" ||
    normalized === "0" ||
    normalized === "no" ||
    normalized === "off"
  ) {
    return false;
  }
  if (
    normalized === "true" ||
    normalized === "1" ||
    normalized === "yes" ||
    normalized === "on"
  ) {
    return true;
  }
  return defaultValue;
}

export function getOidcConfig(): OidcConfig | null {
  if (!parseBooleanEnv(process.env.OIDC_ENABLED, true)) {
    return null;
  }

  const issuerUrl = parseHttpUrl(process.env.OIDC_ISSUER_URL);
  const clientId = process.env.OIDC_CLIENT_ID?.trim();

  if (!issuerUrl || !clientId) {
    return null;
  }

  const clientSecret = process.env.OIDC_CLIENT_SECRET?.trim() || undefined;
  const redirectUri =
    parseHttpUrl(process.env.OIDC_REDIRECT_URI)?.toString() ?? undefined;
  const scopes = process.env.OIDC_SCOPES?.trim() || "openid profile email";
  const usernameClaim =
    process.env.OIDC_USERNAME_CLAIM?.trim() || "preferred_username";
  const providerName = process.env.OIDC_PROVIDER_NAME?.trim() || "SSO";

  return {
    issuerUrl,
    clientId,
    clientSecret,
    redirectUri,
    scopes,
    usernameClaim,
    providerName,
  };
}

export function isOidcEnabled(): boolean {
  return getOidcConfig() !== null;
}

export function getOidcPublicConfig(): OidcPublicConfig {
  const config = getOidcConfig();
  return {
    enabled: config !== null,
    providerName: config?.providerName ?? "SSO",
  };
}

export function getAuthMethods(): AuthMethodsConfig {
  return {
    password: parseBooleanEnv(process.env.AUTH_PASSWORD_ENABLED, true),
    quickConnect: parseBooleanEnv(process.env.AUTH_QUICK_CONNECT_ENABLED, true),
    oidc: getOidcPublicConfig(),
  };
}

function getOidcStateSecret(): Uint8Array {
  const secret = process.env.SESSION_SECRET;
  if (!secret) {
    if (process.env.NODE_ENV === "production") {
      throw new Error(
        "SESSION_SECRET environment variable is required in production",
      );
    }
    return new TextEncoder().encode("fallback-dev-secret-change-in-production");
  }
  return new TextEncoder().encode(secret);
}

export async function signOidcState(
  payload: OidcStatePayload,
): Promise<string> {
  return await new SignJWT({
    state: payload.state,
    nonce: payload.nonce,
    codeVerifier: payload.codeVerifier,
    serverId: payload.serverId,
    redirectUri: payload.redirectUri,
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime(`${OIDC_STATE_MAX_AGE_SECONDS}s`)
    .sign(getOidcStateSecret());
}

export async function verifyOidcState(
  token: string,
): Promise<OidcStatePayload | null> {
  try {
    const { payload } = await jwtVerify<OidcStateJwtPayload>(
      token,
      getOidcStateSecret(),
    );
    if (
      typeof payload.state !== "string" ||
      typeof payload.nonce !== "string" ||
      typeof payload.codeVerifier !== "string" ||
      typeof payload.serverId !== "number" ||
      !Number.isSafeInteger(payload.serverId) ||
      payload.serverId <= 0 ||
      typeof payload.redirectUri !== "string"
    ) {
      return null;
    }

    return {
      state: payload.state,
      nonce: payload.nonce,
      codeVerifier: payload.codeVerifier,
      serverId: payload.serverId,
      redirectUri: payload.redirectUri,
    };
  } catch {
    return null;
  }
}

export function getPublicOrigin({
  requestUrl,
  headers,
  configuredRedirectUri,
}: {
  requestUrl: string;
  headers: Headers;
  configuredRedirectUri?: string;
}): string {
  if (configuredRedirectUri) {
    return new URL(configuredRedirectUri).origin;
  }

  const forwardedHost = headers.get("x-forwarded-host")?.split(",")[0]?.trim();
  const host = forwardedHost || headers.get("host")?.trim();
  const forwardedProto = headers
    .get("x-forwarded-proto")
    ?.split(",")[0]
    ?.trim()
    .toLowerCase();

  const parsedRequestUrl = new URL(requestUrl);
  const proto =
    forwardedProto === "http" || forwardedProto === "https"
      ? forwardedProto
      : parsedRequestUrl.protocol.replace(/:$/, "");

  if (host) {
    try {
      return new URL(`${proto}://${host}`).origin;
    } catch {
      return parsedRequestUrl.origin;
    }
  }

  return parsedRequestUrl.origin;
}

export function resolveOidcRedirectUri({
  requestUrl,
  headers,
  config,
  appBasePath,
}: {
  requestUrl: string;
  headers: Headers;
  config: OidcConfig;
  appBasePath: string;
}): string {
  if (config.redirectUri) {
    return config.redirectUri;
  }
  const origin = getPublicOrigin({ requestUrl, headers });
  return `${origin}${appBasePath}/api/auth/oidc/callback`;
}

export function isSecureRequest({
  headers,
  publicOrigin,
}: {
  headers: Headers;
  publicOrigin: string;
}): boolean {
  const forwardedProto = headers
    .get("x-forwarded-proto")
    ?.split(",")[0]
    ?.trim()
    .toLowerCase();
  if (forwardedProto) {
    return forwardedProto === "https";
  }
  return publicOrigin.startsWith("https://");
}

let cachedDiscovery: {
  cacheKey: string;
  configuration: client.Configuration;
  expiresAt: number;
} | null = null;

export function resetOidcDiscoveryCache(): void {
  cachedDiscovery = null;
}

export async function getOidcClientConfiguration(
  config: OidcConfig,
): Promise<client.Configuration> {
  const cacheKey = `${config.issuerUrl.href}|${config.clientId}|${config.clientSecret ?? ""}`;
  const now = Date.now();
  if (
    cachedDiscovery &&
    cachedDiscovery.cacheKey === cacheKey &&
    cachedDiscovery.expiresAt > now
  ) {
    return cachedDiscovery.configuration;
  }

  const isHttp = config.issuerUrl.protocol === "http:";
  const discoveryOptions: client.DiscoveryRequestOptions = {
    timeout: 10,
    ...(isHttp ? { execute: [client.allowInsecureRequests] } : {}),
  };

  // Prefer client_secret_basic (OIDC default, required by providers like Authelia),
  // falling back to client_secret_post when the provider only advertises post.
  const initialAuth = config.clientSecret
    ? client.ClientSecretBasic(config.clientSecret)
    : client.None();

  let configuration = await client.discovery(
    config.issuerUrl,
    config.clientId,
    config.clientSecret,
    initialAuth,
    discoveryOptions,
  );

  const authMethods =
    configuration.serverMetadata().token_endpoint_auth_methods_supported;
  if (
    config.clientSecret &&
    Array.isArray(authMethods) &&
    !authMethods.includes("client_secret_basic") &&
    authMethods.includes("client_secret_post")
  ) {
    configuration = new client.Configuration(
      configuration.serverMetadata(),
      config.clientId,
      config.clientSecret,
      client.ClientSecretPost(config.clientSecret),
    );
    if (isHttp) {
      client.allowInsecureRequests(configuration);
    }
  }

  cachedDiscovery = {
    cacheKey,
    configuration,
    expiresAt: now + DISCOVERY_CACHE_TTL_MS,
  };

  return configuration;
}

export function extractUsernameClaim({
  claims,
  claimName,
}: {
  claims: Record<string, unknown> | undefined;
  claimName: string;
}): string | null {
  if (!claims) return null;
  const value = claims[claimName];
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

export async function findJellyfinUserByName({
  serverUrl,
  apiKey,
  username,
}: {
  serverUrl: string;
  apiKey: string;
  username: string;
}): Promise<
  { ok: true; user: MatchedJellyfinUser | null } | { ok: false; error: string }
> {
  const normalizedUrl = serverUrl.replace(/\/+$/, "");
  const target = username.trim().toLowerCase();
  if (!target) {
    return { ok: true, user: null };
  }

  try {
    const response = await fetch(`${normalizedUrl}/Users`, {
      method: "GET",
      headers: jellyfinHeaders(apiKey),
      signal: AbortSignal.timeout(10_000),
    });

    if (!response.ok) {
      return { ok: false, error: `Jellyfin returned ${response.status}` };
    }

    const data: unknown = await response.json();
    if (!Array.isArray(data)) {
      return { ok: false, error: "Unexpected Jellyfin /Users response" };
    }

    for (const entry of data) {
      if (!isRecord(entry)) continue;
      if (typeof entry.Id !== "string" || typeof entry.Name !== "string") {
        continue;
      }
      if (entry.Name.trim().toLowerCase() === target) {
        const policy = isRecord(entry.Policy) ? entry.Policy : undefined;
        return {
          ok: true,
          user: {
            id: entry.Id,
            name: entry.Name,
            isAdmin: policy?.IsAdministrator === true,
            isDisabled: policy?.IsDisabled === true,
          },
        };
      }
    }

    return { ok: true, user: null };
  } catch (error) {
    return {
      ok: false,
      error: error instanceof Error ? error.message : "Jellyfin request failed",
    };
  }
}
