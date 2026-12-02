import { getMergedUserTarget } from "@streamystats/database";
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import * as client from "openid-client";
import { getServerWithSecrets } from "@/lib/db/server";
import {
  extractUsernameClaim,
  findJellyfinUserByName,
  getOidcClientConfiguration,
  getOidcConfig,
  getPublicOrigin,
  isSecureRequest,
  OIDC_STATE_COOKIE,
  type OidcErrorCode,
  verifyOidcState,
} from "@/lib/oidc";
import { getInternalUrl } from "@/lib/server-url";
import { signSessionToken } from "@/lib/session";
import { basePath } from "@/lib/utils";

const SESSION_MAX_AGE = 30 * 24 * 60 * 60;

function isAccessDeniedError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "error" in error &&
    error.error === "access_denied"
  );
}

function formatOidcError(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const parts = [error.message];
  if ("error" in error && typeof error.error === "string") {
    parts.push(`error=${error.error}`);
  }
  if (
    "error_description" in error &&
    typeof error.error_description === "string"
  ) {
    parts.push(`description=${error.error_description}`);
  }
  if ("code" in error && typeof error.code === "string") {
    parts.push(`code=${error.code}`);
  }
  if (error.cause instanceof Error) {
    parts.push(`cause=${error.cause.message}`);
  }
  return parts.join(" | ");
}

export async function GET(request: NextRequest) {
  const config = getOidcConfig();
  if (!config) {
    return NextResponse.json(
      { error: "OIDC is not configured" },
      { status: 404 },
    );
  }

  const publicOrigin = getPublicOrigin({
    requestUrl: request.url,
    headers: request.headers,
    configuredRedirectUri: config.redirectUri,
  });

  const redirectWithError = (
    serverId: number | null,
    errorCode: OidcErrorCode,
  ) => {
    const targetPath = serverId
      ? `${basePath}/servers/${serverId}/login?error=${errorCode}`
      : `${basePath}/`;
    const response = NextResponse.redirect(new URL(targetPath, publicOrigin));
    response.cookies.delete(OIDC_STATE_COOKIE);
    return response;
  };

  const stateCookie = request.cookies.get(OIDC_STATE_COOKIE)?.value;
  const oidcState = stateCookie ? await verifyOidcState(stateCookie) : null;
  if (!oidcState) {
    console.warn(
      `[oidc] callback rejected: invalid or missing state cookie (cookiePresent=${Boolean(stateCookie)})`,
    );
    return redirectWithError(null, "oidc_state_invalid");
  }

  const server = await getServerWithSecrets({ serverId: oidcState.serverId });
  if (!server) {
    const response = NextResponse.redirect(
      new URL(`${basePath}/not-found`, publicOrigin),
    );
    response.cookies.delete(OIDC_STATE_COOKIE);
    return response;
  }

  // Reconstruct the callback URL from the original redirect_uri so reverse
  // proxies rewriting the internal request URL do not break redirect_uri checks.
  const callbackUrl = new URL(oidcState.redirectUri);
  callbackUrl.search = request.nextUrl.search;

  let username: string | null = null;
  try {
    const oidcClient = await getOidcClientConfiguration(config);
    const tokens = await client.authorizationCodeGrant(
      oidcClient,
      callbackUrl,
      {
        pkceCodeVerifier: oidcState.codeVerifier,
        expectedState: oidcState.state,
        expectedNonce: oidcState.nonce,
        idTokenExpected: true,
      },
    );

    const idClaims = tokens.claims();
    username = extractUsernameClaim({
      claims: idClaims,
      claimName: config.usernameClaim,
    });

    if (
      !username &&
      tokens.access_token &&
      typeof idClaims?.sub === "string" &&
      oidcClient.serverMetadata().userinfo_endpoint
    ) {
      const userInfo = await client.fetchUserInfo(
        oidcClient,
        tokens.access_token,
        idClaims.sub,
      );
      username = extractUsernameClaim({
        claims: userInfo,
        claimName: config.usernameClaim,
      });
    }
  } catch (error) {
    console.error(`[oidc] callback failed: ${formatOidcError(error)}`);
    return redirectWithError(
      oidcState.serverId,
      isAccessDeniedError(error) ? "oidc_access_denied" : "oidc_auth_failed",
    );
  }

  if (!username) {
    console.warn(
      `[oidc] callback rejected: missing claim "${config.usernameClaim}"`,
    );
    return redirectWithError(oidcState.serverId, "oidc_missing_claim");
  }

  const matchResult = await findJellyfinUserByName({
    serverUrl: getInternalUrl(server),
    apiKey: server.apiKey,
    username,
  });

  if (!matchResult.ok) {
    console.error(
      `[oidc] Jellyfin user lookup failed for server ${oidcState.serverId}: ${matchResult.error}`,
    );
    return redirectWithError(oidcState.serverId, "oidc_jellyfin_unreachable");
  }

  if (!matchResult.user) {
    console.warn(
      `[oidc] no Jellyfin user matched claim "${config.usernameClaim}" value "${username}" on server ${oidcState.serverId}`,
    );
    return redirectWithError(oidcState.serverId, "oidc_user_not_found");
  }

  if (matchResult.user.isDisabled) {
    console.warn(
      `[oidc] matched Jellyfin user "${matchResult.user.name}" is disabled on server ${oidcState.serverId}`,
    );
    return redirectWithError(oidcState.serverId, "oidc_user_disabled");
  }

  if (
    await getMergedUserTarget({
      serverId: oidcState.serverId,
      userId: matchResult.user.id,
    })
  ) {
    console.warn(
      `[oidc] matched Jellyfin user "${matchResult.user.name}" is merged on server ${oidcState.serverId}`,
    );
    return redirectWithError(oidcState.serverId, "oidc_user_merged");
  }

  const sessionToken = await signSessionToken({
    id: matchResult.user.id,
    name: matchResult.user.name,
    serverId: oidcState.serverId,
    isAdmin: matchResult.user.isAdmin,
    authMethod: "oidc",
  });

  const response = NextResponse.redirect(
    new URL(
      `${basePath}/servers/${oidcState.serverId}/dashboard`,
      publicOrigin,
    ),
  );
  response.cookies.set("streamystats-session", sessionToken, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_MAX_AGE,
    secure: isSecureRequest({ headers: request.headers, publicOrigin }),
  });
  response.cookies.delete("streamystats-token");
  response.cookies.delete(OIDC_STATE_COOKIE);
  return response;
}
