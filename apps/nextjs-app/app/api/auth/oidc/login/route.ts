import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import * as client from "openid-client";
import { getServer } from "@/lib/db/server";
import {
  getOidcClientConfiguration,
  getOidcConfig,
  getPublicOrigin,
  isSecureRequest,
  OIDC_STATE_COOKIE,
  OIDC_STATE_MAX_AGE_SECONDS,
  resolveOidcRedirectUri,
  signOidcState,
} from "@/lib/oidc";
import { basePath } from "@/lib/utils";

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

  const rawServerId = request.nextUrl.searchParams.get("serverId");
  if (!rawServerId || !/^\d+$/.test(rawServerId)) {
    return NextResponse.json(
      { error: "Valid serverId query parameter is required" },
      { status: 400 },
    );
  }

  const serverId = Number.parseInt(rawServerId, 10);
  const server = await getServer({ serverId });
  if (!server) {
    return NextResponse.redirect(
      new URL(`${basePath}/not-found`, publicOrigin),
    );
  }

  const redirectUri = resolveOidcRedirectUri({
    requestUrl: request.url,
    headers: request.headers,
    config,
    appBasePath: basePath,
  });

  try {
    const oidcClient = await getOidcClientConfiguration(config);
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = client.randomState();
    const nonce = client.randomNonce();

    const stateToken = await signOidcState({
      state,
      nonce,
      codeVerifier,
      serverId,
      redirectUri,
    });

    const authorizationUrl = client.buildAuthorizationUrl(oidcClient, {
      redirect_uri: redirectUri,
      scope: config.scopes,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state,
      nonce,
    });

    const response = NextResponse.redirect(authorizationUrl);
    response.cookies.set(OIDC_STATE_COOKIE, stateToken, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      maxAge: OIDC_STATE_MAX_AGE_SECONDS,
      secure: isSecureRequest({ headers: request.headers, publicOrigin }),
    });
    return response;
  } catch (error) {
    console.error("[oidc] login initiation failed:", error);
    return NextResponse.redirect(
      new URL(
        `${basePath}/servers/${serverId}/login?error=oidc_auth_failed`,
        publicOrigin,
      ),
    );
  }
}
