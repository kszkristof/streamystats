import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import * as client from "openid-client";
import {
  extractUsernameClaim,
  findJellyfinUserByName,
  getAuthMethods,
  getOidcClientConfiguration,
  getOidcConfig,
  getOidcErrorMessage,
  getOidcPublicConfig,
  getPublicOrigin,
  isOidcEnabled,
  isSecureRequest,
  resetOidcDiscoveryCache,
  resolveOidcRedirectUri,
  signOidcState,
  verifyOidcState,
} from "./oidc";

const originalFetch = globalThis.fetch;
const savedEnv = { ...process.env };
const OIDC_ENV_VARS = [
  "AUTH_PASSWORD_ENABLED",
  "AUTH_QUICK_CONNECT_ENABLED",
  "OIDC_ENABLED",
  "OIDC_ISSUER_URL",
  "OIDC_CLIENT_ID",
  "OIDC_CLIENT_SECRET",
  "OIDC_REDIRECT_URI",
  "OIDC_SCOPES",
  "OIDC_USERNAME_CLAIM",
  "OIDC_PROVIDER_NAME",
  "SESSION_SECRET",
] as const;

beforeEach(() => {
  for (const key of OIDC_ENV_VARS) {
    delete process.env[key];
  }
  process.env.SESSION_SECRET = "test-session-secret-for-oidc-unit-tests";
  resetOidcDiscoveryCache();
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  process.env = { ...savedEnv };
  resetOidcDiscoveryCache();
});

describe("OIDC configuration", () => {
  test("is disabled when issuer or client ID is missing", () => {
    expect(isOidcEnabled()).toBe(false);
    expect(getOidcConfig()).toBeNull();
    expect(getOidcPublicConfig()).toEqual({
      enabled: false,
      providerName: "SSO",
    });

    process.env.OIDC_ISSUER_URL = "https://auth.example.com";
    expect(getOidcConfig()).toBeNull();

    delete process.env.OIDC_ISSUER_URL;
    process.env.OIDC_CLIENT_ID = "streamystats";
    expect(getOidcConfig()).toBeNull();
  });

  test("rejects non-HTTP(S) issuer URLs", () => {
    process.env.OIDC_ISSUER_URL = "javascript:alert(1)";
    process.env.OIDC_CLIENT_ID = "streamystats";
    expect(getOidcConfig()).toBeNull();
  });

  test("returns parsed config with defaults and custom overrides", () => {
    process.env.OIDC_ISSUER_URL = "https://auth.example.com/o/streamystats/";
    process.env.OIDC_CLIENT_ID = "client-123";
    process.env.OIDC_CLIENT_SECRET = "secret-456";
    process.env.OIDC_REDIRECT_URI =
      "https://stats.example.com/api/auth/oidc/callback";
    process.env.OIDC_SCOPES = "openid profile";
    process.env.OIDC_USERNAME_CLAIM = "username";
    process.env.OIDC_PROVIDER_NAME = "Authentik";

    const config = getOidcConfig();
    expect(config).toEqual({
      issuerUrl: new URL("https://auth.example.com/o/streamystats/"),
      clientId: "client-123",
      clientSecret: "secret-456",
      redirectUri: "https://stats.example.com/api/auth/oidc/callback",
      scopes: "openid profile",
      usernameClaim: "username",
      providerName: "Authentik",
    });
    expect(isOidcEnabled()).toBe(true);
    expect(getOidcPublicConfig()).toEqual({
      enabled: true,
      providerName: "Authentik",
    });
  });

  test("maps only allowlisted error codes to messages", () => {
    expect(getOidcErrorMessage("oidc_user_not_found")).toContain("Jellyfin");
    expect(getOidcErrorMessage("oidc_user_disabled")).toContain("disabled");
    expect(getOidcErrorMessage("arbitrary_injected_text")).toBeNull();
    expect(getOidcErrorMessage(undefined)).toBeNull();
  });

  test("toggles password, quick connect, and OIDC independently", () => {
    expect(getAuthMethods()).toEqual({
      password: true,
      quickConnect: true,
      oidc: { enabled: false, providerName: "SSO" },
    });

    process.env.AUTH_PASSWORD_ENABLED = "false";
    process.env.AUTH_QUICK_CONNECT_ENABLED = "0";
    process.env.OIDC_ISSUER_URL = "https://auth.example.com";
    process.env.OIDC_CLIENT_ID = "client-123";
    process.env.OIDC_PROVIDER_NAME = "Authentik";

    expect(getAuthMethods()).toEqual({
      password: false,
      quickConnect: false,
      oidc: { enabled: true, providerName: "Authentik" },
    });

    process.env.OIDC_ENABLED = "false";
    expect(isOidcEnabled()).toBe(false);
    expect(getAuthMethods().oidc).toEqual({
      enabled: false,
      providerName: "SSO",
    });
  });
});

describe("OIDC state cookie signing", () => {
  test("round-trips valid state payload and rejects tampered tokens", async () => {
    const payload = {
      state: "state-123",
      nonce: "nonce-456",
      codeVerifier: "verifier-789",
      serverId: 2,
      redirectUri: "https://stats.example.com/api/auth/oidc/callback",
    };

    const token = await signOidcState(payload);
    expect(await verifyOidcState(token)).toEqual(payload);
    expect(await verifyOidcState(`${token}tampered`)).toBeNull();
  });
});

describe("OIDC URL and origin helpers", () => {
  test("derives public origin from forwarded headers and honors basePath", () => {
    process.env.OIDC_ISSUER_URL = "https://auth.example.com";
    process.env.OIDC_CLIENT_ID = "client-123";
    const config = getOidcConfig();
    if (!config) throw new Error("Expected OIDC config");

    const headers = new Headers({
      "x-forwarded-proto": "https, http",
      "x-forwarded-host": "stats.example.com",
      host: "0.0.0.0:3000",
    });

    expect(
      getPublicOrigin({
        requestUrl: "http://0.0.0.0:3000/api/auth/oidc/login?serverId=1",
        headers,
      }),
    ).toBe("https://stats.example.com");

    expect(
      resolveOidcRedirectUri({
        requestUrl: "http://0.0.0.0:3000/stats/api/auth/oidc/login?serverId=1",
        headers,
        config,
        appBasePath: "/stats",
      }),
    ).toBe("https://stats.example.com/stats/api/auth/oidc/callback");

    expect(
      isSecureRequest({ headers, publicOrigin: "https://stats.example.com" }),
    ).toBe(true);
  });

  test("prefers configured OIDC_REDIRECT_URI over request headers", () => {
    process.env.OIDC_ISSUER_URL = "https://auth.example.com";
    process.env.OIDC_CLIENT_ID = "client-123";
    process.env.OIDC_REDIRECT_URI =
      "https://public.example.com/api/auth/oidc/callback";
    const config = getOidcConfig();
    if (!config) throw new Error("Expected OIDC config");

    expect(
      resolveOidcRedirectUri({
        requestUrl: "http://localhost:3000/api/auth/oidc/login?serverId=1",
        headers: new Headers(),
        config,
        appBasePath: "",
      }),
    ).toBe("https://public.example.com/api/auth/oidc/callback");
  });
});

describe("OIDC claim and Jellyfin user matching", () => {
  test("extracts non-empty string claims", () => {
    expect(
      extractUsernameClaim({
        claims: { preferred_username: " Alice " },
        claimName: "preferred_username",
      }),
    ).toBe("Alice");
    expect(
      extractUsernameClaim({
        claims: { preferred_username: "   " },
        claimName: "preferred_username",
      }),
    ).toBeNull();
    expect(
      extractUsernameClaim({
        claims: { preferred_username: 42 },
        claimName: "preferred_username",
      }),
    ).toBeNull();
  });

  test("matches Jellyfin users case-insensitively and reads Policy flags", async () => {
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify([
          {
            Id: "user-1",
            Name: "Alice",
            Policy: { IsAdministrator: true, IsDisabled: false },
          },
          {
            Id: "user-2",
            Name: "Bob",
            Policy: { IsAdministrator: false, IsDisabled: true },
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      )) as typeof fetch;

    expect(
      await findJellyfinUserByName({
        serverUrl: "http://jellyfin.local/",
        apiKey: "server-api-key",
        username: "alice",
      }),
    ).toEqual({
      ok: true,
      user: { id: "user-1", name: "Alice", isAdmin: true, isDisabled: false },
    });

    expect(
      await findJellyfinUserByName({
        serverUrl: "http://jellyfin.local",
        apiKey: "server-api-key",
        username: "BOB",
      }),
    ).toEqual({
      ok: true,
      user: { id: "user-2", name: "Bob", isAdmin: false, isDisabled: true },
    });

    expect(
      await findJellyfinUserByName({
        serverUrl: "http://jellyfin.local",
        apiKey: "server-api-key",
        username: "charlie",
      }),
    ).toEqual({ ok: true, user: null });
  });

  test("returns error when Jellyfin /Users fails", async () => {
    globalThis.fetch = (async () =>
      new Response("Unauthorized", { status: 401 })) as typeof fetch;

    expect(
      await findJellyfinUserByName({
        serverUrl: "http://jellyfin.local",
        apiKey: "bad-key",
        username: "alice",
      }),
    ).toEqual({ ok: false, error: "Jellyfin returned 401" });
  });
});

describe("openid-client discovery and authorization code grant", () => {
  test("completes discovery, PKCE authorization URL, and ID token validation", async () => {
    const issuer = "https://idp.example.com";
    const clientId = "streamystats-client";
    const clientSecret = "streamystats-secret";
    const redirectUri = "https://stats.example.com/api/auth/oidc/callback";

    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: "test-key-1",
      use: "sig",
      alg: "ES256",
    };

    let expectedNonce = "";
    let capturedAuthHeader = "";

    globalThis.fetch = (async (
      input: string | URL | Request,
      init?: RequestInit,
    ) => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof URL
            ? input.href
            : input.url;

      if (url === `${issuer}/.well-known/openid-configuration`) {
        return new Response(
          JSON.stringify({
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
            response_types_supported: ["code"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: ["ES256"],
            token_endpoint_auth_methods_supported: [
              "client_secret_basic",
              "client_secret_post",
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url === `${issuer}/jwks`) {
        return new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (url === `${issuer}/token`) {
        const headers = new Headers(
          input instanceof Request ? input.headers : init?.headers,
        );
        capturedAuthHeader = headers.get("authorization") ?? "";

        const idToken = await new SignJWT({
          preferred_username: "Alice",
          nonce: expectedNonce,
        })
          .setProtectedHeader({ alg: "ES256", kid: "test-key-1" })
          .setIssuer(issuer)
          .setSubject("sub-alice")
          .setAudience(clientId)
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(privateKey);

        return new Response(
          JSON.stringify({
            access_token: "access-token-123",
            token_type: "Bearer",
            id_token: idToken,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    process.env.OIDC_ISSUER_URL = issuer;
    process.env.OIDC_CLIENT_ID = clientId;
    process.env.OIDC_CLIENT_SECRET = clientSecret;
    const config = getOidcConfig();
    if (!config) throw new Error("Expected OIDC config");

    const oidcClient = await getOidcClientConfiguration(config);
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = client.randomState();
    const nonce = client.randomNonce();
    expectedNonce = nonce;

    const authUrl = client.buildAuthorizationUrl(oidcClient, {
      redirect_uri: redirectUri,
      scope: config.scopes,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state,
      nonce,
    });

    expect(authUrl.origin + authUrl.pathname).toBe(`${issuer}/authorize`);
    expect(authUrl.searchParams.get("client_id")).toBe(clientId);
    expect(authUrl.searchParams.get("code_challenge")).toBe(codeChallenge);
    expect(authUrl.searchParams.get("state")).toBe(state);
    expect(authUrl.searchParams.get("nonce")).toBe(nonce);

    const callbackUrl = new URL(redirectUri);
    callbackUrl.searchParams.set("code", "auth-code-xyz");
    callbackUrl.searchParams.set("state", state);

    const tokens = await client.authorizationCodeGrant(
      oidcClient,
      callbackUrl,
      {
        pkceCodeVerifier: codeVerifier,
        expectedState: state,
        expectedNonce: nonce,
        idTokenExpected: true,
      },
    );

    expect(capturedAuthHeader.startsWith("Basic ")).toBe(true);
    expect(
      extractUsernameClaim({
        claims: tokens.claims(),
        claimName: config.usernameClaim,
      }),
    ).toBe("Alice");
  });
});
