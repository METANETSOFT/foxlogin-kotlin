# Changelog

All notable changes to the Fox Login Kotlin SDK are documented here.

## Unreleased

- Frontend and server entry points. `app.foxlogin.frontend.FoxLoginFrontend` is the core app
  client (configuration, sign-up, password and email-code sign-in, password reset, `verifyMfa`,
  tokens, profile, sign-out, `locate` / `checkAvailability` / `checkIp`, discovery, `request`).
  Social sign-in, magic links, passkeys, two-factor setup and step-up, SMS sign-in, hosted pages
  and invitations are separate packages of extension functions on it
  (`app.foxlogin.frontend.social`, `.magiclink`, `.passkeys`, `.mfa`, `.sms`, `.hosted`,
  `.invitations`), so R8 / ProGuard drop the ones an app does not import. The new
  `handleMagicLinkRedirect` (magiclink) signs in from a sign-in link; the social `handleRedirect`
  handles social returns only. `app.foxlogin.server` names the server side (`TokenVerifier`,
  `VerificationKey`, `VerifyOptions`, `SessionClaims`, type aliases of the same classes). This SDK
  has no Management API client, so there is no `FoxLoginServer`. `FoxLoginClient` keeps every
  method (it is now `FoxLoginFrontend` plus all features; its `handleRedirect` still handles
  social returns and sign-in links), and every name in `app.foxlogin` stays.
- `FOXLOGIN_BASE_URL` environment variable (read with `System.getenv`; trimmed, trailing `/`
  removed, empty = unset): the deployment root where the discovery document is served. With
  neither `baseUrl` nor `discoveryUrl`, `FoxLoginClient` reads the document there, takes region
  hosts from it and trusts its host; `TokenVerifier` reads the issuer and key sets from it (new
  `VerifyOptions.discoveryUrl` sets the same explicitly). Explicit options win, then the
  variable, then the built-in hosts. `envBaseUrl()` returns the value. This SDK has no
  Management API client, so there is no admin base to set.
- SDK contract 0.11, client additions: `signInWithIdentifier(identifier, password)` sends
  `{identifier, password}` to `POST /v1/client/sign_in`; the identifier is the email, or the
  username when the application's `sign_in.username` is on. Before signing in, the region is
  located by `username` when the identifier has no `@` and username sign-in is on, else by
  `email`. `signIn(email, password)` is unchanged (sends `email`).
- New `locate(email | phone | username)` (`POST /v1/client/locate`) returning
  `LocateResult(region, host)`; exactly one field, else `invalid_field`.
- `SignInMethods.username` (`sign_in.username` of the app info); `false` from older servers.
- README: AI agents can open an account through the MCP server at
  `https://api.foxlogin.app/mcp` (tool `create_account`, no key). The management additions of
  0.11 (`tokens.verify`, `token_alg`, `sign_in.username` on update, `claimLink`) are in the
  server SDKs; this client SDK has no management client.
- New server-side `TokenVerifier` (SDK contract 0.10, section 2) for JVM backends: verifies Fox
  Login session tokens signed with **EdDSA** (Ed25519) or **ML-DSA-44** (FIPS 204, RFC 9964;
  JWK `kty: "AKP"`, `alg: "ML-DSA-44"`, `pub`). The key picked by the token's `kid` decides the
  algorithm; `none`, `HS256`, `RS256` and every other `alg` is refused. Checks `iss`, `exp`/`nbf`
  (60 s leeway), `sub` and optionally the application (`wrong_application`). Key sets are cached
  for an hour; an unknown `kid` refetches at most every 30 seconds. Also `VerificationKey`,
  `VerifyOptions` (with an optional pinned `algorithm`), `SessionClaims`,
  `TokenVerifier.parseJwksKeys` and `TokenVerifier.requireFreshAuth` (`step_up_required`).
- New dependency `org.bouncycastle:bcprov-jdk18on` 1.87 (as in the Java SDK) for both signature
  checks: the JDK has ML-DSA only from Java 24 and Android has none. Tested with the RFC 9964
  ML-DSA-44 example the other SDKs use (`src/test/resources/fixtures/rfc9964-ml-dsa-44.json`).

## 0.11.0-beta.1 — 2026-12-11

Pre-release for SDK contract 0.11 (client parts): hosts and paths come from the discovery
document.

- The client reads `GET /.well-known/foxlogin-configuration` from the entry host on first use
  (new option `discoveryUrl`) and sends every typed method's operation to the method, path and
  region host the document names. A region or path added after this release is used without
  an update; the region rule (calls after sign-in go to the account's region) reads that host
  from the document.
- Cache: in memory and in the `SessionStorage` (`foxlogin:discovery:<url>`), fresh for
  `max-age`, then revalidated in the background with `If-None-Match` (`304` keeps the copy).
  Fallback: last good copy, then the built-in hosts and paths; a failed fetch is retried after
  30 seconds. Discovery never makes a sign-in fail.
- Host check: every host of the document must be `https` under `foxlogin.app`, else the
  document is refused. New option `allowedHosts` widens it (`http` only for `localhost` and
  `127.0.0.1`); the hosts of `baseUrl`, `discoveryUrl` and `regionHosts` are trusted.
- New `request(operation, params, query, body)` for any end-user operation by name,
  `operationUrl(operation, params, query)` for pages the browser opens,
  `discoveryDocument()`, `refreshDiscovery()`, and the `DiscoveryDocument` types.
- A region the document marks other than `active` gets no new sign-ups (the entry host is used).

## 0.10.0-beta.1 — 2026-12-10

Pre-release for SDK contract 0.10 (client parts; see `SDK-SPEC.md`).

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out), and
  with a `baseUrl` override an account of the entry region was sent to the public host. A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `accountHost()`: that host, for your own calls with the access token.
- Sign-up in steps: `startSignUp(email, country)` (region of the country, follows one
  `wrong_region`), `checkSignUpCode(email, code)`, `completeSignUp(email, code, password, name?,
  profile?)`.
- Password reset by link: `startPasswordReset(email, redirectUrl?)` sends `redirect_url`;
  `checkPasswordResetLink(token)` and `confirmPasswordResetLink(token, password)` go to the region
  the `prt_…` token names.
- `stepUp(password?, code?)` → `StepUpResult(authTime, amr, mfa)`: replaces the stored access
  token and its expiry, keeps the refresh token.
- Invitations: `lookupInvitation(token)` → `InvitationInfo`, `acceptInvitation(token, password?,
  name?, profile?)`, at the `fit_…` token's region (following one `wrong_region`).
- Providers: `oauthSignInUrl(provider, redirectUri, state?, country?)` for `google`,
  `microsoft`, `github`, `apple` (`invalid_provider`, status 0, otherwise); `googleSignInUrl`
  now delegates to it. Magic links: `sendMagicLink(email, redirectUri)`,
  `signInWithMagicLink(token, region?)`.
- `handleRedirect(url, expectedState?)` → `RedirectResult` (`Completed`, `CountryRequired`,
  `ProfileRequired`): signs in with a magic link (no state check) or exchanges `fox_code` at
  `fox_region`; `fox_error` throws "The sign-in did not finish (…)." (not retryable for
  `access_denied` and `email_not_verified`). `parseGoogleRedirect` reads `fox_magic`
  (`GoogleRedirect.magicToken`, `isMagicLink`) without the state check.
- Two-factor: `SignInResult.MfaRequired` / `MfaSetupRequired` gain `factors` (default empty);
  `verifyMfa(mfaToken, code, factor?)`; `sendMfaSmsCode(mfaToken)`; SMS as a factor with
  `setupSmsMfa(phone, mfaToken?)`, `enableSmsMfa(code, mfaToken?)` → `SmsMfaEnabled(phone, user)`,
  `sendSmsMfaCode()`, `removeSmsMfa(code)`.
- Passkeys (start/finish pairs; the app runs the platform prompt, e.g. Android Credential
  Manager, with `PasskeyChallenge.optionsJson`): `startPasskeyRegistration`,
  `finishPasskeyRegistration`, `listPasskeys`, `renamePasskey`, `deletePasskey`,
  `startPasskeySignIn`, `finishPasskeySignIn`, `startPasskeyMfa`, `finishPasskeyMfa`. The finish
  calls take the credential as `JsonElement` or JSON text.
- Hosted pages: `FoxLoginClient.createPkce()` (`Pkce`, `toString` hides the verifier),
  `hostedSignInUrl(redirectUri, state, codeChallenge, page, locale?)` (S256),
  `exchangeHostedCode(code, codeVerifier, redirectUri, region?)` at `fox_region`,
  `handleHostedRedirect(url, state, codeVerifier, redirectUri)` (constant-time state check
  first), `hostedSignOutUrl(redirectUri, state?, locale?)` with the session id.
- `AppConfig` gains `signUp`, `passwordReset`, `passkeys` (`null` from older servers);
  `SignInMethods.magicLink`; `Providers.microsoft`, `github`, `apple`.
- The stored session now keeps its `session_id` (sessions stored by 0.9.0 load without it;
  `hostedSignOutUrl` returns `null` for them until the next sign-in).
- **Note:** `SignInResult.MfaRequired` / `MfaSetupRequired` and several data classes gained
  constructor parameters with defaults: Kotlin source stays compatible, Java callers of those
  constructors and code that destructures them by position may need a change.
- **Breaking: labels are a string or a list of strings.** New sealed class `LabelValue`
  (`LabelValue.Single(value)` / `LabelValue.Multiple(values)`, with `values`, `stringOrNull`,
  `contains` and `LabelValue.of(...)`). `User.labels` and `InvitationInfo.labels` were
  `Map<String, String>` and are now `Map<String, LabelValue>`. Before, a sign-in, a stored
  session or an invitation lookup with a list-valued label (a label group with
  `selection: multiple`) failed to decode. Migration: `user.labels["store"]?.stringOrNull`
  where the code read `user.labels["store"]`; `emptyMap()` still compiles.

## 0.9.0 — 2026-12-04

Covers the JS SDK 0.7.0–0.9.0 additions (this SDK goes from 0.6.0 straight to 0.9.0).

- Two-factor: `setupTotp(mfaToken?)` → `TotpSetup(secret, otpauthUrl)`,
  `enableTotp(code, mfaToken?)` → `TotpEnabled(recoveryCodes, user)`, `disableTotp(code)`. They
  use the session's access token, or the `mfaToken` during a sign-in. Sign-in results gain
  `SignInResult.MfaSetupRequired(mfaToken)` (application policy "required");
  `enableTotp(code, mfaToken)` then stores the session like `verifyMfa`. `recoveryCodes` is empty
  when the application turned them off. **Note:** `SignInResult` has a new subclass, so an
  exhaustive `when` over it needs a new branch.
- Google: `parseGoogleRedirect` reads `fox_status=profile_required` (`GoogleRedirect.profileRequired`,
  `fields` from `fox_fields`, `country` from `fox_country`). `completeGoogleSignUp(ticket,
  country?, profile?)`: `country` is optional when the redirect carried one; a malformed `phone`
  in `profile` throws `invalid_field` before sending.
- `checkIp()` → `IpCheck(country, signUpAllowed, signInAllowed, ipCheck)`: the visitor's IP
  country and whether the application allows sign-up / sign-in from there. The server refuses
  with `ip_country_not_allowed` (403).
- SMS sign-in: `sendSmsCode(phone)` (validates and normalizes the number, `invalid_field`
  otherwise) and `signInWithSms(phone, code)`, sent to the region of the user with that number
  (`/v1/client/locate` by phone, cached).

## 0.6.0 — 2026-12-04

This SDK skipped 0.5.0; its additions (`getProfile`, `updateProfile`) ship here.

- Multi-region: users are stored in their country's region. `signUp` sends to the region of
  `country` (and retries once at the right region on `wrong_region`); `signIn`, email codes and
  password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile calls go to
  the session's region; `exchangeGoogleCode(code, region)` exchanges at `fox_region`
  (`GoogleRedirect.region`). New `regionForCountry(country)`, the `regionHosts` constructor
  option and `AppConfig.regions`. `getAppConfig()` is cached.
- `isValidEmail`, `isValidPhone`, `normalizePhone`, `isValidUsername` (international phone
  numbers with the country code) and `checkAvailability(field, value)` for usernames and phone
  numbers. `signUp` rejects a malformed email (`invalid_email`) or phone (`invalid_field`)
  before sending.
- `getProfile()` and `updateProfile(name, profile)`: the signed-in user reads and changes their
  own details (only fields the application marks "user can edit"); `signed_out` (401) without
  a session.

## 0.4.0 — 2026-12-03

- Google sign-in: `googleSignInUrl(redirectUri, state, country)`,
  `parseGoogleRedirect(url, expectedState)` (reads `fox_code`, `fox_status=country_required` +
  `fox_ticket` or `fox_error`, and checks the state), `exchangeGoogleCode(code)` (returns a
  `SignInResult` like `signIn`) and `completeGoogleSignUp(ticket, country)`. Works the same with
  Fox Login's Google app and with an application's own Google app.
- `getAppConfig()` returns an `AppConfig` with the application's sign-in methods, providers and
  user fields (`fieldMode(key)`); `signUp` takes `profile` with the values of those fields and
  `User.profile` holds them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginError`; `details["field"]` names the field.

## 0.3.0

- **Breaking:** `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` now return
  a `SignInResult` sealed class instead of `User` directly: either `SignInResult.SignedIn` (with
  the user, stored as before) or `SignInResult.MfaRequired` (with an `mfaToken`; nothing is
  stored) when the user has two-factor authentication on.
- `verifyMfa(mfaToken, code)` completes a sign-in for users with two-factor authentication,
  posting `{"mfa_token", "code"}` to `/v1/client/sign_in/mfa` and storing the session.
- `sendSignInCode(email)` / `signInWithCode(email, code)`: passwordless sign-in via an emailed
  code.
- `startPasswordReset(email)` / `confirmPasswordReset(email, code, password)`: password reset via
  an emailed code; confirming ends all other sessions and signs in.

## 0.1.0

Initial release.

- `FoxLoginClient`: publishable-key end-user client for Android and JVM apps — `signUp`,
  `verifySignUp`, `signIn`, `getToken`, `refresh`, `signOut`, and an `authState: StateFlow<AuthState>`
  observable for sign-in/refresh/sign-out.
- Region is parsed from the publishable key (`pk_live_<region>_…`) and used to build the
  `https://<region>.auth.foxlogin.app` host; overridable with `baseUrl`.
- `getToken()` refreshes automatically when the access token has less than 60 seconds left.
  Concurrent callers share exactly one in-flight refresh via a coroutine `Mutex` and a shared
  `Deferred`; a `401` on refresh clears the session.
- Pluggable `SessionStorage` (`get`/`set`/`remove`, all `suspend`) with `MemorySessionStorage` as
  the safe default; the README shows an Android `EncryptedSharedPreferences` adapter snippet.
- `FoxLoginError`: `status`, `code`, `message`, `retryable`, `retryAfter`, `region`, `details`,
  matching the Fox Login error envelope across every official SDK.
- Built on OkHttp and `kotlinx.serialization`; targets Kotlin 2.x / JVM 17 (Android and
  server-side JVM apps). Client part only — no server token verification or management API in
  this package.
