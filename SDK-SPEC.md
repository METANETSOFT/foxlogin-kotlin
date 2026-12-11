# Fox Login SDK contract (v0.1)

Every official SDK implements the parts of this contract that fit its platform. Names follow the
language's conventions (camelCase, snake_case, PascalCase) but keep these meanings.

## Hosts

| Purpose | URL |
|---|---|
| Management API (your backend, secret key or organization API key) | `https://api.foxlogin.app/v1` |
| End-user endpoints (SDK in browser/app, publishable key) | `https://<region>.auth.foxlogin.app` |
| Public keys for token verification | `https://api.foxlogin.app/.well-known/jwks.json` (also on each region host) |

**Region from the publishable key.** A publishable key looks like `pk_live_<region>_<random>`
(`pk_live_eu_…`, `pk_live_tr_…`). The SDK takes the region from the key and builds the host
`https://<region>.auth.foxlogin.app`. The developer never passes a region. A `baseUrl` option
overrides the host (tests, self-hosting).

## 1. Client part (browser, mobile, desktop) — publishable key

Header on every call: `X-Fox-Publishable-Key: <pk>`. JSON bodies. Errors use the envelope
`{"error": {"code", "message", "region", "retryable", "details"}}`; SDKs raise/throw a
`FoxLoginError` with `status`, `code`, `message`, `retryable`, `retryAfter` (seconds, from the
`Retry-After` header).

| Method | HTTP | Body | Success |
|---|---|---|---|
| `signUp({email, password, country, name?})` | `POST /v1/client/sign_up` | same | `202 {"status":"verification_sent"}` — always, also when the email already has an account |
| `verifySignUp({email, code})` | `POST /v1/client/sign_up/verify` | same | `200` Session |
| `signIn({email, password})` | `POST /v1/client/sign_in` | same | `200` Session |
| `refresh()` | `POST /v1/client/token` | `{"refresh_token"}` | `200` TokenPair (new refresh token; the old one is now invalid) |
| `signOut()` | `POST /v1/client/sign_out` | `{"refresh_token"}` | `204` |
| `sendSignInCode({email})` | `POST /v1/client/sign_in/email_code` | same | `202 {"status":"code_sent"}` — always |
| `signInWithCode({email, code})` | `POST /v1/client/sign_in/email_code/verify` | same | `200` Session |
| `startPasswordReset({email})` | `POST /v1/client/password_reset` | same | `202 {"status":"code_sent"}` — always |
| `confirmPasswordReset({email, code, password})` | `POST /v1/client/password_reset/confirm` | same | `200` Session; all earlier sessions end |
| `getToken()` | — | — | a valid access token, refreshing first when it expires in < 60 s; `null` when signed out |

Session = `{"user": User, "session_id", "access_token", "refresh_token", "token_type": "Bearer", "expires_in": 600}`.
TokenPair = the same without `user`.
User = `{"id", "region", "email", "email_verified", "name", "country", "status", "labels", "created_at", "last_sign_in_at"}`.

**Labels.** `labels` is always a JSON object. Each key is 1 to 64 letters, digits, `_`, `-` or
`.`; an object has at most 50 keys. Each value is **a string or a list of strings**: a string of
at most 256 characters, or a list of at most 50 such strings (the list may be empty). No other
value shape exists. Which of the two a key has follows the application's label group for that
key (`selection: single` → a string, `multiple` → a list); a key without a group may be either.
This is the same wherever labels appear: `User.labels` (client and Management API), the
`labels` of an invitation (`lookupInvitation` and the Management API), the `labels` claim of a
session token, and the `labels` sent when creating or updating a user or creating
invitations. An SDK with typed models MUST decode both shapes and MUST be able to send both; it
MUST NOT model labels as a string→string map.


**Two-factor authentication (since SDK contract 0.3).** `signIn`, `verifySignUp`,
`signInWithCode` and `confirmPasswordReset` can answer `200 {"status":"mfa_required","mfa_token"}`
instead of a Session when the user has TOTP on. Nothing is stored; the SDK returns the token and
the app asks for a code, then `verifyMfa({mfaToken, code})` → `POST /v1/client/sign_in/mfa
{"mfa_token","code"}` → Session (code = 6-digit TOTP or a recovery code; the challenge lives 5
minutes and allows 5 attempts). Signed-in users manage TOTP with Bearer access token:
`POST /v1/client/mfa/totp/setup` → `{secret, otpauth_url}`, `POST /v1/client/mfa/totp/enable
{code}` → `{recovery_codes}`, `POST /v1/client/mfa/totp/disable {code}` → 204.

Rules:
- Store the refresh token in the platform's secure storage (Keychain, Android Keystore /
  EncryptedSharedPreferences, `localStorage` only when the developer opts in; memory by default
  in browsers).
- Only one refresh may run at a time; concurrent `getToken()` calls share it (refresh tokens
  rotate, so a second parallel refresh would be detected as reuse and end the session).
- On `401 invalid_refresh_token` clear the session and report signed out.
- Expose a change listener (`onChange(cb)` / stream / delegate) fired on sign-in, refresh and
  sign-out.
- `country` is an ISO 3166-1 alpha-2 code and is required at sign-up.

## 2. Server part (backend) — API key and token verification

### verifyToken(token, options) → claims

- Fetch the JWKS from `https://api.foxlogin.app/.well-known/jwks.json` (option `jwksUrl`),
  cache it (default 1 hour), refetch once on an unknown `kid`.
- Algorithms **EdDSA (Ed25519)** and, since contract 0.10, **ML-DSA-44** (FIPS 204, JOSE per
  RFC 9964; JWK `kty: "AKP"`, public key in `pub`, 1,312 bytes; signature 2,420 bytes over
  `base64url(header).base64url(payload)`, pure ML-DSA with an empty context). Reject anything
  else (`alg: none`, HS256, RS256…).
- **Pick the key by the token's `kid`**, then refuse the token unless its `alg` equals the
  algorithm of that key and the key has that algorithm's shape (`OKP`/`Ed25519`/`x`, or
  `AKP`/`ML-DSA-44`/`pub`). A token never chooses the algorithm it is checked with. A token
  without `kid` is refused.
- An SDK whose language has no maintained ML-DSA implementation (or whose runtime lacks it)
  **fails closed**: an ML-DSA-44 token is `invalid_token` with a message that says ML-DSA-44 is
  not available. It never skips the signature check. ML-DSA is never hand-written in an SDK.
- Check `iss == "https://api.foxlogin.app"`, `exp` (with 60 s leeway), optional
  `applicationId` must equal claim `app`.
- Claims: `iss`, `sub` (user id), `rgn` (`EU`/`TR`), `app`, `sid`, `labels` (object; each value a string or a list of strings, see **Labels**), `iat`, `exp`.
  Since contract 0.10 also, all optional: `amr` (array of `pwd`, `otp`, `sms`, `google`,
  `passkey`, `totp`, `recovery`, `mfa`), `auth_time` (Unix seconds; moved by a step-up, kept by a
  refresh), `mfa` (bool, missing = false), `mfa_time`, and `email` + `email_verified` when the
  application turns `token.email_claims` on. Verifiers accept tokens without them.

### Management client — `Authorization: Bearer sk_live_…` or `fk_live_…`

Pass a secret key (`sk_live_…`) for one application, or an organization API key (`fk_live_…`)
for all applications.

| Key | Format | Reaches |
|---|---|---|
| Secret key | `sk_live_<region>_<random>` | the Management API for its own application only, limited by the key's role (`admin`, `editor`, `viewer`); several per application; env var `FOXLOGIN_SECRET_KEY` |
| Organization API key | `fk_live_<random>` | every application of the organization, including `applications.create`, limited by its scopes |

The admin client takes either key through its existing API key option (an idiomatic `secretKey`
alias is allowed) and sends it unchanged as `Authorization: Bearer <key>`. A key that starts with
neither `sk_` nor `fk_` fails before any request with `invalid_api_key`, message "Use a secret
key (sk_live_…) or an organization API key (fk_live_…)." The SDK does not check roles or the
application; the API answers `403 secret_key_not_allowed` (for example `applications.create`
with a secret key), `403 missing_scope`, or `404 not_found` for another application.

| Method | HTTP |
|---|---|
| `applications.create({name, region, sector?, userCountries?, countryRestriction?})` | `POST /v1/applications` → 201 |
| `applications.list()` | `GET /v1/applications` → `{"data": [...]}` |
| `applications.get(appId)` | `GET /v1/applications/{appId}` |
| `users.create(appId, {email, country, name?, labels?, password?, emailVerified?})` | `POST /v1/applications/{appId}/users` → 201, `409 email_exists` (`details.user_id`) |
| `users.get(appId, userId)` | `GET /v1/applications/{appId}/users/{userId}` |

Errors → the same `FoxLoginError`. `503` responses carry `Retry-After`. With a secret key,
`applications.list()` returns only its own application.

## Since SDK contract 0.10

All additions; nothing above changes its meaning. Names are the JavaScript ones.

### Client

| Method | HTTP | Notes |
|---|---|---|
| `startSignUp({email, country})` | `POST /v1/client/sign_up/start` | `202 verification_sent`; host of the country's region, follows one `409 wrong_region` |
| `checkSignUpCode({email, code})` | `POST /v1/client/sign_up/code` | `200 {"status":"code_valid"}`; the host that sent the code |
| `completeSignUp({email, code, password, name?, profile?})` | `POST /v1/client/sign_up/complete` | Session |
| `startPasswordReset({email, redirectUrl?})` | `POST /v1/client/password_reset` | body `redirect_url`; `code_sent` or `link_sent` |
| `checkPasswordResetLink({token})` | `POST /v1/client/password_reset/link/check` | host of the region in the token (`prt_tr_…`); `{"status":"valid"}` |
| `confirmPasswordResetLink({token, password})` | `POST /v1/client/password_reset/link/confirm` | sign-in result |
| `stepUp({password} or {code})` | `POST /v1/client/step_up` (Bearer) | returns `auth_time`, `amr`, `mfa`; the SDK replaces the stored access token and its expiry, keeps the refresh token |
| `lookupInvitation({token})` | `POST /v1/client/invitations/lookup` | host of the region in the token (`fit_tr_…`), follows one `wrong_region` |
| `acceptInvitation({token, password?, name?, profile?})` | `POST /v1/client/invitations/accept` | sign-in result |
| `oauthSignInUrl({provider, redirectUri, state?, country?})` | `GET /v1/oauth/{provider}/start` | `google`, `microsoft`, `github`, `apple`; the return is handled like Google's |
| `sendMagicLink({email, redirectUri})` | `POST /v1/client/sign_in/magic_link` | body `redirect_uri`; `202 link_sent` |
| `signInWithMagicLink({token, region?})` | `POST /v1/client/sign_in/magic_link/verify` | `fox_magic` and `fox_region` of the link; no state check (the link may open elsewhere) |
| `sendMfaSmsCode({mfaToken})` | `POST /v1/client/sign_in/mfa/sms` | then `verifyMfa({mfaToken, code, factor: "sms"})` (`factor` is sent only when given) |
| `setupSmsMfa({phone, mfaToken?})`, `enableSmsMfa({code, mfaToken?})` | `POST /v1/client/mfa/sms/setup`, `…/enable` | Bearer, or `mfa_token` in the body during `mfa_setup_required`; enable with `mfa_token` also returns the session |
| `sendSmsMfaCode()`, `removeSmsMfa({code})` | `POST /v1/client/mfa/sms/send`, `…/remove` | Bearer |
| `startPasskeyRegistration()`, `finishPasskeyRegistration({passkeyToken, credential, name?})` | `POST /v1/client/passkeys/register/start`, `…/finish` | Bearer; `{passkey_token, options, expires_in}` then the Passkey |
| `listPasskeys()`, `renamePasskey({id, name})`, `deletePasskey({id})` | `GET /v1/client/passkeys`, `PATCH`/`DELETE /v1/client/passkeys/{id}` | Bearer |
| `startPasskeySignIn()`, `finishPasskeySignIn({passkeyToken, credential})` | `POST /v1/client/sign_in/passkey`, `…/verify` | no email; entry host; Session |
| `startPasskeyMfa({mfaToken})`, `finishPasskeyMfa({mfaToken, passkeyToken, credential})` | `POST /v1/client/sign_in/mfa/passkey`, `…/verify` | when `factors` has `passkey` |
| `hostedSignInUrl({redirectUri, state, codeChallenge, locale?, page?})` | `GET /hosted/sign-in` (`sign-up`, `reset-password`) | `code_challenge_method=S256`; `createPkce()` makes the verifier (43-128 unreserved characters) and its challenge |
| `exchangeHostedCode({code, codeVerifier, redirectUri, region?})` | `POST /v1/client/hosted/token` on the host of `fox_region` | body `code`, `code_verifier`, `redirect_uri`; the SDK compares `state` first where it keeps it |
| `hostedSignOutUrl({redirectUri, state?, locale?})` | `GET /hosted/sign-out` on the session's region host | `session_id` of the current session |

`mfa_required` and `mfa_setup_required` may carry `factors` (`totp`, `sms`, `passkey`). SDKs for
platforms with a WebAuthn API may add helpers that run the prompt (`registerPasskey`,
`signInWithPasskey`, `verifyMfaWithPasskey`); the others expose only the start/finish pairs and the
application passes the platform's credential JSON through.

### Management client

| Method | HTTP |
|---|---|
| `users.batch(appId, ids)` | `POST /v1/applications/{appId}/users/batch` → `{data, not_found, regions_unavailable, partial}` |
| `users.listPasskeys(appId, userId)`, `users.deletePasskey(appId, userId, passkeyId)` | `GET …/users/{userId}/passkeys`, `DELETE …/passkeys/{passkeyId}` |
| `invitations.create(appId, input)`, `.bulk`, `.list`, `.get`, `.revoke`, `.resend` | `POST`/`GET …/invitations`, `POST …/invitations/bulk`, `GET …/invitations/{id}`, `POST …/{id}/revoke`, `POST …/{id}/resend` |
| `providers.list(appId)`, `.get(appId, provider)`, `.update(appId, provider, input)` | `GET …/providers`, `GET`/`PUT …/providers/{provider}` |

### Server helper

`requireFreshAuth(claims, {maxAge?, mfa?, mfaMaxAge?})` raises `step_up_required` (status 403,
`details.factor` `password` or `mfa`) unless `auth_time` / `mfa` / `mfa_time` are recent enough.

## Packaging

- License MIT, README with install + 10-line quick start (client and server), CHANGELOG, CI
  running the tests.
- Tests must not need the live service: verify tokens signed with a locally generated Ed25519
  key, and mock HTTP for the client/management calls.
- Version 0.1.0.
