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
- Algorithm **EdDSA (Ed25519) only**; reject anything else (`alg: none`, HS256, RS256…).
- Check `iss == "https://api.foxlogin.app"`, `exp` (with 60 s leeway), optional
  `applicationId` must equal claim `app`.
- Claims: `iss`, `sub` (user id), `rgn` (`EU`/`TR`), `app`, `sid`, `labels` (object), `iat`, `exp`.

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

## Packaging

- License MIT, README with install + 10-line quick start (client and server), CHANGELOG, CI
  running the tests.
- Tests must not need the live service: verify tokens signed with a locally generated Ed25519
  key, and mock HTTP for the client/management calls.
- Version 0.1.0.
