# Fox Login SDK contract (v0.1)

Every official SDK implements the parts of this contract that fit its platform. Names follow the
language's conventions (camelCase, snake_case, PascalCase) but keep these meanings.

## Hosts and paths: the discovery document (SDK contract 0.11)

An SDK does not hard-code where an operation lives. It reads the deployment's discovery
document, `GET /.well-known/foxlogin-configuration` (format and server side:
`docs/discovery.md`), and sends every call where the document says. A customer who never
updates the package still reaches regions and paths that were added or moved after it was
released.

**Bootstrap.** One built-in URL, `https://api.foxlogin.app` (option `baseUrl` / `discoveryUrl`
overrides it). Client SDKs may also ask the host of the publishable key's region
(`https://<region>.auth.foxlogin.app/.well-known/foxlogin-configuration`): every host serves the
same document.

**Cache.** Fetch on first use, not at import. Keep the document in memory, and on disk or in
storage where the SDK already persists something. Use it for `max-age` of `Cache-Control`
(300 s); after that serve calls from the copy you have and refresh in the background with
`If-None-Match: <ETag>` (`304` keeps the copy). Browser SDKs do not set `If-None-Match`
themselves (it would make the request need a CORS preflight); they fetch with the browser's
HTTP cache (`cache: "no-cache"`), which revalidates with the `ETag` on its own.

**Fallback.** A failed fetch (network, `5xx`, a body that is not a document of a `version` the
SDK knows, a document that fails the host check below) never fails the caller's request: use
the last good copy, and without one the built-in defaults (today's values):

| Purpose | Built-in default |
|---|---|
| Management API (`management`) | `https://api.foxlogin.app`, paths under `/v1` |
| Region of a publishable key `pk_live_<region>_…` (`region`, `hosted`) | `https://<region>.auth.foxlogin.app` |
| Key sets (`jwks_uris`) | `https://api.foxlogin.app/.well-known/jwks.json` |
| Issuer | `https://api.foxlogin.app` |

plus the SDK's own table of the operations it wraps (name → method, path, kind of server), the
same table the document lists for them today. Unknown fields of the document are ignored.

**Resolving a call.** Every method names its operation (`client.sign_up`, `users.get`; the
`operationId` in `api/openapi.yaml`). The SDK looks the name up in `operations` and sends
`method` to `path` (placeholders filled in and URL-encoded) on the host of `server`:

| `server` | Host |
|---|---|
| `management` | `management_api` |
| `region` | the host of the signed-in user's region (`regions[<rgn of the token>].host`); before sign-in the region of the publishable key, or the one `409 wrong_region` / `client.locate` named |
| `hosted` | the same region host, opened in the browser (not fetched) |
| `callback` | not called by SDKs: providers send the browser there |

**Region from the publishable key.** A publishable key looks like `pk_live_<region>_<random>`
(`pk_live_eu_…`, `pk_live_tr_…`). The SDK takes the region from the key and looks its host up
in `regions` (built-in: `https://<region>.auth.foxlogin.app`). The developer never passes a
region.

An operation missing from the document uses the built-in table. A region whose `status` the SDK
does not know (only `active` exists today) gets no new sign-ins; tokens of that region are still
verified and refreshed there.

**Host check.** Before using a document, the SDK checks every host in it (`management_api`,
each `regions[*].host`, each `jwks_uri`): `https` and the host `foxlogin.app` or a name under
it. A document that fails is not used (last good copy, then built-ins), so a tampered document
cannot send tokens or keys to another server. The developer can widen this only explicitly:
an allow-list option (`allowedHosts`) or a custom `baseUrl`, whose own host is then trusted
too (tests, self-hosting, `http://localhost`).

**Escape hatch.** `client.request(operation, {params, query, body})` (Management client:
`management.request(…)`) sends any operation of the document by name, with the same headers,
authentication, error type and retries as the typed methods. Operations newer than the package
work without an update.

**Token verification** uses the document too: the key sets are `jwks_uris` (a region added
later is found on the next refresh of the document), the issuer is `issuer`. Options
`jwksUrl` and `issuer` still override both.

**Tests (every SDK).** With a mocked document: a region that is only in the document is used;
a path moved in the document is used; with discovery down the cached copy is used, and without
one the built-ins; a document naming a host outside `foxlogin.app` is rejected; `request()`
reaches an operation the SDK has no method for.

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


**Disposable e-mail addresses.** When the application blocks them (`block_disposable_email`,
off by default), `signUp` answers `400 disposable_email` (`details.field: "email"`) for an
address at a temporary e-mail service; SDKs surface the code unchanged.

**Session length.** An application sets how long sessions last (`session` of the application:
`lifetime_minutes`, 30 days unless changed, and an optional `idle_timeout_minutes`). `refresh()`
answers `401 invalid_refresh_token` once the session ran out by the rules in force at that
moment, and the SDK reports signed out as for any refused refresh. With an idle timeout the
time runs from the end of the last access token, so an SDK that refreshes when its token runs
out keeps the session; one that stops refreshing (a closed tab) loses it after the idle time.
`expires_at` of an OwnSession is the earlier of the two ends.

**Automatic lock of password sign-in.** `signIn` answers `429 password_locked` (with
`Retry-After`) after too many wrong passwords for the e-mail address (the application's
`lockout`: 5 within 15 minutes, for 15 minutes, unless changed). The answer is the same for
the right and a wrong password. SDKs surface it as the error code `password_locked`, not as
`rate_limited`; `signInWithCode`, the other sign-in methods and password reset keep working,
and a completed `confirmPasswordReset` ends the lock.

**Two-factor authentication (since SDK contract 0.3).** `signIn`, `verifySignUp`,
`signInWithCode` and `confirmPasswordReset` can answer `200 {"status":"mfa_required","mfa_token","factors"}`
instead of a Session when the user has a second factor (`factors`: `totp`, `sms`, `passkey`; an
SMS code is sent with `POST /v1/client/sign_in/mfa/sms {"mfa_token"}`). Nothing is stored; the SDK returns the token and
the app asks for a code, then `verifyMfa({mfaToken, code})` → `POST /v1/client/sign_in/mfa
{"mfa_token","code"}` → Session (code = 6-digit TOTP or a recovery code, or with `"factor":"sms"`
the SMS code; the challenge lives 5
minutes and allows 5 attempts). Signed-in users manage TOTP with Bearer access token:
`POST /v1/client/mfa/totp/setup` → `{secret, otpauth_url}`, `POST /v1/client/mfa/totp/enable
{code}` → `{recovery_codes}`, `POST /v1/client/mfa/totp/disable {code}` → 204.

**The signed-in user's own account (SDK contract 0.10).** All with the access token as
Bearer, at the host of the user's region.

| Method | HTTP | Body | Success |
|---|---|---|---|
| `getProfile()` | `GET /v1/client/profile` | — | `200` User plus `has_password` and `two_factor` |
| `changePassword({currentPassword?, newPassword})` | `POST /v1/client/password` | `{"current_password"?, "new_password"}` | `200 {"status":"password_changed","sessions_revoked": n}`; the user's other sessions end, this one stays |
| `listSessions()` | `GET /v1/client/sessions` | — | `200 {"data": [OwnSession]}`, newest first |
| `revokeSession({id})` | `DELETE /v1/client/sessions/{id}` | — | `204`; `404` when it is not an open session of the user |
| `revokeOtherSessions()` | `POST /v1/client/sessions/revoke_others` | — | `200 {"revoked": n}`; the calling session stays |

**Identifier changes (2026-12-15).** `PATCH /v1/client/profile` (`updateProfile`) that would
change `email`, `phone` or `username` answers `409 identifier_change_2fa_required` with
`details = {"field": "email"|"phone"|"username", "factors": [strong factors the account has:
"totp", "passkey", "recovery_code"; empty = set one up first], "steps": ["factor", "new_code"]}`.
The end user changes identifiers with `POST /v1/client/identifiers/changes` and its steps:
`factor` (TOTP, passkey or recovery code; SMS/email codes never count) then `new_code` for an
email or phone add / change; `factor` only for a delete or a username; no code to the old value.
`POST /v1/client/identifiers/changes/{change_id}/old_code` (`client.identifiers.changes.old_code`)
is deprecated: only changes started before 2026-12-15 carry an `old_code` step. The Management
API (`PATCH /v1/applications/{app}/users/{user}`) still answers `409 identifier_change_required`;
owners change identifiers directly at `/v1/applications/{app_id}/users/{user_id}/identifiers`
(no codes, no 2FA).

OwnSession = `{"id", "current", "method", "ip", "user_agent", "created_at", "last_active_at", "expires_at"}`.
`two_factor` = `{"enabled", "factors": ["totp"|"sms"|"passkey"], "totp", "sms", "passkeys": n, "required", "passed"}`:
what the account has, whether the application requires two-factor authentication, and whether
this session passed a second step.

- `changePassword`: an account with a password sends the current one (`400
  current_password_required`, `401 invalid_credentials`). An account without one
  (`has_password: false`) leaves it out and needs a session that proved the user in the last
  10 minutes (`403 reauthentication_required`, `details.second_factor`): sign in again or
  `stepUp` first. `400 weak_password` for a new password shorter than the application's minimum (`password.min_length` of `GET /v1/client/app`, 10 by default) or longer than 256 characters; `details.min_length` and `details.max_length` name both. `400 password_leaked` for a new password that is in a known data breach (the application's leaked-password check, on by default); `signUp` and `confirmPasswordReset` refuse a password the same two ways. Wrong
  current passwords count like failed step-ups: the fifth within 24 hours ends the session
  (`401 invalid_token` afterwards; the SDK reports signed out).
- When `revokeSession` names the calling session, the SDK clears its stored session and
  reports signed out.
- Revoking needs no re-authentication.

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

## 2. Server part (backend) — secret key, organization API key and token verification

### verifyToken(token, options) → claims

- Fetch the key sets of the discovery document's `jwks_uris` (built-in default
  `https://api.foxlogin.app/.well-known/jwks.json`; option `jwksUrl` overrides), cache them
  (default 1 hour), refetch once on an unknown `kid`, after refreshing the document.
- Algorithm **EdDSA (Ed25519) only**; reject anything else (`alg: none`, HS256, RS256…).
  The JWKS may also hold `AKP` keys (`alg: ML-DSA-44`, preview, see `docs/post-quantum.md`):
  ignore them. An application that turns on `token_alg: ML-DSA-44` gets tokens this contract
  rejects; SDK support for them is not specified yet.
- Check `iss` equals the issuer of the deployment: the document's `issuer`, `https://api.foxlogin.app` by default
  (option `issuer`; a deployment under another name sets `FOX_ISSUER` on its servers and the
  SDK option to the same value), `exp` (with 60 s leeway), optional `applicationId` must equal
  claim `app`.
- Reject a token whose header has `crit` (no critical header parameter is understood), or a
  `typ` other than `JWT`.
- The algorithm is pinned by the verifier, never read from the token alone: a verifier that
  later supports `ML-DSA-44` takes the accepted algorithm(s) as an option (`algorithms`,
  default `["EdDSA"]`) and refuses a token of any other, also when the JWKS holds a matching
  key. While an application changes `token_alg` the tenant lists both for the roll-out, then
  only the new one. Fox Login's own servers accept the old algorithm for 780 seconds after the
  change.
- Claims: `iss`, `sub` (user id), `rgn` (`EU`/`TR`), `app`, `sid`, `labels` (object), `iat`, `exp`.
  Since the auth-facts slice also: `amr` (array: `pwd`, `otp`, `sms`, `google`, `totp`,
  `recovery`, `mfa`), `auth_time` (Unix seconds; moved by `POST /v1/client/step_up`, kept by
  a refresh), `mfa` (bool, missing = false), `mfa_time`; and `email` + `email_verified` only
  when the application turns `token.email_claims` on. Verifiers must accept tokens without them.
  A sign-in with a passkey is multi-factor (user verification is required): `amr` is
  `[passkey, mfa]`, `mfa` is true and `mfa_time` equals `auth_time`. A password sign-in of an
  account that has a passkey, TOTP or SMS factor answers `mfa_required` first.

### Management client — `Authorization: Bearer sk_live_…` or `fk_live_…`

Pass a secret key (sk_live_…) for one application, or an organization API key (fk_live_…) for all
applications. The client accepts both prefixes and sends the key unchanged as a Bearer token; it
rejects any other value (for example a publishable key `pk_live_…`) before making a request. The
Management API has one host, so the client does not read a region from a secret key.

| Key | Format | Reaches |
|---|---|---|
| Secret key | `sk_live_<region>_<random>`, server env var `FOXLOGIN_SECRET_KEY` | its own application only; scopes from its role (`admin`, `editor`, `viewer`) |
| Organization API key | `fk_live_<random>` | every application of the organization, and `applications.create` |

With a secret key, another application's id answers `404 not_found`, `applications.list()` returns
only the key's application, and `applications.create` answers `403 secret_key_not_allowed`. The
SDK passes these errors through as `FoxLoginError`; it does not check them itself.

| Method | HTTP |
|---|---|
| `applications.create({name, region, sector?, userCountries?, countryRestriction?})` | `POST /v1/applications` → 201 |
| `applications.list()` | `GET /v1/applications` → `{"data": [...]}` |
| `applications.get(appId)` | `GET /v1/applications/{appId}` |
| `users.create(appId, {email, country, name?, labels?, password?, emailVerified?})` | `POST /v1/applications/{appId}/users` → 201, `409 email_exists` (`details.user_id`) |
| `users.get(appId, userId)` | `GET /v1/applications/{appId}/users/{userId}` |

Errors → the same `FoxLoginError`. `503` responses carry `Retry-After`. The methods are the
operations `applications.create`, `applications.list`, `applications.get`, `users.create` and
`users.get` of the discovery document; every other operation is reached with
`management.request(operation, …)`.

## Since SDK contract 0.11

All additions; nothing above changes its meaning. Names are the JavaScript ones.

### Client

| Method | HTTP | Notes |
|---|---|---|
| `signIn({identifier, password})` | `POST /v1/client/sign_in` body `{identifier, password}` | `identifier` is the email, or the username where the application's `sign_in.username` is on. `signIn({email, password})` keeps working (sends `email`). A wrong or unknown username answers like a wrong password (`401 invalid_credentials`). |
| `locate({username})` | `POST /v1/client/locate` body `{username}` | Like `{email}` / `{phone}`: the region of that user. SDKs that locate before signing in send `username` when the identifier has no `@` and `sign_in.username` is on. |

`GET /v1/client/app` (`app info`) now has `sign_in.username` (boolean). Expose it where the SDK
exposes `sign_in`.

### Management client

| Method | HTTP | Notes |
|---|---|---|
| `tokens.verify(appId, token)` | `POST /v1/applications/{appId}/tokens/verify` body `{token}` | Server only, scope `users:read`. `{valid: true, alg, claims}` or `401`. Refused with `403 secret_key_in_browser` when the request carries `Origin` or `Sec-Fetch-Site`: never call it from a browser or app. A fallback for platforms that cannot verify an algorithm locally; local `verifyToken` stays the default. It does not check session revocation (same as local verification). |
| `applications.create({..., token_alg})` | `POST /v1/applications` | `token_alg`: `EdDSA` (default) or `ML-DSA-44`. |
| `applications.update(appId, {sign_in: {username}})` | `PATCH /v1/applications/{appId}` | Needs the `username` user field on (`400 username_field_off` otherwise). |
| `organization.claimLink()` | `POST /v1/claim-link` | Organization key only. For an organization an AI agent opened over MCP: `{claim_url}`; `409 already_claimed`, `404 not_agent_account`. |

New error codes SDKs pass through as `FoxLoginError.code` (no special handling needed):
`required_after_users` (a field cannot newly become required once the application has users),
`username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
`claim_not_found`, `agent_sign_ups_closed`.

### Not in the SDKs

AI agents open accounts with the MCP tool `create_account` (`POST /mcp`, no key); the claim page
is the dashboard's (`/claim/{token}`). SDKs add nothing for these; READMEs may mention that an
agent can start with the MCP server at `https://api.foxlogin.app/mcp`.

## Packaging

- License MIT, README with install + 10-line quick start (client and server), CHANGELOG, CI
  running the tests.
- Tests must not need the live service: verify tokens signed with a locally generated Ed25519
  key, and mock HTTP for the client/management calls.
- Version 0.1.0.
