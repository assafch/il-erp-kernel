# Console login (OIDC + WebAuthn)

The audit console (`apps/console`) has a real login. It replaces the DEV stand-in for a LIVE tenant.

- Sign-in: OIDC Authorization Code flow with PKCE (S256).
- Second factor: WebAuthn (a security key or a passkey with PIN or biometrics). TOTP is optional.
- Step-up before an approval: WebAuthn. TOTP step-up exists, but an approval mint does not accept it.
- Session: the `__Host-il_erp_session` cookie (HttpOnly, Secure, SameSite=Strict). The database enforces 30 minutes idle and 8 hours absolute.

The DEV stand-in (`CONSOLE_DEV_LOGIN=1`) does not change. It is off by default. It opens SANDBOX tenants only, plus one tenant that you name with `CONSOLE_DEV_LOGIN_TENANT`.

## 1. What the owner must supply

Register one OIDC client at your identity provider (IdP). Use these values:

| IdP setting | Value |
|---|---|
| Client type | Confidential (web server). A public client also works: then leave the client secret empty. |
| Grant type | Authorization Code, with PKCE S256 |
| Redirect URI | `https://<console host>/login/oidc/callback` (exact match) |
| Scopes | `openid email` |
| Signing algorithm of the ID token | RS256 or ES256 |
| Email | The IdP must send `email_verified = true` for the owner account. |

Then give the console these environment variables:

| Variable | Example | Rule |
|---|---|---|
| `CONSOLE_OIDC_ISSUER` | `https://login.example.com` | The exact `iss` of the IdP. It must be https. |
| `CONSOLE_OIDC_CLIENT_ID` | `erp-console` | From the IdP. |
| `CONSOLE_OIDC_CLIENT_SECRET` | (secret) | From the IdP. Empty for a public client. |
| `CONSOLE_OIDC_REDIRECT_URI` | `https://console.example.com/login/oidc/callback` | Must be `<CONSOLE_PUBLIC_ORIGIN>/login/oidc/callback`. |
| `CONSOLE_PUBLIC_ORIGIN` | `https://console.example.com` | The exact browser origin. https, no path. |
| `CONSOLE_RP_ID` | `console.example.com` | The WebAuthn RP ID: the origin host or a parent domain of it. |
| `CONSOLE_TENANT_ID` | `<tenant uuid>` | The tenant this console serves. |
| `CONSOLE_TENANT_ENVIRONMENT` | `LIVE` | `LIVE` (default) or `SANDBOX`. |
| `CONSOLE_MFA_SECRETS_SEED` | (32+ characters) | Optional. Turns on TOTP. See "Open points". |
| `DATABASE_URL` | `postgres://il_erp_gateway:...` | As before. |

If you set one `CONSOLE_OIDC_*` value, you must set all the required ones. A partial configuration stops the console at startup.

The console listens on `127.0.0.1:8790`. Put an https reverse proxy in front of it. The proxy must keep the `Host` header. If the proxy adds `X-Forwarded-For`, list it in `IL_ERP_TRUSTED_PROXY_CIDRS`.

The console fetches the IdP discovery document, the JWKS and the token endpoint over https only, on port 443, to a public address (the Layer 5 anti-SSRF rules). It caches the JWKS for 10 minutes. It fetches the JWKS again when a token has an unknown `kid` (at most once every 10 seconds).

## 2. One-time owner binding

The history loader creates the OWNER user without an OIDC identity. Bind the owner's real identity and WebAuthn key once.

1. Run the CLI with the admin URL:

   ```
   DATABASE_ADMIN_URL=postgres://postgres:...@127.0.0.1:5439/<db> \
     npx tsx scripts/console-owner-bind.ts --tenant <tenant uuid> \
       --issuer https://login.example.com --jwks https://login.example.com/<jwks path>
   ```

   - It registers the issuer when it is not registered yet (`ledger.l6a_register_oidc_issuer`, as `il_erp_vendor_admin`).
   - It checks that the tenant has exactly one active OWNER with no OIDC identity. Use `--user <uuid>` to name the OWNER.
   - It prints two lines: `CONSOLE_OWNER_BIND_USER=...` and `CONSOLE_OWNER_BIND_CODE=...`.
2. Start the console with the variables of section 1, the two printed lines, and `DATABASE_ADMIN_URL`. The startup line shows `[OWNER BINDING OPEN: /bind]`.
3. Open `https://<console host>/bind` in the browser.
4. Type the bind code. Five wrong codes close `/bind` until the next start.
5. Sign in at the IdP with the owner account.
6. Register a WebAuthn key when the browser asks.
7. The console verifies the registration. Then it runs, in one transaction:
   - `ledger.l6a_migrate_legacy_user_to_oidc` (as `il_erp_vendor_admin`): binds (issuer, subject) to the OWNER user.
   - `ledger.l6a_enroll_complete`: stores the verified key as a `WEBAUTHN_PLATFORM` factor.

   After the commit, the page shows "הקישור הושלם".
8. Stop the console. Remove `CONSOLE_OWNER_BIND_USER`, `CONSOLE_OWNER_BIND_CODE` and `DATABASE_ADMIN_URL`. Start it again.
9. Log in at `/login` with the IdP and the key.

The database refuses a second binding (`L6A_ALREADY_BOUND`). The CLI refuses it too.

## 3. How a login works

1. `/login/oidc/start` makes `state`, `nonce` and a PKCE verifier. It keeps them in memory. It sets the short cookie `__Host-il_erp_login` (SameSite=Lax, 10 minutes), then redirects to the IdP.
2. `/login/oidc/callback` takes the login transaction out of memory (single use) and compares `state`. It exchanges the code, then checks the ID token:
   - signature against the JWKS (RS256 or ES256 only)
   - `iss`, `aud` (and `azp`), `exp`, `iat`, `nbf` (60 s clock skew)
   - `nonce` (constant time), and a nonce is good for one login only
3. `ledger.l6a_login_begin` maps (issuer, subject) to the user of this tenant and stores a WebAuthn challenge hash.
4. The browser signs the challenge. The console checks the assertion against the public key that the database stores (`ledger.l6a_challenge_credentials`):
   - type, challenge, exact origin, RP ID hash
   - flags UP and UV
   - the ES256 or RS256 signature
5. Only then does the console call `ledger.l6a_login_complete_webauthn`. The database consumes the challenge, applies the counter rule (a counter that does not grow revokes the key: `MFA_CLONE_DETECTED`) and opens the session.
6. A new login revokes the session cookie that the browser still has.

Every refusal writes a `LOGIN_FAILED` security event and clears the login cookie.

## 4. Step-up and approvals

- An approval mint needs WebAuthn: the login itself in the last 15 minutes, or a WebAuthn step-up in the last 15 minutes.
- The approval page shows "אימות מוגבר (WebAuthn)". It runs `/stepup/begin`, then `/stepup/webauthn`.
- A step-up changes the session id (`ledger.l6a_console_session_rotate`). The old cookie stops working.
- `/stepup/totp` exists when TOTP is on. It records `stepup_method = TOTP`. The mint still refuses it (`APPROVAL_MFA_INSUFFICIENT`).

## 5. Logout

`/logout` revokes the session row (`ledger.l6a_console_logout`) and clears the cookie. This works for real and DEV sessions.

## 6. Pages and JavaScript

WebAuthn needs `navigator.credentials`. The login, step-up and binding pages carry one static inline script. The CSP allows it by its SHA-256 hash (`script-src 'sha256-...'`). Every other page keeps no script at all.

## 7. Database functions (migration 0490)

| Function | Caller | What it does |
|---|---|---|
| `ledger.l6a_challenge_credentials(challenge_sha)` | gateway | The user's active WebAuthn keys (id, COSE key, counter) for a live LOGIN or APPROVAL_MINT challenge. |
| `ledger.l6a_stepup_totp_factors()` | console session | The session user's TOTP factors (encrypted secrets) for a TOTP step-up. |
| `ledger.l6a_stepup_complete_totp(factor_id, timestep)` | console session | Records a TOTP step-up, with lock and replay checks. |
| `ledger.l6a_console_session_rotate(new_token_hash)` | console session | Gives the current session a new token hash. |
| `ledger.l6a_console_logout(token_hash)` | gateway | Revokes the session with this token hash. |

## 8. Open points

1. **Attestation.** The console does not verify attestation certificates. Every key enrols as `WEBAUTHN_PLATFORM`. Actions that need a `WEBAUTHN_ROAMING_HW` key with verified attestation stay blocked.
2. **TOTP keyring.** `CONSOLE_MFA_SECRETS_SEED` feeds the local stub keyring (`LocalStubKeyring`). A real deployment needs the tenant KMS key of purpose MFA_SECRETS. Without the seed, TOTP is off.
3. **One instance.** The login and step-up state is in memory. Several console instances need sticky routing or a shared store.
4. **Owner created with an identity.** When the history loader got `--oidc-*` options, it bound the identity but enrolled no key. That OWNER cannot log in yet; the binding page does not cover this case.
