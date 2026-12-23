# simple-traefik-forwardauth
OpenID Connect authentication for services behind Traefik. [Traefik ForwardAuth documentation](https://doc.traefik.io/traefik/middlewares/http/forwardauth)

For a local example, copy `.env.example` to `.env`, generate a session key with `openssl rand -hex 64`, and enter your OIDC settings. For the example’s local HTTP endpoint, set `COOKIE_INSECURE=true`. The example runs with `docker compose up --build`. [Compose configuration](docker-compose.yml)

## Config options

- `SECRET_KEY` (**required**): 64 random bytes encoded in hex. Generate with `openssl rand -hex 64`.
- `OIDC_ISSUER_URL` (**required**): issuer URL of your identity provider
- `OIDC_CLIENT_ID` (**required**): ID of your client
- `OIDC_CLIENT_SECRET` is the secret for a confidential client. Omit it for a public client.
- `OIDC_SCOPES`: scopes to request, defaults to `profile,email`
- `PATH_FILTER_REGEX`: a regex matched against the request path, defaults to empty
- `PATH_FILTER_STRATEGY`: can be `Blacklist` or `Whitelist`, defaults to `Whitelist`
- `COOKIE_INSECURE`: set to `true` to send the login cookie without the `Secure` attribute, for browsers that reach Traefik over plain HTTP. Defaults to `false`: browsers only send the cookie over HTTPS
- `COOKIE_MAX_AGE`: how long browsers keep the login cookie, in seconds, e.g. `2592000` for 30 days. Unset by default: browsers drop the cookie when they close. To renew it on use, list it in `addAuthCookiesToResponse` as in the [Compose configuration](docker-compose.yml). The login still ends when the refresh token does. Closing the browser no longer signs users out, so avoid this on shared devices

## Auth response headers

The following headers are provided to be forwarded to the protected application:
- `x-forwarded-username`: `preferred_username`-claim
- `x-forwarded-name`: `name`-claim
- `x-forwarded-email`: `email`-claim
- `x-forwarded-groups`: `groups`-claim, groups are separated by pipes (`|`)
- `x-forwarded-roles`: `roles`-claim, roles are separated by pipes (`|`)

## Token renewal

When the access token expires, the provider must return a fresh, signed ID token with `preferred_username` for the same user. The session takes its name, email, groups and roles from that token. Omitted claims clear the corresponding forwarded headers. If the ID token is missing or fails validation, the user must sign in again.

## Dependency security

The December 2026 lockfile audit reports two remaining advisories.

- `rsa 0.9.10` (RUSTSEC-2023-0071). The timing attack requires RSA private-key operations. During login and refresh, this service uses the issuer’s public keys to verify ID token signatures. The issuer holds the signing key. OpenID Connect 4.1 requires `rsa ^0.9.2`, which excludes the patched 0.10 series. A compatible upstream release is needed to clear the alert. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [OpenID Connect dependencies](https://docs.rs/crate/openidconnect/4.1.0)
- `chrono 0.4.46` (RUSTSEC-2026-0543). OpenID Connect uses Chrono when checking ID token timestamps, and OAuth2 also depends on it. RustSec flags the crate as unmaintained and lists no specific vulnerability or patched version. Removing it requires an upstream dependency change. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)

## Note

I don't have a lot of spare time to maintain this project, so I'm really trying to keep this as simple as possible. 
Therefore, I don't have much of a desire to add any features, unless there is a really good reason to.
But if you find any bugs, feel free to open an issue or pull request.
