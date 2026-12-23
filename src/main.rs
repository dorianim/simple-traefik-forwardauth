use accept_header::Accept;
use axum::extract::{FromRef, Query};
use axum::extract::{Request, State};
use axum::http::header::ACCEPT;
use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::response::{Redirect, Response};
use axum::routing::get;
use axum::{Router, ServiceExt};
use axum_extra::extract::cookie::{Cookie, Key, PrivateCookieJar, SameSite};
use oauth2::{
    EmptyExtraTokenFields, PkceCodeVerifier, RefreshToken, StandardErrorResponse,
    StandardTokenResponse,
};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AccessTokenHash, AdditionalClaims, AuthorizationCode, Client, ClientId, ClientSecret,
    CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, IdTokenFields, IssuerUrl, Nonce,
    PkceCodeChallenge, RedirectUrl, Scope,
};
use openidconnect::{JsonWebKey, JwsSigningAlgorithm, OAuth2TokenResponse, TokenResponse};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::env;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::{Duration, SystemTime};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::trace::TraceLayer;
use tower_layer::Layer;

const COOKIE_NAME: &str = "simple-traefik-forwardauth-state";

struct ProxyHost(Authority);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ProxyHost {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, StatusCode> {
        let header = |name| parts.headers.get(name).and_then(|v| v.to_str().ok());
        let forwarded_host = header("forwarded")
            .and_then(|value| value.split(',').next())
            .and_then(|first| {
                first.split(';').find_map(|param| {
                    let (name, value) = param.split_once('=')?;
                    name.trim()
                        .eq_ignore_ascii_case("host")
                        .then(|| value.trim().trim_matches('"'))
                })
            });
        let host = forwarded_host
            .or_else(|| header("x-forwarded-host"))
            .or_else(|| header("host"))
            .or_else(|| parts.uri.authority().map(|a| a.as_str()))
            .ok_or(StatusCode::BAD_REQUEST)?;
        parse_authority(host).map(Self)
    }
}

fn parse_authority(host: &str) -> Result<Authority, StatusCode> {
    if host.contains('@') {
        return Err(StatusCode::BAD_REQUEST);
    }
    host.parse().map_err(|_| StatusCode::BAD_REQUEST)
}

fn forwarded_proto(headers: &HeaderMap) -> Result<&str, StatusCode> {
    match headers.get("x-forwarded-proto").map(HeaderValue::as_bytes) {
        None | Some(b"http") => Ok("http"),
        Some(b"https") => Ok("https"),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

#[derive(Clone, Default)]
enum PathFilterStrategy {
    #[default]
    Whitelist,
    Blacklist,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct AdditionalUserClaims {
    pub groups: Option<Vec<String>>,
    pub roles: Option<Vec<String>>,
}
impl AdditionalClaims for AdditionalUserClaims {}

type OidcTokenResponse = StandardTokenResponse<
    IdTokenFields<
        AdditionalUserClaims,
        EmptyExtraTokenFields,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >,
    CoreTokenType,
>;

type ClientWithAdditionalClaims = Client<
    AdditionalUserClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    OidcTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Clone)]
struct AppState {
    http_client: reqwest::Client,
    secret_key: Key,
    oidc_client: ClientWithAdditionalClaims,
    oidc_scopes: Vec<Scope>,
    path_filter_regex: Option<Regex>,
    path_filter_strategy: PathFilterStrategy,
    secure_cookie: bool,
    cookie_max_age: Option<Duration>,
}

impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        state.secret_key.clone()
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let state = AppState::new().await;
    let app = Router::new()
        .route("/", get(authenticate))
        .route("/{*key}", get(authenticate))
        .route("/_oauth", get(oauth))
        .layer(TraceLayer::new_for_http().make_span_with(|request: &Request| {
            tracing::info_span!("request", method = %request.method(), path = request.uri().path())
        }))
        .layer(CatchPanicLayer::new())
        .with_state(state);

    let forwarded_uri_middleware = middleware::from_fn(use_forwarded_uri);
    let app_with_forwarded_uri = forwarded_uri_middleware.layer(app);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3759));
    tracing::debug!("listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app_with_forwarded_uri.into_make_service())
        .await
        .unwrap();
}

#[derive(Clone, Serialize, Deserialize)]
struct User {
    // Older cookies lack this binding and require a new login at expiry.
    identity: Option<Box<SessionIdentity>>,
    username: String,
    name: Option<String>,
    email: Option<String>,
    groups: Option<Vec<String>>,
    roles: Option<Vec<String>>,
    oidc_token_expires_after: u64,
    oidc_refresh_token: Option<RefreshToken>,
}

#[derive(Clone, Serialize, Deserialize)]
struct SessionIdentity {
    issuer: IssuerUrl,
    subject: openidconnect::SubjectIdentifier,
    nonce: Nonce,
}

#[derive(Serialize, Deserialize)]
struct OidcState {
    pkce_verifier: PkceCodeVerifier,
    nonce: Nonce,
    redirect_url: RedirectUrl,
    csrf_token: CsrfToken,
    post_login_redirect_uri: String,
}

#[derive(Serialize, Deserialize)]
enum UserState {
    LoggedIn(User),
    LoggedOut(OidcState),
}

#[derive(Deserialize)]
struct OauthParameters {
    state: String,
    code: String,
}

fn forwarded_user_headers(user: &User) -> Result<HeaderMap, StatusCode> {
    let groups = user.groups.as_deref().unwrap_or_default().join("|");
    let roles = user.roles.as_deref().unwrap_or_default().join("|");
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("x-forwarded-username", user.username.as_str()),
        ("x-forwarded-name", user.name.as_deref().unwrap_or_default()),
        (
            "x-forwarded-email",
            user.email.as_deref().unwrap_or_default(),
        ),
        ("x-forwarded-groups", &groups),
        ("x-forwarded-roles", &roles),
    ] {
        // The string constructor only accepts ASCII. Preserve UTF-8 claim bytes.
        let value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| {
            tracing::error!(
                header = name,
                "OIDC claim contains invalid HTTP header bytes"
            );
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        headers.insert(name, value);
    }
    Ok(headers)
}

async fn use_forwarded_uri(
    ProxyHost(host): ProxyHost,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if let Some(value) = request.headers().get("x-forwarded-uri") {
        let uri = Uri::try_from(value.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let proto = forwarded_proto(request.headers())?;
        *request.uri_mut() = Uri::builder()
            .scheme(proto)
            .authority(host)
            .path_and_query(
                uri.path_and_query()
                    .cloned()
                    .ok_or(StatusCode::BAD_REQUEST)?,
            )
            .build()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
    }
    Ok(next.run(request).await)
}

async fn oauth(
    jar: PrivateCookieJar,
    State(state): State<AppState>,
    ProxyHost(host): ProxyHost,
    headers: HeaderMap,
    Query(oauth_parameters): Query<OauthParameters>,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    let state_cookie = match jar.get(COOKIE_NAME) {
        Some(state_cookie) => state_cookie,
        None => {
            tracing::debug!("State cookie missing");
            return Ok((jar, redirect_to_public_root(&headers, &host)?));
        }
    };

    let user_state: UserState = match serde_json::from_str(state_cookie.value()) {
        Ok(user_state) => user_state,
        Err(_) => {
            tracing::debug!("State cookie invalid");
            return Ok((
                jar.remove(state_cookie),
                redirect_to_public_root(&headers, &host)?,
            ));
        }
    };

    let oidc_state = match user_state {
        UserState::LoggedIn(_) => return Err(StatusCode::OK),
        UserState::LoggedOut(s) => s,
    };

    if !oauth_parameters.state.eq(oidc_state.csrf_token.secret()) {
        tracing::debug!("Invalid callback state");
        return Ok((
            jar.remove(state_cookie),
            redirect_to_public_root(&headers, &host)?,
        ));
    }

    let oidc_client = state.oidc_client.set_redirect_uri(oidc_state.redirect_url);

    let token_response = oidc_client
        .exchange_code(AuthorizationCode::new(oauth_parameters.code.to_owned()))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .set_pkce_verifier(oidc_state.pkce_verifier)
        .request_async(&state.http_client)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    let logged_in_user = user_from_token(
        &oidc_client,
        &token_response,
        TokenGrant::Login(&oidc_state.nonce),
    )
    .ok_or(StatusCode::UNAUTHORIZED)?;

    tracing::info!("Login succeeded");

    Ok((
        set_state_cookie(
            jar,
            &UserState::LoggedIn(logged_in_user),
            state.secure_cookie,
            state.cookie_max_age,
        ),
        Redirect::to(&oidc_state.post_login_redirect_uri),
    ))
}

fn redirect_to_public_root(headers: &HeaderMap, host: &Authority) -> Result<Redirect, StatusCode> {
    let forwarded = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .map(parse_authority)
        .transpose()?;
    let host = forwarded.as_ref().unwrap_or(host);
    let proto = forwarded_proto(headers)?;
    Ok(Redirect::to(&format!("{proto}://{host}/")))
}

async fn authenticate(
    jar: PrivateCookieJar,
    State(state): State<AppState>,
    ProxyHost(host): ProxyHost,
    request: Request,
) -> Result<Response, StatusCode> {
    if path_is_whitelisted(&state, request.uri().path()) {
        return Ok("Login OK".into_response());
    }

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .as_secs();
    let user = match get_logged_in_user(&jar) {
        Some(user) if now > user.oidc_token_expires_after => {
            let refreshed = handle_expired_token(&state, user).await;
            if refreshed.is_some() {
                tracing::info!("Session refreshed");
            }
            refreshed
        }
        user => user,
    };
    let Some(user) = user else {
        return Ok(handle_unauthorized_request(state, request, jar, host)?.into_response());
    };
    let headers = forwarded_user_headers(&user)?;
    let jar = set_state_cookie(
        jar,
        &UserState::LoggedIn(user),
        state.secure_cookie,
        state.cookie_max_age,
    );
    Ok((jar, headers, "Login OK").into_response())
}

fn path_is_whitelisted(state: &AppState, path: &str) -> bool {
    state
        .path_filter_regex
        .as_ref()
        .is_some_and(|regex| match state.path_filter_strategy {
            PathFilterStrategy::Whitelist => regex.is_match(path),
            PathFilterStrategy::Blacklist => !regex.is_match(path),
        })
}

fn get_logged_in_user(cookie_jar: &PrivateCookieJar) -> Option<User> {
    let state_cookie = cookie_jar.get(COOKIE_NAME)?;
    match serde_json::from_str::<UserState>(state_cookie.value()).ok()? {
        UserState::LoggedOut(_) => None,
        UserState::LoggedIn(s) => Some(s),
    }
}

fn handle_unauthorized_request(
    state: AppState,
    request: Request,
    cookie_jar: PrivateCookieJar,
    host: Authority,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    let accepts_html = request
        .headers()
        .get(ACCEPT)
        .and_then(|header| header.to_str().ok())
        .and_then(|value| value.parse::<Accept>().ok())
        .is_some_and(|accept| accept.negotiate(&[mime::TEXT_HTML]).is_ok());
    if !accepts_html {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let proto = forwarded_proto(request.headers())?;
    let redirect_url = format!("{proto}://{host}/_oauth");

    let (redirect, oidc_state) = create_oidc_redirect(
        state.oidc_client,
        state.oidc_scopes,
        RedirectUrl::new(redirect_url).map_err(|_| StatusCode::BAD_REQUEST)?,
        request.uri().to_string(),
    );

    let updated_jar = set_state_cookie(
        cookie_jar,
        &UserState::LoggedOut(oidc_state),
        state.secure_cookie,
        None,
    );

    Ok((updated_jar, redirect))
}

async fn handle_expired_token(state: &AppState, logged_in_user: User) -> Option<User> {
    let identity = logged_in_user.identity?;
    let refresh_token = logged_in_user.oidc_refresh_token?;
    let response = state
        .oidc_client
        .exchange_refresh_token(&refresh_token)
        .ok()?
        .request_async(&state.http_client)
        .await
        .ok()?;

    user_from_token(
        &state.oidc_client,
        &response,
        TokenGrant::Refresh(&identity, refresh_token),
    )
}

enum TokenGrant<'a> {
    Login(&'a Nonce),
    Refresh(&'a SessionIdentity, RefreshToken),
}

fn user_from_token(
    client: &ClientWithAdditionalClaims,
    token_response: &OidcTokenResponse,
    grant: TokenGrant<'_>,
) -> Option<User> {
    let id_token = token_response.id_token()?;
    let verifier = client.id_token_verifier();
    let (claims, nonce, previous_refresh_token) = match grant {
        TokenGrant::Login(nonce) => (id_token.claims(&verifier, nonce).ok()?, nonce.clone(), None),
        TokenGrant::Refresh(identity, refresh_token) => {
            // A refreshed ID token may omit the original nonce.
            let verify_nonce = |nonce: Option<&Nonce>| match nonce {
                Some(nonce) => openidconnect::NonceVerifier::verify(&identity.nonce, Some(nonce)),
                None => Ok(()),
            };
            let claims = id_token.claims(&verifier, verify_nonce).ok()?;
            if claims.subject() != &identity.subject || claims.issuer() != &identity.issuer {
                return None;
            }
            (claims, identity.nonce.clone(), Some(refresh_token))
        }
    };
    if let Some(party) = claims.authorized_party()
        && !claims
            .audiences()
            .iter()
            .any(|aud| aud.as_str() == party.as_str())
    {
        return None;
    }
    if let Some(expected) = claims.access_token_hash() {
        let alg = id_token.signing_alg().ok()?;
        // HMAC signatures were verified with the client secret above. The at_hash
        // digest only needs the key type, and the issuer's JWKS has no shared key.
        let key = if alg.uses_shared_secret() {
            &CoreJsonWebKey::new_symmetric(Vec::new())
        } else {
            id_token.signing_key(&verifier).ok()?
        };
        let actual = AccessTokenHash::from_token(token_response.access_token(), alg, key).ok()?;
        if actual != *expected {
            return None;
        }
    }

    let oidc_token_expires_after = SystemTime::now()
        .checked_add(
            token_response
                .expires_in()
                .unwrap_or(Duration::from_secs(30 * 60)),
        )?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs();

    Some(User {
        identity: Some(Box::new(SessionIdentity {
            issuer: claims.issuer().clone(),
            subject: claims.subject().clone(),
            nonce,
        })),
        username: claims.preferred_username()?.to_string(),
        name: claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.to_string()),
        email: claims.email().map(|e| e.to_string()),
        groups: claims.additional_claims().groups.clone(),
        roles: claims.additional_claims().roles.clone(),
        oidc_token_expires_after,
        oidc_refresh_token: token_response
            .refresh_token()
            .cloned()
            .or(previous_refresh_token),
    })
}

fn create_oidc_redirect(
    client: ClientWithAdditionalClaims,
    scopes: Vec<Scope>,
    redirect_url: RedirectUrl,
    post_login_redirect_uri: String,
) -> (Redirect, OidcState) {
    let client = client.set_redirect_uri(redirect_url.to_owned());

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

    let auth_request = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(pkce_challenge)
        .add_scopes(scopes);

    let (auth_url, csrf_token, nonce) = auth_request.url();

    (
        Redirect::to(auth_url.as_str()),
        OidcState {
            pkce_verifier,
            nonce,
            redirect_url,
            csrf_token,
            post_login_redirect_uri,
        },
    )
}

impl AppState {
    async fn new() -> Self {
        let secret_key_data: &[u8] =
            &hex::decode(env::var("SECRET_KEY").expect("SECRET_KEY must be set"))
                .expect("Invalid SECRET_KEY format");
        let secret_key = Key::try_from(secret_key_data).expect("Invalid SECRET_KEY format");

        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
            .expect("Error creating OIDC HTTP client");

        let provider_metadata = CoreProviderMetadata::discover_async(
            IssuerUrl::new(env::var("OIDC_ISSUER_URL").expect("OIDC_ISSUER_URL must be set"))
                .expect("OIDC_ISSUER_URL is invalid"),
            &http_client,
        )
        .await
        .unwrap();

        let oidc_client = ClientWithAdditionalClaims::from_provider_metadata(
            provider_metadata,
            ClientId::new(env::var("OIDC_CLIENT_ID").expect("OIDC_CLIENT_ID must be set")),
            env::var("OIDC_CLIENT_SECRET").ok().map(ClientSecret::new),
        );

        let oidc_scopes = env::var("OIDC_SCOPES")
            .unwrap_or("profile,email".to_owned())
            .split(',')
            .map(|s| Scope::new(s.to_owned()))
            .collect::<Vec<Scope>>();

        let path_filter_regex = env::var("PATH_FILTER_REGEX")
            .ok()
            .map(|r| Regex::new(&r).expect("Invalid PATH_FILTER_REGEX"));

        let path_filter_strategy = match env::var("PATH_FILTER_STRATEGY")
            .unwrap_or("Whitelist".to_owned())
            .as_str()
        {
            "Whitelist" => PathFilterStrategy::Whitelist,
            "Blacklist" => PathFilterStrategy::Blacklist,
            _ => panic!("Invalid PATH_FILTER_STRATEGY: use Whitelist or Blacklist"),
        };

        // Without the Secure attribute, browsers also send the cookie over plain HTTP.
        let secure_cookie = !env::var("COOKIE_INSECURE")
            .map(|v| {
                v.parse::<bool>()
                    .expect("Invalid COOKIE_INSECURE: use true or false")
            })
            .unwrap_or(false);

        let cookie_max_age = env::var("COOKIE_MAX_AGE").ok().map(|v| {
            parse_cookie_max_age(&v).expect("Invalid COOKIE_MAX_AGE: use seconds above 0")
        });

        AppState {
            http_client,
            secret_key,
            oidc_client,
            oidc_scopes,
            path_filter_regex,
            path_filter_strategy,
            secure_cookie,
            cookie_max_age,
        }
    }
}

fn parse_cookie_max_age(value: &str) -> Option<Duration> {
    let seconds = value.parse::<NonZeroU32>().ok()?;
    Some(Duration::from_secs(seconds.get().into()))
}

fn set_state_cookie(
    cookie_jar: PrivateCookieJar,
    user_state: &UserState,
    secure: bool,
    max_age: Option<Duration>,
) -> PrivateCookieJar {
    let value = serde_json::to_string(user_state).expect("Error encoding session state");
    let mut cookie = Cookie::build((COOKIE_NAME, value))
        .same_site(SameSite::Lax)
        .http_only(true)
        .secure(secure)
        .path("/");
    // Without a max age, browsers drop the cookie when they close.
    if let Some(max_age) = max_age {
        cookie = cookie.max_age(max_age.try_into().expect("Cookie max age out of range"));
    }
    cookie_jar.add(cookie)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use serde_json::json;

    fn test_client() -> ClientWithAdditionalClaims {
        let metadata = serde_json::from_value::<CoreProviderMetadata>(json!({
            "issuer": "https://issuer.example",
            "authorization_endpoint": "https://issuer.example/authorize",
            "jwks_uri": "https://issuer.example/keys",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["HS256"]
        }))
        .unwrap();
        ClientWithAdditionalClaims::from_provider_metadata(
            metadata,
            ClientId::new("client".into()),
            Some(ClientSecret::new("test-secret".into())),
        )
    }

    fn test_app_state() -> AppState {
        AppState {
            secret_key: Key::generate(),
            http_client: reqwest::Client::new(),
            oidc_client: test_client(),
            oidc_scopes: Vec::new(),
            path_filter_regex: None,
            path_filter_strategy: PathFilterStrategy::Whitelist,
            secure_cookie: true,
            cookie_max_age: None,
        }
    }

    #[test]
    fn refresh_rebuilds_session_from_verified_claims() {
        use openidconnect::core::{CoreHmacKey, CoreIdToken};

        let client = test_client();
        let identity = SessionIdentity {
            issuer: IssuerUrl::new("https://issuer.example".into()).unwrap(),
            subject: openidconnect::SubjectIdentifier::new("user".into()),
            nonce: Nonce::new("original".into()),
        };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({
            "iss": "https://issuer.example", "sub": "user", "aud": "client",
            "iat": now, "exp": now + 300, "preferred_username": "renamed",
            "email": "new@example.com", "name": "New Name"
        });
        let refresh = |claims, replacement: Option<&str>| {
            let token = CoreIdToken::new(
                serde_json::from_value(claims).unwrap(),
                &CoreHmacKey::new("test-secret"),
                CoreJwsSigningAlgorithm::HmacSha256,
                Some(&oauth2::AccessToken::new("access".into())),
                None,
            )
            .unwrap();
            let response = serde_json::from_value(json!({
                "token_type": "Bearer", "access_token": "access", "id_token": token,
                "refresh_token": replacement
            }))
            .unwrap();
            user_from_token(
                &client,
                &response,
                TokenGrant::Refresh(&identity, RefreshToken::new("old".into())),
            )
        };
        let user = refresh(claims.clone(), None).unwrap();
        assert_eq!(user.username, "renamed");
        assert_eq!(user.name.as_deref(), Some("New Name"));
        assert_eq!(user.email.as_deref(), Some("new@example.com"));
        assert_eq!(user.groups, None);
        assert_eq!(user.roles, None);
        assert_eq!(user.oidc_refresh_token.unwrap().secret(), "old");
        claims["nonce"] = json!("original");
        assert_eq!(
            refresh(claims.clone(), Some("new"))
                .unwrap()
                .oidc_refresh_token
                .unwrap()
                .secret(),
            "new"
        );
        let mut no_username = claims.clone();
        no_username
            .as_object_mut()
            .unwrap()
            .remove("preferred_username");
        assert!(refresh(no_username, None).is_none());
        let mut wrong_audience = claims.clone();
        wrong_audience["aud"] = json!("another-client");
        assert!(refresh(wrong_audience, None).is_none());
        claims["nonce"] = json!("wrong");
        assert!(refresh(claims.clone(), None).is_none());
        claims["nonce"] = json!("original");
        claims["sub"] = json!("different-user");
        assert!(refresh(claims, None).is_none());
    }

    #[tokio::test]
    async fn authenticated_requests_preserve_utf8_claims_and_reject_invalid_headers() {
        let state = test_app_state();
        let mut user: User = serde_json::from_value(json!({
            "username": "jörg", "name": "Jörg Müller", "email": "jörg@example.com",
            "groups": ["Büro", "東京"], "roles": ["Éditeur", "Gast"],
            "oidc_token_expires_after": u64::MAX
        }))
        .unwrap();
        let request = |user| {
            let jar = set_state_cookie(
                PrivateCookieJar::new(state.secret_key.clone()),
                &UserState::LoggedIn(user),
                true,
                None,
            );
            authenticate(
                jar,
                State(state.clone()),
                ProxyHost("public.example".parse().unwrap()),
                Request::default(),
            )
        };
        let response = request(user.clone()).await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        for (header, expected) in [
            ("x-forwarded-username", "jörg"),
            ("x-forwarded-name", "Jörg Müller"),
            ("x-forwarded-email", "jörg@example.com"),
            ("x-forwarded-groups", "Büro|東京"),
            ("x-forwarded-roles", "Éditeur|Gast"),
        ] {
            assert_eq!(response.headers()[header].as_bytes(), expected.as_bytes());
        }

        user.name = Some("Invalid\r\nX-Extra: value".into());
        let response = request(user).await.into_response();
        assert!(response.status().is_server_error());
        assert!(!response.headers().contains_key("x-forwarded-username"));
    }

    #[tokio::test]
    async fn only_login_cookies_carry_the_configured_max_age() {
        let user: User = serde_json::from_value(json!({
            "username": "user", "oidc_token_expires_after": u64::MAX
        }))
        .unwrap();
        let set_cookie = |user: Option<User>, max_age| {
            let state = AppState {
                cookie_max_age: max_age,
                ..test_app_state()
            };
            let jar = PrivateCookieJar::new(state.secret_key.clone());
            let jar = match user {
                Some(user) => set_state_cookie(jar, &UserState::LoggedIn(user), true, None),
                None => jar,
            };
            let request = Request::builder()
                .header("accept", "text/html")
                .header("x-forwarded-proto", "https")
                .body(axum::body::Body::empty())
                .unwrap();
            async move {
                let host = ProxyHost("public.example".parse().unwrap());
                let response = authenticate(jar, State(state), host, request)
                    .await
                    .into_response();
                response.headers()["set-cookie"]
                    .to_str()
                    .unwrap()
                    .to_owned()
            }
        };
        let max_age = parse_cookie_max_age("2592000");

        let logged_in = set_cookie(Some(user.clone()), max_age).await;
        assert!(logged_in.contains("Max-Age=2592000"));
        assert!(!set_cookie(Some(user), None).await.contains("Max-Age"));
        assert!(!set_cookie(None, max_age).await.contains("Max-Age"));
    }

    #[test]
    fn cookie_max_age_rejects_values_that_are_not_positive_seconds() {
        for invalid in ["", "0", "-1", "30d"] {
            assert_eq!(parse_cookie_max_age(invalid), None);
        }
    }

    #[tokio::test]
    async fn legacy_cookie_requires_login_at_expiry() {
        let user = serde_json::from_value(serde_json::json!({
            "username": "old", "groups": ["admin"], "oidc_token_expires_after": 0,
            "oidc_refresh_token": "old"
        }))
        .unwrap();
        assert!(
            handle_expired_token(&test_app_state(), user)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn proxy_host_respects_header_precedence_and_rejects_malformed_authorities() {
        use axum::extract::FromRequestParts;
        let (mut parts, _) = Request::builder()
            .uri("http://uri.example:8443/path")
            .header("host", "host.example")
            .header("x-forwarded-host", "proxy.example")
            .header(
                "forwarded",
                r#"for=127.0.0.1;host="public.example:443",host=second.example"#,
            )
            .body(())
            .unwrap()
            .into_parts();
        for (expected, remove) in [
            ("public.example:443", "forwarded"),
            ("proxy.example", "x-forwarded-host"),
            ("host.example", "host"),
            ("uri.example:8443", "host"),
        ] {
            assert_eq!(
                ProxyHost::from_request_parts(&mut parts, &())
                    .await
                    .unwrap()
                    .0
                    .as_str(),
                expected
            );
            parts.headers.remove(remove);
        }
        parts
            .headers
            .insert("host", HeaderValue::from_static("bad/path"));
        assert!(matches!(
            ProxyHost::from_request_parts(&mut parts, &()).await,
            Err(StatusCode::BAD_REQUEST)
        ));
    }

    fn forwarded_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-host",
            HeaderValue::from_static("public.example"),
        );
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers
    }

    fn redirect_location(redirect: Redirect) -> String {
        redirect
            .into_response()
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn oauth_callback_without_state_cookie_redirects_to_public_root() {
        let (_, redirect) = oauth(
            PrivateCookieJar::new(Key::generate()),
            State(test_app_state()),
            ProxyHost("auth.internal:3759".parse().unwrap()),
            forwarded_headers(),
            Query(OauthParameters {
                state: "state".to_owned(),
                code: "code".to_owned(),
            }),
        )
        .await
        .unwrap();

        assert_eq!(redirect_location(redirect), "https://public.example/");
    }

    #[tokio::test]
    async fn oauth_callback_with_mismatched_state_redirects_to_public_root() {
        let (_, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let oidc_state = OidcState {
            pkce_verifier,
            nonce: Nonce::new("nonce".to_owned()),
            redirect_url: RedirectUrl::new("https://public.example/_oauth".to_owned()).unwrap(),
            csrf_token: CsrfToken::new("expected-state".to_owned()),
            post_login_redirect_uri: "https://public.example/".to_owned(),
        };
        let jar = set_state_cookie(
            PrivateCookieJar::new(Key::generate()),
            &UserState::LoggedOut(oidc_state),
            true,
            None,
        );

        let (_, redirect) = oauth(
            jar,
            State(test_app_state()),
            ProxyHost("auth.internal:3759".parse().unwrap()),
            forwarded_headers(),
            Query(OauthParameters {
                state: "wrong-state".to_owned(),
                code: "code".to_owned(),
            }),
        )
        .await
        .unwrap();

        assert_eq!(redirect_location(redirect), "https://public.example/");
    }
}
