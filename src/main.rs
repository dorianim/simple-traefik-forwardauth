use accept_header::Accept;
use axum::extract::{FromRef, Query};
use axum::extract::{Host, State};
use axum::http::header::ACCEPT;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::response::{Redirect, Response};
use axum::routing::get;
use axum::{Extension, Router, ServiceExt};
use axum_extra::extract::cookie::{Cookie, Key, PrivateCookieJar, SameSite};
use mime::Mime;
use oauth2::reqwest::async_http_client;
use oauth2::{
    EmptyExtraTokenFields, PkceCodeVerifier, RefreshToken, StandardErrorResponse,
    StandardTokenResponse,
};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJsonWebKeyType, CoreJsonWebKeyUse,
    CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm, CoreProviderMetadata,
    CoreRevocableToken, CoreRevocationErrorResponse, CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AccessTokenHash, AdditionalClaims, AuthorizationCode, Client, ClientId, ClientSecret,
    CsrfToken, IdTokenFields, IssuerUrl, Nonce, PkceCodeChallenge, RedirectUrl, Scope,
};
use openidconnect::{OAuth2TokenResponse, TokenResponse};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::env;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{Duration, SystemTime};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::trace::TraceLayer;
use tower_layer::Layer;
use tracing::Span;

const COOKIE_NAME: &'static str = "simple-traefik-forwardauth-state";

#[derive(Clone, Default)]
enum PathFilterStrategy {
    #[default]
    Whitelist,
    Balacklist,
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
        CoreJsonWebKeyType,
    >,
    CoreTokenType,
>;

type ClientWithAdditionalClaims = Client<
    AdditionalUserClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
    CoreJsonWebKeyType,
    CoreJsonWebKeyUse,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    OidcTokenResponse,
    CoreTokenType,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
>;

#[derive(Clone)]
struct AppState {
    secret_key: Key,
    oidc_client: ClientWithAdditionalClaims,
    oidc_scopes: Vec<Scope>,
    path_filter_regex: Option<Regex>,
    path_filter_strategy: PathFilterStrategy,
    secure_cookie: bool,
}

// this impl tells `SignedCookieJar` how to access the key from our state
impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        state.secret_key.clone()
    }
}

#[tokio::main]
async fn main() {
    // initialize tracing
    tracing_subscriber::fmt::init();

    let state = AppState::new().await;

    // build our application with a route
    let app = Router::new()
        // `GET /` goes to `root`
        .route("/", get(root))
        .route("/*key", get(root))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .route("/_oauth", get(oauth))
        .layer(
            TraceLayer::new_for_http()
                .on_request(|request: &Request<_>, _span: &Span| {
                    println!("Request {} {}", request.method(), request.uri());
                })
                .on_response(|_response: &Response, _latency: Duration, _span: &Span| {
                    println!(
                        "Response {}, {}ms",
                        _response.status(),
                        _latency.as_millis()
                    );
                }),
        )
        .layer(CatchPanicLayer::new())
        .with_state(state);

    let forwarded_uri_middleware = middleware::from_fn(use_forwarded_uri);
    let app_with_forwarded_uri = forwarded_uri_middleware.layer(app);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3759));
    tracing::debug!("listening on {}", addr);
    axum::Server::bind(&addr)
        .serve(app_with_forwarded_uri.into_make_service())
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

#[derive(Serialize, Deserialize, Clone)]
enum LoggedInState {
    User(User),
    Whitelisted,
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

#[axum_macros::debug_handler]
async fn root(Extension(user_state): Extension<LoggedInState>) -> impl IntoResponse {
    let headers = match user_state {
        LoggedInState::User(current_user) => {
            let mut headers = HeaderMap::new();
            headers.append(
                "x-forwarded-username",
                HeaderValue::from_str(&current_user.username).unwrap(),
            );
            headers.append(
                "x-forwarded-name",
                HeaderValue::from_str(&current_user.name.unwrap_or("".to_owned())).unwrap(),
            );
            headers.append(
                "x-forwarded-email",
                HeaderValue::from_str(&current_user.email.unwrap_or("".to_owned())).unwrap(),
            );
            headers.append(
                "x-forwarded-groups",
                HeaderValue::from_str(&current_user.groups.unwrap_or_default().join("|")).unwrap(),
            );
            headers.append(
                "x-forwarded-roles",
                HeaderValue::from_str(&current_user.roles.unwrap_or_default().join("|")).unwrap(),
            );
            headers
        }
        LoggedInState::Whitelisted => HeaderMap::new(),
    };

    (headers, "Login OK")
}

async fn use_forwarded_uri<B>(
    Host(host): Host,
    mut request: Request<B>,
    next: Next<B>,
) -> Response {
    let uri = request.headers().get("x-forwarded-uri").map(|h| {
        Uri::from_str(h.to_str().unwrap()).expect("Error decoding value of x-forwarded-uri")
    });

    if uri.is_none() {
        return next.run(request).await;
    }

    let uri = uri.unwrap();

    let proto = request
        .headers()
        .get("x-forwarded-proto")
        .map(|h| h.to_str().unwrap_or("http"))
        .unwrap_or("http")
        .to_owned();

    request.uri_mut().clone_from(
        &Uri::from_str(&format!(
            "{proto}://{host}{}",
            uri.path_and_query().map(|p| p.as_str()).unwrap_or("")
        ))
        .unwrap(),
    );

    next.run(request).await
}

#[axum_macros::debug_handler]
async fn oauth(
    jar: PrivateCookieJar,
    State(state): State<AppState>,
    Host(host): Host,
    headers: HeaderMap,
    Query(oauth_parameters): Query<OauthParameters>,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    let state_cookie = match jar.get(COOKIE_NAME) {
        Some(state_cookie) => state_cookie,
        None => {
            print!("State cookie missing!");
            return Ok((jar, redirect_to_public_root(&headers, &host)));
        }
    };

    let state_cookie_value = state_cookie.value().to_string();

    let user_state: UserState = match serde_json::from_str(&state_cookie_value) {
        Ok(user_state) => user_state,
        Err(_) => {
            print!("State cookie invalid!");
            return Ok((
                jar.remove(state_cookie),
                redirect_to_public_root(&headers, &host),
            ));
        }
    };

    let oidc_state = match user_state {
        UserState::LoggedIn(_) => return Err(StatusCode::OK),
        UserState::LoggedOut(s) => s,
    };

    if !oauth_parameters.state.eq(oidc_state.csrf_token.secret()) {
        print!("Invalid state!");
        return Ok((
            jar.remove(state_cookie),
            redirect_to_public_root(&headers, &host),
        ));
    }

    let oidc_client = state.oidc_client.set_redirect_uri(oidc_state.redirect_url);

    let token_response = oidc_client
        .exchange_code(AuthorizationCode::new(oauth_parameters.code.to_owned()))
        // Set the PKCE code verifier.
        .set_pkce_verifier(oidc_state.pkce_verifier)
        .request_async(async_http_client)
        .await
        .expect("Error getting token response");

    let logged_in_user = user_from_token(
        &oidc_client,
        &token_response,
        TokenGrant::Login(&oidc_state.nonce),
    )
    .ok_or(StatusCode::UNAUTHORIZED)?;

    println!("User {} logged in successfully!", logged_in_user.username);

    Ok((
        set_state_cookie(
            jar,
            &UserState::LoggedIn(logged_in_user),
            state.secure_cookie,
        ),
        Redirect::to(&oidc_state.post_login_redirect_uri),
    ))
}

fn redirect_to_public_root(headers: &HeaderMap, host: &str) -> Redirect {
    let host = headers
        .get("x-forwarded-host")
        .and_then(|value| value.to_str().ok())
        .unwrap_or(host);
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("http");

    Redirect::to(&format!("{proto}://{host}/"))
}

async fn auth_middleware<B>(
    cookie_jar: PrivateCookieJar,
    State(state): State<AppState>,
    Host(host): Host,
    mut request: Request<B>,
    next: Next<B>,
) -> Result<(PrivateCookieJar, Response), Result<(PrivateCookieJar, Redirect), StatusCode>> {
    if path_is_whitelisted(&state, request.uri().path()) {
        request.extensions_mut().insert(LoggedInState::Whitelisted);
        return Ok((cookie_jar, next.run(request).await));
    }

    let logged_in_user = get_logged_in_user(&cookie_jar).await;
    if logged_in_user.is_none() {
        return Err(handle_unauthorized_request(state, request, cookie_jar, host).await);
    }

    let mut logged_in_user = logged_in_user.unwrap();

    let token_valid_for = i128::from(logged_in_user.oidc_token_expires_after)
        - i128::from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("Error getting system time")
                .as_secs(),
        );

    if token_valid_for < 0 {
        println!("Token of user {} is expired!", logged_in_user.username);
        let updated_user = handle_expired_token(&state, logged_in_user).await;
        if updated_user.is_none() {
            return Err(handle_unauthorized_request(state, request, cookie_jar, host).await);
        }

        logged_in_user = updated_user.unwrap();
        println!("Got new token for user {}!", logged_in_user.username);
    } else {
        println!(
            "Token of user {} is valid for {}s",
            logged_in_user.username, token_valid_for
        );
    }

    let user_state = UserState::LoggedIn(logged_in_user.to_owned());
    let cookie_jar = set_state_cookie(cookie_jar, &user_state, state.secure_cookie);
    request
        .extensions_mut()
        .insert(LoggedInState::User(logged_in_user));

    return Ok((cookie_jar, next.run(request).await));
}

fn path_is_whitelisted(state: &AppState, path: &str) -> bool {
    if state.path_filter_regex.is_none() {
        return false;
    }

    let regex_matches = state.path_filter_regex.clone().unwrap().is_match(path);

    match state.path_filter_strategy {
        PathFilterStrategy::Balacklist => !regex_matches,
        PathFilterStrategy::Whitelist => regex_matches,
    }
}

async fn get_logged_in_user(cookie_jar: &PrivateCookieJar) -> Option<User> {
    let state_cookie = cookie_jar.get(COOKIE_NAME);

    if state_cookie.is_none() {
        return None;
    }

    let user_state = serde_json::from_str::<UserState>(state_cookie.unwrap().value());

    if user_state.is_err() {
        return None;
    }

    match user_state.unwrap() {
        UserState::LoggedOut(_) => return None,
        UserState::LoggedIn(s) => Some(s),
    }
}

async fn handle_unauthorized_request<B>(
    state: AppState,
    request: Request<B>,
    cookie_jar: PrivateCookieJar,
    host: String,
) -> Result<(PrivateCookieJar, Redirect), StatusCode> {
    let accept_header = request
        .headers()
        .get(ACCEPT)
        .map(|v| v.to_str().unwrap())
        .unwrap_or("");

    let accept_header: Accept = accept_header.parse().unwrap_or(Accept {
        wildcard: None,
        types: Vec::new(),
    });

    let accept_types_to_redirect = vec![Mime::from_str("text/html").unwrap()];
    let should_redirect = accept_header.negotiate(&accept_types_to_redirect).is_ok();

    if !should_redirect {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let proto = request
        .headers()
        .get("x-forwarded-proto")
        .map(|h| h.to_str().unwrap_or("http"))
        .unwrap_or("http");

    let redirect_url = format!("{proto}://{host}/_oauth");

    let (redirect, oidc_state) = create_oidc_redirect(
        state.oidc_client,
        state.oidc_scopes,
        RedirectUrl::new(redirect_url).expect("Error parsing redirect_url"),
        request.uri().to_string(),
    );

    let updated_jar = set_state_cookie(
        cookie_jar,
        &UserState::LoggedOut(oidc_state),
        state.secure_cookie,
    );

    return Ok((updated_jar, redirect));
}

async fn handle_expired_token(state: &AppState, logged_in_user: User) -> Option<User> {
    let identity = logged_in_user.identity?;
    let refresh_token = logged_in_user.oidc_refresh_token?;
    let response = state
        .oidc_client
        .exchange_refresh_token(&refresh_token)
        .request_async(async_http_client)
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
                Some(nonce) if nonce != &identity.nonce => Err("nonce mismatch".to_owned()),
                _ => Ok(()),
            };
            let claims = id_token.claims(&verifier, verify_nonce).ok()?;
            if claims.subject() != &identity.subject || claims.issuer() != &identity.issuer {
                return None;
            }
            (claims, identity.nonce.clone(), Some(refresh_token))
        }
    };
    if let Some(party) = claims.authorized_party() {
        if !claims
            .audiences()
            .iter()
            .any(|aud| aud.as_str() == party.as_str())
        {
            return None;
        }
    }
    if let Some(expected) = claims.access_token_hash() {
        let actual = AccessTokenHash::from_token(
            token_response.access_token(),
            &id_token.signing_alg().ok()?,
        )
        .ok()?;
        if actual != *expected {
            return None;
        }
    }

    let oidc_token_expires_after = SystemTime::now()
        .checked_add(
            token_response
                .expires_in()
                .unwrap_or(Duration::new(60 * 30, 0)),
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

    // Generate a PKCE challenge.
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    pkce_verifier.secret();

    // Generate the full authorization URL.
    let mut auth_request = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        // Set the PKCE code challenge.
        .set_pkce_challenge(pkce_challenge);

    for scope in scopes {
        auth_request = auth_request
            // Set the desired scopes.
            .add_scope(scope);
    }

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

        let provider_metadata = CoreProviderMetadata::discover_async(
            IssuerUrl::new(env::var("OIDC_ISSUER_URL").expect("OIDC_ISSUER_URL must be set"))
                .expect("OIDC_ISSUER_URL is invalid"),
            async_http_client,
        )
        .await
        .unwrap();

        let oidc_client = ClientWithAdditionalClaims::from_provider_metadata(
            provider_metadata,
            ClientId::new(env::var("OIDC_CLIENT_ID").expect("OIDC_CLIENT_ID must be set")),
            env::var("OIDC_CLIENT_SECRET")
                .map(|s| Some(ClientSecret::new(s)))
                .unwrap_or(None),
        );

        let oidc_scopes = env::var("OIDC_SCOPES")
            .unwrap_or("profile,email".to_owned())
            .to_string()
            .split(",")
            .map(|s| Scope::new(s.to_owned()))
            .collect::<Vec<Scope>>();

        let path_filter_regex = env::var("PATH_FILTER_REGEX")
            .map(|r| Some(Regex::new(r.as_str()).expect("Invalid PATH_FILTER_REGEX")))
            .unwrap_or(None);

        let path_filter_strategy = match env::var("PATH_FILTER_STRATEGY")
            .unwrap_or("Whitelist".to_owned())
            .as_str()
        {
            "Whitelist" => PathFilterStrategy::Whitelist,
            "Blacklist" => PathFilterStrategy::Balacklist,
            _ => panic!("Invalid PATH_FILTER_STRATEGY: use Whitelist or Blacklist"),
        };

        // Without the Secure attribute, browsers also send the cookie over plain HTTP.
        let secure_cookie = !env::var("COOKIE_INSECURE")
            .map(|v| {
                v.parse::<bool>()
                    .expect("Invalid COOKIE_INSECURE: use true or false")
            })
            .unwrap_or(false);

        AppState {
            secret_key,
            oidc_client,
            oidc_scopes,
            path_filter_regex,
            path_filter_strategy,
            secure_cookie,
        }
    }
}

fn set_state_cookie(
    mut cookie_jar: PrivateCookieJar,
    user_state: &UserState,
    secure: bool,
) -> PrivateCookieJar {
    let mut new_cookie = Cookie::new(
        COOKIE_NAME,
        serde_json::to_string(user_state).expect("Error encoding oidc_state"),
    );

    new_cookie.set_same_site(SameSite::Lax);
    new_cookie.set_http_only(true);
    new_cookie.set_secure(secure);
    new_cookie.set_path("/");

    if let Some(state_cookie) = cookie_jar.get(COOKIE_NAME) {
        cookie_jar = cookie_jar.remove(state_cookie);
    }

    cookie_jar.add(new_cookie)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use openidconnect::{AuthUrl, JsonWebKeySet};

    fn test_app_state() -> AppState {
        AppState {
            secret_key: Key::generate(),
            oidc_client: ClientWithAdditionalClaims::new(
                ClientId::new("client".to_owned()),
                None,
                IssuerUrl::new("https://issuer.example".to_owned()).unwrap(),
                AuthUrl::new("https://issuer.example/authorize".to_owned()).unwrap(),
                None,
                None,
                JsonWebKeySet::new(Vec::new()),
            ),
            oidc_scopes: Vec::new(),
            path_filter_regex: None,
            path_filter_strategy: PathFilterStrategy::Whitelist,
            secure_cookie: true,
        }
    }

    #[test]
    fn refresh_rebuilds_session_from_verified_claims() {
        use openidconnect::core::{CoreHmacKey, CoreIdToken};
        use serde_json::json;

        let metadata = serde_json::from_value::<CoreProviderMetadata>(json!({
            "issuer": "https://issuer.example",
            "authorization_endpoint": "https://issuer.example/authorize",
            "jwks_uri": "https://issuer.example/keys",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["HS256"]
        }))
        .unwrap();
        let client = ClientWithAdditionalClaims::from_provider_metadata(
            metadata,
            ClientId::new("client".into()),
            Some(ClientSecret::new("test-secret".into())),
        );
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
                None,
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
    async fn legacy_cookie_requires_login_at_expiry() {
        let user = serde_json::from_value(serde_json::json!({
            "username": "old", "groups": ["admin"], "oidc_token_expires_after": 0,
            "oidc_refresh_token": "old"
        }))
        .unwrap();
        assert!(handle_expired_token(&test_app_state(), user)
            .await
            .is_none());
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
            Host("auth.internal:3759".to_owned()),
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
        );

        let (_, redirect) = oauth(
            jar,
            State(test_app_state()),
            Host("auth.internal:3759".to_owned()),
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
