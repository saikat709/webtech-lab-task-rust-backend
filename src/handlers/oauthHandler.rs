use crate::DbState;
use crate::utils::{email, hash};
use crate::utils::jwtUtils::Claims;
use axum::Extension;
use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use oxide_auth::endpoint::{OwnerConsent, Solicitation};
use oxide_auth::frontends::dev::QueryParameter;
use oxide_auth::frontends::simple::endpoint::{Error as EndpointError, FnSolicitor, Generic, Vacant};
use oxide_auth::primitives::authorizer::AuthMap;
use oxide_auth::primitives::generator::RandomGenerator;
use oxide_auth::primitives::issuer::{Issuer, TokenMap};
use oxide_auth::primitives::registrar::{Client, ClientMap, ExactUrl, RegisteredUrl};
use oxide_auth::primitives::scope::Scope;
use oxide_auth_axum::{OAuthRequest, OAuthResponse};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub struct OAuthPrimitives {
    pub registrar: ClientMap,
    pub authorizer: AuthMap<RandomGenerator>,
    pub issuer: TokenMap<RandomGenerator>,
    pub pending_sessions: HashMap<String, String>,
}

pub type OAuthServerState = Arc<Mutex<OAuthPrimitives>>;

pub fn create_oauth_state() -> OAuthServerState {
    let mut registrar = ClientMap::new();
    let default_scope: Scope = "tasks".parse().expect("valid default scope");

    let primary_redirect = RegisteredUrl::Exact(
        "http://localhost:3000/"
            .parse::<ExactUrl>()
            .expect("valid primary redirect uri"),
    );
    let mut extra_redirects: Vec<RegisteredUrl> = vec![RegisteredUrl::Exact(
        "http://localhost:3456/"
            .parse::<ExactUrl>()
            .expect("valid secondary redirect uri"),
    )];
    if let Ok(base) = std::env::var("APP_BASE_URL") {
        let normalized = format!("{}/", base.trim_end_matches('/'));
        if let Ok(parsed) = normalized.parse::<ExactUrl>() {
            extra_redirects.push(RegisteredUrl::Exact(parsed));
        }
    }

    let web_client = Client::public("taskmanager-web", primary_redirect, default_scope)
        .with_additional_redirect_uris(extra_redirects);
    registrar.register_client(web_client);

    Arc::new(Mutex::new(OAuthPrimitives {
        registrar,
        authorizer: AuthMap::new(RandomGenerator::new(16)),
        issuer: TokenMap::new(RandomGenerator::new(16)),
        pending_sessions: HashMap::new(),
    }))
}

pub async fn validate_oauth_token(
    oauth: &OAuthServerState,
    db: &DbState,
    token: &str,
) -> Option<Claims> {
    let grant = {
        let guard = oauth.lock().await;
        guard.issuer.recover_token(token).ok().flatten()?
    };

    let exp_secs = grant.until.timestamp().max(0) as u64;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if exp_secs <= now_secs {
        return None;
    }

    let db_guard = db.read().await;
    let user = db_guard.users.iter().find(|u| u.name == grant.owner_id)?;

    Some(Claims {
        sub: user.name.clone(),
        role: user.role.clone(),
        exp: exp_secs as usize,
    })
}

pub async fn revoke_oauth_tokens(
    oauth: &OAuthServerState,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
) {
    let mut guard = oauth.lock().await;
    if let Some(tok) = access_token.filter(|t| !t.is_empty()) {
        guard.issuer.revoke(tok);
    }
    if let Some(ref_tok) = refresh_token.filter(|t| !t.is_empty()) {
        guard.issuer.revoke(ref_tok);
    }
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn oauth_page_shell(title: &str, body_inner: &str) -> OAuthResponse {
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }}
    .card {{
      width: 100%;
      max-width: 420px;
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 14px;
      padding: 28px;
      box-shadow: 0 20px 40px rgba(0,0,0,0.4);
    }}
    h1 {{ font-size: 1.4rem; margin-bottom: 6px; color: #f8fafc; }}
    .subtitle {{ font-size: 0.9rem; color: #94a3b8; margin-bottom: 18px; }}
    .scope-box {{
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 12px;
      font-size: 0.85rem;
      margin-bottom: 18px;
      color: #cbd5e1;
      line-height: 1.5;
    }}
    .field {{ margin-bottom: 14px; }}
    label {{ display: block; font-size: 0.82rem; color: #cbd5e1; margin-bottom: 6px; }}
    input {{
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #334155;
      background: #0f172a;
      color: #f8fafc;
      font-size: 0.95rem;
    }}
    .actions {{ display: flex; gap: 10px; margin-top: 16px; }}
    .btn {{
      flex: 1;
      padding: 11px;
      border-radius: 8px;
      border: none;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
    }}
    .btn-primary {{ background: #6366f1; color: #fff; }}
    .btn-primary:hover {{ background: #4f46e5; }}
    .btn-secondary {{ background: #334155; color: #e2e8f0; }}
    .btn-secondary:hover {{ background: #475569; }}
    .alert {{
      margin-top: 14px;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 0.85rem;
      background: rgba(239, 68, 68, 0.15);
      border: 1px solid rgba(239, 68, 68, 0.4);
      color: #fca5a5;
    }}
  </style>
</head>
<body>
  <div class="card">
    {body_inner}
  </div>
</body>
</html>"#
    );

    OAuthResponse::default()
        .content_type("text/html; charset=utf-8")
        .map(|r| r.body(&html))
        .unwrap_or_default()
}

fn render_login_page(
    solicitation: &Solicitation,
    query_string: &str,
    error: Option<&str>,
) -> OAuthResponse {
    let grant = solicitation.pre_grant();
    let client_id = escape_html(&grant.client_id);
    let action_url = if query_string.is_empty() {
        "/oauth/authorize".to_string()
    } else {
        format!("/oauth/authorize?{query_string}")
    };
    let error_html = error
        .map(|msg| format!(r#"<div class="alert">{}</div>"#, escape_html(msg)))
        .unwrap_or_default();

    let body = format!(
        r#"<h1>OAuth 2.0 Login</h1>
    <p class="subtitle">Sign in to continue to {client_id}</p>
    <form method="post" action="{action_url}">
      <div class="field">
        <label for="email">Email or Username</label>
        <input id="email" name="email" type="text" placeholder="user@example.com" value="user@example.com" required />
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" placeholder="user123" value="user123" required />
      </div>
      <div class="actions">
        <button class="btn btn-primary" type="submit">Login</button>
      </div>
    </form>
    {error_html}"#
    );

    oauth_page_shell("OAuth 2.0 Login - TaskManager", &body)
}

fn render_authorize_page(
    solicitation: &Solicitation,
    query_string: &str,
    user_name: &str,
    user_email: &str,
    session_token: &str,
) -> OAuthResponse {
    let grant = solicitation.pre_grant();
    let client_id = escape_html(&grant.client_id);
    let scope = escape_html(&grant.scope.to_string());
    let name_esc = escape_html(user_name);
    let email_esc = escape_html(user_email);
    let token_esc = escape_html(session_token);
    let action_url = if query_string.is_empty() {
        "/oauth/authorize".to_string()
    } else {
        format!("/oauth/authorize?{query_string}")
    };

    let body = format!(
        r#"<h1>Authorize Application</h1>
    <p class="subtitle">Signed in as <strong>{name_esc}</strong> ({email_esc})</p>
    <div class="scope-box">
      <div><strong>Client:</strong> {client_id}</div>
      <div><strong>Scope:</strong> {scope}</div>
    </div>
    <form method="post" action="{action_url}">
      <input type="hidden" name="session_token" value="{token_esc}" />
      <div class="actions">
        <button class="btn btn-primary" type="submit" name="decision" value="allow">Authorize</button>
        <button class="btn btn-secondary" type="submit" name="decision" value="deny">Deny</button>
      </div>
    </form>"#
    );

    oauth_page_shell("Authorize Application - TaskManager", &body)
}

fn build_query_string(req: &OAuthRequest) -> String {
    let Some(q) = req.query() else {
        return String::new();
    };
    let keys = ["response_type", "client_id", "redirect_uri", "scope", "state"];
    let mut parts = Vec::new();
    for key in keys {
        if let Some(val) = q.unique_value(key) {
            parts.push(format!("{key}={}", urlencoding_simple(&val)));
        }
    }
    parts.join("&")
}

fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn map_oauth_result(result: Result<OAuthResponse, EndpointError<OAuthRequest>>) -> Response {
    match result {
        Ok(resp) => resp.into_response(),
        Err(err) => (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({ "error": format!("{err:?}") })),
        )
            .into_response(),
    }
}

async fn authorize_get(
    Extension(oauth): Extension<OAuthServerState>,
    req: OAuthRequest,
) -> Response {
    let query_string = build_query_string(&req);
    let mut guard = oauth.lock().await;
    let OAuthPrimitives {
        registrar,
        authorizer,
        issuer,
        ..
    } = &mut *guard;

    let endpoint = Generic {
        registrar: &*registrar,
        authorizer: &mut *authorizer,
        issuer: &mut *issuer,
        solicitor: FnSolicitor(|_: &mut OAuthRequest, solicitation: Solicitation| {
            OwnerConsent::InProgress(render_login_page(&solicitation, &query_string, None))
        }),
        scopes: Vacant,
        response: Vacant,
    };

    map_oauth_result(endpoint.authorization_flow().execute(req))
}

async fn authorize_post(
    Extension(oauth): Extension<OAuthServerState>,
    Extension(db): Extension<DbState>,
    req: OAuthRequest,
) -> Response {
    let query_string = build_query_string(&req);
    let decision = req
        .body()
        .and_then(|b| b.unique_value("decision"))
        .map(|v| v.into_owned());
    let session_token = req
        .body()
        .and_then(|b| b.unique_value("session_token"))
        .map(|v| v.into_owned());

    enum AuthStep {
        Authorize(String),
        Deny,
        ConsentPrompt {
            name: String,
            email: String,
            session_token: String,
        },
        Invalid(String),
    }

    let outcome = if let Some(ref dec) = decision {
        let mut guard = oauth.lock().await;
        let owner = session_token
            .as_deref()
            .and_then(|tok| guard.pending_sessions.remove(tok));
        if dec == "deny" {
            AuthStep::Deny
        } else if let Some(owner_id) = owner {
            AuthStep::Authorize(owner_id)
        } else {
            AuthStep::Invalid("Authorization session expired. Please log in again.".to_string())
        }
    } else {
        let identifier = req
            .body()
            .and_then(|b| b.unique_value("email"))
            .map(|v| v.trim().to_string())
            .unwrap_or_default();

        let password = req
            .body()
            .and_then(|b| b.unique_value("password"))
            .map(|v| v.into_owned())
            .unwrap_or_default();

        let db_guard = db.read().await;
        match db_guard
            .users
            .iter()
            .find(|u| u.name == identifier || u.email.eq_ignore_ascii_case(&identifier))
        {
            Some(user) if !user.hash.is_empty() && hash::verifyHash(&password, &user.hash) => {
                if !user.verified {
                    AuthStep::Invalid("Email is not verified.".to_string())
                } else {
                    let tok = email::generate_token();
                    let name = user.name.clone();
                    let user_email = user.email.clone();
                    drop(db_guard);
                    oauth.lock().await.pending_sessions.insert(tok.clone(), name.clone());
                    AuthStep::ConsentPrompt {
                        name,
                        email: user_email,
                        session_token: tok,
                    }
                }
            }
            _ => AuthStep::Invalid("Invalid email/username or password.".to_string()),
        }
    };

    let mut guard = oauth.lock().await;
    let OAuthPrimitives {
        registrar,
        authorizer,
        issuer,
        ..
    } = &mut *guard;

    let endpoint = Generic {
        registrar: &*registrar,
        authorizer: &mut *authorizer,
        issuer: &mut *issuer,
        solicitor: FnSolicitor(|_: &mut OAuthRequest, solicitation: Solicitation| match &outcome {
            AuthStep::Authorize(owner_id) => OwnerConsent::Authorized(owner_id.clone()),
            AuthStep::Deny => OwnerConsent::Denied,
            AuthStep::ConsentPrompt {
                name,
                email,
                session_token,
            } => OwnerConsent::InProgress(render_authorize_page(
                &solicitation,
                &query_string,
                name,
                email,
                session_token,
            )),
            AuthStep::Invalid(msg) => {
                OwnerConsent::InProgress(render_login_page(&solicitation, &query_string, Some(msg)))
            }
        }),
        scopes: Vacant,
        response: Vacant,
    };

    map_oauth_result(endpoint.authorization_flow().execute(req))
}

async fn token_endpoint(
    Extension(oauth): Extension<OAuthServerState>,
    req: OAuthRequest,
) -> Response {
    let is_refresh = req
        .body()
        .and_then(|b| b.unique_value("grant_type"))
        .map(|g| g == "refresh_token")
        .unwrap_or(false);

    let mut guard = oauth.lock().await;
    let OAuthPrimitives {
        registrar,
        authorizer,
        issuer,
        ..
    } = &mut *guard;

    let endpoint = Generic {
        registrar: &*registrar,
        authorizer: &mut *authorizer,
        issuer: &mut *issuer,
        solicitor: Vacant,
        scopes: Vacant,
        response: Vacant,
    };

    let result = if is_refresh {
        endpoint.refresh_flow().execute(req)
    } else {
        endpoint.access_token_flow().execute(req)
    };
    map_oauth_result(result)
}

pub fn oauthHandler() -> Router {
    Router::new()
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", post(token_endpoint))
}
