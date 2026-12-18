//! Envoy's external authorization (`envoy.service.auth.v3.Authorization`,
//! gRPC), for a gateway that asks the PDP about every request it proxies.
//!
//! Envoy's `ext_authz` filter sends a [`CheckRequest`] after sign-in, with the
//! caller's bearer secret in the gRPC metadata (`grpc_service.initial_metadata`).
//! The route decides it in the caller's namespace, as the OPA route does
//! (reference namespace `Gateway`, `policies/gateway`):
//!
//! - the action is the HTTP method, `Gateway::Action::"GET"`;
//! - the resource is `Gateway::Request::"<host><path>"` (no query), whose
//!   parent is `Gateway::Host::"<host>"`, each with `host` (and `path`), so a
//!   grant on the host holds on its every path;
//! - the context is `method`, `host`, `path`, `scheme`, `source_ip`,
//!   `principal_email`, `groups` and `headers`, projected onto the action's
//!   declared context: the schema is the allowlist.
//!
//! The principal is the identity the gateway asserts, resolved as the OPA
//! route resolves its input's principal (Neon Auth, else, when enabled, a bare
//! user):
//!
//! 1. Authelia's `remote-user` (the `external_id`), with `remote-email` and
//!    `remote-groups` (as `context.groups`), which the gateway strips on
//!    ingress and sets after sign-in;
//! 2. else, with [`Config::ext_authz_jwt`](crate::Config::ext_authz_jwt), the
//!    request's `Authorization: Bearer` JWT, verified (Neon Auth): `sub` is the
//!    `external_id`, a verified `email` the email;
//! 3. else nobody: a deny.
//!
//! An allow is `OK`. A deny, and any error, is `PERMISSION_DENIED` with a bare
//! 403 that tells the client nothing; the decision log has the reasons. A
//! missing or unknown caller secret is the gRPC status `UNAUTHENTICATED`,
//! which Envoy turns into a deny too.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use envoy_types::ext_authz::v3::pb::{
    Address, Authorization, AuthorizationServer, CheckRequest, CheckResponse, HttpStatusCode,
    OkHttpResponse,
};
use envoy_types::ext_authz::v3::{CheckResponseExt, DeniedHttpResponseBuilder};
use olai_auth::wire::{AuthorizeRequest, EntityRef};
use olai_auth::{Authorizer, HttpKeySource, JwtVerifier, KeySource};
use serde_json::{Map, Value, json};
use tonic::{Request, Response, Status};

use crate::ExtAuthzJwt;
use crate::http::{self, AppState, Caller};
use crate::loader::LOAD_TIMEOUT;
use crate::opa::{OpaPrincipal, PRINCIPAL_EMAIL};

/// Authelia's trusted identity headers.
pub(crate) const REMOTE_USER: &str = "remote-user";
pub(crate) const REMOTE_EMAIL: &str = "remote-email";
pub(crate) const REMOTE_GROUPS: &str = "remote-groups";

/// The ext_authz service: Envoy's `Authorization` over the PDP's callers,
/// resolver and policies. Serve it with [`AuthorizationServer`]
/// ([`Service::ext_authz`](crate::embed::Service::ext_authz)).
#[derive(Clone)]
pub struct ExtAuthz {
    state: Arc<AppState>,
    jwt: Option<Arc<JwtVerifier>>,
}

impl fmt::Debug for ExtAuthz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtAuthz")
            .field("jwt", &self.jwt.as_ref().map(|jwt| jwt.issuer()))
            .finish_non_exhaustive()
    }
}

impl ExtAuthz {
    pub(crate) fn new(state: Arc<AppState>) -> Self {
        Self { state, jwt: None }
    }

    /// Verify forwarded JWTs with `jwt`.
    pub(crate) fn with_jwt(mut self, jwt: JwtVerifier) -> Self {
        self.jwt = Some(Arc::new(jwt));
        self
    }

    /// The tonic service.
    pub(crate) fn server(&self) -> AuthorizationServer<Self> {
        AuthorizationServer::new(self.clone())
    }
}

/// The verifier of `config`, fetching the issuer's keys from its JWKS URL.
pub(crate) fn verifier(config: &ExtAuthzJwt) -> JwtVerifier {
    verifier_over(config, HttpKeySource::new(config.jwks_url.clone()))
}

/// The verifier of `config` over `keys`.
pub(crate) fn verifier_over(config: &ExtAuthzJwt, keys: impl KeySource) -> JwtVerifier {
    config
        .audiences
        .iter()
        .fold(JwtVerifier::new(config.issuer.clone(), keys), |jwt, aud| {
            jwt.with_audience(aud.clone())
        })
}

#[tonic::async_trait]
impl Authorization for ExtAuthz {
    async fn check(
        &self,
        request: Request<CheckRequest>,
    ) -> Result<Response<CheckResponse>, Status> {
        let metadata = request.metadata().clone().into_headers();
        let Some(caller) = self.state.callers.identify(&metadata) else {
            tracing::warn!(
                target: "olai_pdp::decision",
                package = "ext_authz",
                decision = "deny",
                "refused: missing or unknown service secret"
            );
            return Err(Status::unauthenticated("missing or unknown service secret"));
        };
        let check = request.into_inner();
        let allow = match tokio::time::timeout(LOAD_TIMEOUT, self.decide(caller, &check)).await {
            Ok(allow) => allow,
            Err(_) => {
                refuse(
                    caller,
                    None,
                    &format!("deciding timed out after {LOAD_TIMEOUT:?}"),
                );
                false
            }
        };
        Ok(Response::new(if allow { allowed() } else { denied() }))
    }
}

/// `OK`, with nothing added to the request.
fn allowed() -> CheckResponse {
    let mut response = CheckResponse::with_status(Status::ok(""));
    response.set_http_response(OkHttpResponse::default());
    response
}

/// `PERMISSION_DENIED`, a 403 with no body: nothing about the policies.
fn denied() -> CheckResponse {
    let mut response = CheckResponse::with_status(Status::permission_denied(""));
    let mut http = DeniedHttpResponseBuilder::new();
    http.set_http_status(HttpStatusCode::Forbidden);
    response.set_http_response(http);
    response
}

/// The decision log of a check denied before it was decided.
fn refuse(caller: &Caller, principal: Option<&OpaPrincipal>, error: &str) {
    tracing::info!(
        target: "olai_pdp::decision",
        caller = %caller.service,
        package = "ext_authz",
        principal = ?principal,
        decision = "deny",
        errors = ?[error],
        "decision"
    );
}

/// The parts of the checked HTTP request the route reads.
struct HttpParts {
    method: String,
    host: String,
    path: String,
    scheme: String,
    source_ip: Option<String>,
    /// Lower-case names.
    headers: HashMap<String, String>,
}

impl HttpParts {
    fn of(check: &CheckRequest) -> Result<Self, String> {
        let attributes = check
            .attributes
            .as_ref()
            .ok_or("the check has no attributes")?;
        let http = attributes
            .request
            .as_ref()
            .and_then(|r| r.http.as_ref())
            .ok_or("the check has no HTTP request")?;
        let mut headers: HashMap<String, String> = http
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        // Envoy's `encode_raw_headers` sends `header_map` instead.
        if headers.is_empty()
            && let Some(map) = &http.header_map
        {
            for header in &map.headers {
                let value = if header.raw_value.is_empty() {
                    header.value.clone()
                } else {
                    String::from_utf8_lossy(&header.raw_value).into_owned()
                };
                headers
                    .entry(header.key.to_ascii_lowercase())
                    .and_modify(|v| {
                        v.push(',');
                        v.push_str(&value);
                    })
                    .or_insert(value);
            }
        }
        let host = non_empty(&http.host)
            .or_else(|| headers.get(":authority").map(String::as_str))
            .ok_or("the request has no host")?
            .to_ascii_lowercase();
        let path = non_empty(&http.path)
            .or_else(|| headers.get(":path").map(String::as_str))
            .ok_or("the request has no path")?;
        let path = path
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_string();
        let method = non_empty(&http.method)
            .or_else(|| headers.get(":method").map(String::as_str))
            .ok_or("the request has no method")?
            .to_ascii_uppercase();
        let source_ip = attributes
            .source
            .as_ref()
            .and_then(|peer| peer.address.as_ref())
            .and_then(|address| match &address.address {
                Some(Address::SocketAddress(socket)) => non_empty(&socket.address),
                _ => None,
            })
            .map(String::from);
        Ok(Self {
            method,
            host,
            path,
            scheme: http.scheme.clone(),
            source_ip,
            headers,
        })
    }
}

fn non_empty(value: &str) -> Option<&str> {
    Some(value.trim()).filter(|v| !v.is_empty())
}

/// The identity the gateway asserts.
struct Identity {
    principal: OpaPrincipal,
    groups: Vec<String>,
}

impl ExtAuthz {
    /// Authelia's headers, else a verified JWT, else nobody.
    async fn identity(&self, headers: &HashMap<String, String>) -> Result<Identity, String> {
        let header = |name: &str| headers.get(name).and_then(|v| non_empty(v));
        if let Some(user) = header(REMOTE_USER) {
            // Authelia sends every address of the user, comma-separated.
            let email = header(REMOTE_EMAIL)
                .and_then(|emails| emails.split(',').map(str::trim).find(|e| !e.is_empty()))
                .map(String::from);
            let groups = header(REMOTE_GROUPS)
                .into_iter()
                .flat_map(|groups| groups.split(','))
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(String::from)
                .collect();
            return Ok(Identity {
                principal: OpaPrincipal {
                    id: None,
                    email,
                    external_id: Some(user.to_string()),
                },
                groups,
            });
        }
        let bearer = header("authorization").and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            scheme
                .eq_ignore_ascii_case("bearer")
                .then(|| token.trim())
                .filter(|token| !token.is_empty())
        });
        match (bearer, &self.jwt) {
            (Some(token), Some(jwt)) => {
                let claims = jwt
                    .verify(token)
                    .await
                    .map_err(|e| format!("the forwarded JWT: {e}"))?;
                Ok(Identity {
                    principal: OpaPrincipal {
                        id: None,
                        email: claims.email.filter(|_| claims.email_verified),
                        external_id: Some(claims.sub),
                    },
                    groups: Vec::new(),
                })
            }
            (Some(_), None) => Err(
                "no identity: a JWT was forwarded, but none is verified (PDP_EXT_AUTHZ_JWT_ISSUER)"
                    .into(),
            ),
            (None, _) => Err(format!("no identity: neither {REMOTE_USER} nor a JWT")),
        }
    }

    /// Whether the check is allowed. Any error is a deny.
    async fn decide(&self, caller: &Caller, check: &CheckRequest) -> bool {
        let parts = match HttpParts::of(check) {
            Ok(parts) => parts,
            Err(error) => {
                refuse(caller, None, &error);
                return false;
            }
        };
        let identity = match self.identity(&parts.headers).await {
            Ok(identity) => identity,
            Err(error) => {
                refuse(caller, None, &error);
                return false;
            }
        };
        let resolved = match http::resolve_principal(&self.state, &identity.principal).await {
            Ok(resolved) => resolved,
            Err(error) => {
                refuse(caller, Some(&identity.principal), &error);
                return false;
            }
        };
        let request = to_authorize(
            &caller.namespace,
            &caller.action_type,
            &parts,
            &identity,
            resolved.principal.clone(),
            &self.state,
        );
        let response = resolved.authorizer.authorize(&request).await;
        http::log_decision(
            caller,
            &request,
            &response,
            Some("ext_authz"),
            resolved.unresolved,
        );
        response.is_allowed()
    }
}

/// The Cedar request of the checked HTTP request in `namespace`.
fn to_authorize(
    namespace: &str,
    action_type: &str,
    parts: &HttpParts,
    identity: &Identity,
    principal: EntityRef,
    state: &AppState,
) -> AuthorizeRequest {
    let action = EntityRef::new(action_type, parts.method.clone());
    let host = EntityRef::new(format!("{namespace}::Host"), parts.host.clone());
    let resource = EntityRef::new(
        format!("{namespace}::Request"),
        format!("{}{}", parts.host, parts.path),
    );
    let mut context = Map::new();
    context.insert("method".into(), parts.method.clone().into());
    context.insert("host".into(), parts.host.clone().into());
    context.insert("path".into(), parts.path.clone().into());
    if let Some(scheme) = non_empty(&parts.scheme) {
        context.insert("scheme".into(), scheme.into());
    }
    if let Some(ip) = &parts.source_ip {
        context.insert("source_ip".into(), ip.clone().into());
    }
    if let Some(email) = identity.principal.email() {
        context.insert(PRINCIPAL_EMAIL.into(), email.into());
    }
    context.insert("groups".into(), json!(identity.groups));
    // Every header; the projection keeps only those the schema declares.
    let headers: Map<String, Value> = parts
        .headers
        .iter()
        .filter(|(name, _)| !name.starts_with(':'))
        .map(|(name, value)| (name.clone(), value.clone().into()))
        .collect();
    context.insert("headers".into(), Value::Object(headers));
    let context = state.contexts.project(&action, &context);
    let entities = vec![
        json!({
            "uid": resource,
            "attrs": { "host": parts.host, "path": parts.path },
            "parents": [host],
        }),
        json!({ "uid": host, "attrs": { "host": parts.host }, "parents": [] }),
    ];
    AuthorizeRequest::new(principal, action, resource)
        .with_context(context)
        .with_entities(entities)
}
