//! The ext_authz route over gRPC: a tonic client sends `CheckRequest`s shaped
//! as Envoy's `ext_authz` filter sends them (Authelia's identity headers, a
//! forwarded Neon Auth JWT) to the service on a local port, decided over the
//! reference `Gateway` policies, an in-memory grants store and fake users.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use envoy_types::pb::envoy::config::core::v3::{Address, SocketAddress, address};
use envoy_types::pb::envoy::service::auth::v3::attribute_context::{
    HttpRequest, Peer, Request as AttributeRequest,
};
use envoy_types::pb::envoy::service::auth::v3::authorization_client::AuthorizationClient;
use envoy_types::pb::envoy::service::auth::v3::check_response::HttpResponse;
use envoy_types::pb::envoy::service::auth::v3::{AttributeContext, CheckRequest, CheckResponse};
use olai_auth::{
    EntityLoader, GrantsEntityLoader, MemoryGrantStore, PushKeySource, Subject, SubjectTypes,
};
use serde_json::{Value, json};
use tonic::Code;
use tonic::transport::Channel;

use crate::embed::{self, Service};
use crate::ext_authz::verifier_over;
use crate::http::Callers;
use crate::loader::{GROUP, PrincipalResolver, SERVICE_ACCOUNT, USER};
use crate::opa_tests::{ALICE, BareUsers, FakeResolver, FakeUsers, NobodyResolver, grant};
use crate::policy::PolicySet;
use crate::{Caller, ExtAuthzJwt};

const GATEWAY_TOKEN: &str = "gateway-secret";
const OTHER_TOKEN: &str = "other-secret";
const HOST: &str = "uc.local";
const ISSUER: &str = "https://ep-example.neonauth.example.com/neondb/auth";
const AUDIENCE: &str = "https://uc.local";
const KID: &str = "k1";

/// The test deployment's policies over the reference ones: a path prefix only
/// a group the gateway asserts may use, and a tenant header.
const DEPLOYMENT_POLICIES: &str = r#"
@id("admin-api")
forbid (principal, action, resource)
when { resource has path && resource.path like "/admin/*" }
unless { context has groups && context.groups.contains("admins") };

@id("other-tenant")
forbid (principal, action, resource)
when {
  context has headers && context.headers has "x-tenant" &&
  context.headers["x-tenant"] != "acme"
};
"#;

fn gateway(kind: &str, id: &str) -> olai_auth::EntityRef {
    olai_auth::EntityRef::new(format!("Gateway::{kind}"), id)
}

/// Grants of `user`: `GET` on the host, `POST` on one path only.
async fn store(user: &str) -> MemoryGrantStore {
    let store = MemoryGrantStore::new();
    grant(&store, Subject::user(user), "GET", gateway("Host", HOST)).await;
    grant(
        &store,
        Subject::user(user),
        "POST",
        gateway("Request", "uc.local/api/2.1/unity-catalog/catalogs"),
    )
    .await;
    store
}

fn policy_set() -> PolicySet {
    PolicySet::from_sources(&[
        (
            "builtin:Lakehouse.cedarschema".into(),
            crate::policy::BUILTIN[0].1.into(),
        ),
        (
            "builtin:baseline.cedar".into(),
            crate::policy::BUILTIN[1].1.into(),
        ),
        (
            "Gateway.cedarschema".into(),
            include_str!("../policies/gateway/Gateway.cedarschema").into(),
        ),
        (
            "gateway.cedar".into(),
            include_str!("../policies/gateway/gateway.cedar").into(),
        ),
        ("deployment.cedar".into(), DEPLOYMENT_POLICIES.into()),
    ])
    .unwrap()
}

/// `GATEWAY` asks about `Gateway`; `OTHER` holds a secret for another
/// namespace.
fn callers() -> Callers {
    Callers::new(
        &[
            Caller::new("GATEWAY", "Gateway"),
            Caller::new("OTHER", "Other"),
        ],
        None,
        "AUTHZ_TOKEN_",
        Vec::new(),
        |key| match key {
            "AUTHZ_TOKEN_GATEWAY" => Some(GATEWAY_TOKEN.into()),
            "AUTHZ_TOKEN_OTHER" => Some(OTHER_TOKEN.into()),
            _ => None,
        },
    )
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// The JWKS of the issuer: key `KID`, seed 7.
fn keys() -> PushKeySource {
    let jwks = json!({ "keys": [{
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": KID,
        "x": URL_SAFE_NO_PAD.encode(signing_key(7).verifying_key().as_bytes()),
    }]});
    let keys = PushKeySource::new();
    keys.set_jwks(jwks.to_string().as_bytes()).unwrap();
    keys
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A Neon Auth access token with `claims` over the defaults, signed with `seed`.
fn jwt(claims: Value, seed: u8) -> String {
    let mut all = json!({
        "iss": ISSUER, "aud": AUDIENCE, "sub": ALICE,
        "email": "alice@example.com", "email_verified": true,
        "iat": now(), "exp": now() + 600,
    });
    for (k, v) in claims.as_object().unwrap() {
        all[k] = v.clone();
    }
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": KID });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(all.to_string())
    );
    let signature = signing_key(seed).sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn jwt_config() -> ExtAuthzJwt {
    ExtAuthzJwt {
        issuer: ISSUER.into(),
        jwks_url: "unused".into(),
        audiences: vec![AUDIENCE.into()],
    }
}

/// The service over Neon Auth users, verifying JWTs when `verify`.
async fn service(verify: bool) -> Service {
    let set = policy_set();
    let loader = GrantsEntityLoader::new(
        store(ALICE).await,
        SubjectTypes::new(USER, SERVICE_ACCOUNT, GROUP),
    )
    .with_principal_attrs(FakeUsers);
    let actions = set.actions().unwrap();
    let service = embed::service(&set, loader, None, FakeResolver, callers(), actions).unwrap();
    if verify {
        service.with_jwt(verifier_over(&jwt_config(), keys()))
    } else {
        service
    }
}

/// A service whose resolver finds nobody (no Neon Auth), with unresolved
/// principals on or off; grants keyed to the Authelia user `dave`.
async fn unresolved_service(resolver: impl PrincipalResolver, unresolved: bool) -> Service {
    let set = policy_set();
    let types = || SubjectTypes::new(USER, SERVICE_ACCOUNT, GROUP);
    let loader = GrantsEntityLoader::new(store("dave").await, types());
    let bare: Option<Box<dyn EntityLoader>> = if unresolved {
        Some(Box::new(
            GrantsEntityLoader::new(store("dave").await, types()).with_principal_attrs(BareUsers),
        ))
    } else {
        None
    };
    let actions = set.actions().unwrap();
    embed::service(&set, loader, bare, resolver, callers(), actions).unwrap()
}

/// A client of `service`'s ext_authz, served with tonic on a local port.
async fn client(service: &Service) -> AuthorizationClient<Channel> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tonic::transport::Server::builder()
        .add_service(service.ext_authz())
        .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener));
    tokio::spawn(server);
    AuthorizationClient::connect(format!("http://{addr}"))
        .await
        .unwrap()
}

/// A check of `method` `path` on `uc.local` with `headers`, as Envoy sends it
/// (the pseudo-headers, `x-forwarded-proto`, `x-request-id`, …).
fn check(method: &str, path: &str, headers: &[(&str, &str)]) -> CheckRequest {
    let mut all: HashMap<String, String> = [
        (":authority", HOST),
        (":method", method),
        (":path", path),
        (":scheme", "https"),
        ("x-forwarded-proto", "https"),
        ("x-request-id", "5a3b1c0e-8f2d-4e6a-9b7c-1d2e3f4a5b6c"),
        ("user-agent", "curl/8.7.1"),
        ("accept", "*/*"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    for (k, v) in headers {
        all.insert(k.to_string(), v.to_string());
    }
    CheckRequest {
        attributes: Some(AttributeContext {
            source: Some(Peer {
                address: Some(Address {
                    address: Some(address::Address::SocketAddress(SocketAddress {
                        address: "10.1.2.3".into(),
                        ..SocketAddress::default()
                    })),
                }),
                ..Peer::default()
            }),
            request: Some(AttributeRequest {
                http: Some(HttpRequest {
                    id: "1234".into(),
                    method: method.into(),
                    headers: all,
                    path: path.into(),
                    host: HOST.into(),
                    scheme: "https".into(),
                    protocol: "HTTP/1.1".into(),
                    ..HttpRequest::default()
                }),
                ..AttributeRequest::default()
            }),
            ..AttributeContext::default()
        }),
    }
}

/// Alice, signed in through Authelia.
const AUTHELIA_ALICE: &[(&str, &str)] = &[
    ("remote-user", "alice"),
    ("remote-email", "Alice@Example.com"),
    ("remote-name", "Alice"),
    ("remote-groups", "devs"),
];

/// Send `check` with the caller secret `bearer`: the response, or the gRPC
/// status.
async fn send(
    client: &mut AuthorizationClient<Channel>,
    bearer: Option<&str>,
    check: CheckRequest,
) -> Result<CheckResponse, tonic::Status> {
    let mut request = tonic::Request::new(check);
    if let Some(token) = bearer {
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
    }
    client.check(request).await.map(tonic::Response::into_inner)
}

/// Whether the gateway may let the request through, checking the response
/// has exactly the shape Envoy reads, and leaks nothing on a deny.
async fn allowed(client: &mut AuthorizationClient<Channel>, check: CheckRequest) -> bool {
    let response = send(client, Some(GATEWAY_TOKEN), check).await.unwrap();
    let code = response.status.as_ref().unwrap().code;
    match response.http_response {
        Some(HttpResponse::OkResponse(ok)) => {
            assert_eq!(code, Code::Ok as i32);
            assert!(ok.headers.is_empty());
            true
        }
        Some(HttpResponse::DeniedResponse(denied)) => {
            assert_eq!(code, Code::PermissionDenied as i32);
            assert_eq!(denied.status.unwrap().code, 403);
            assert!(denied.body.is_empty(), "{}", denied.body);
            assert!(denied.headers.is_empty());
            assert!(response.status.unwrap().message.is_empty());
            false
        }
        other => panic!("not an ok or denied response: {other:?}"),
    }
}

const CATALOGS: &str = "/api/2.1/unity-catalog/catalogs";

#[tokio::test]
async fn authelia_headers_decide_by_grant() {
    let mut client = client(&service(false).await).await;
    // GET is granted on the host: every path, any query.
    assert!(allowed(&mut client, check("GET", CATALOGS, AUTHELIA_ALICE)).await);
    assert!(
        allowed(
            &mut client,
            check(
                "GET",
                "/api/2.1/unity-catalog/tables?catalog_name=a",
                AUTHELIA_ALICE
            )
        )
        .await
    );
    // POST only on the catalogs path.
    assert!(allowed(&mut client, check("POST", CATALOGS, AUTHELIA_ALICE)).await);
    let other = "/api/2.1/unity-catalog/schemas";
    assert!(!allowed(&mut client, check("POST", other, AUTHELIA_ALICE)).await);
    // Nothing grants DELETE.
    assert!(!allowed(&mut client, check("DELETE", CATALOGS, AUTHELIA_ALICE)).await);
    // An unknown or unverified user resolves to nobody.
    let mallory = &[
        ("remote-user", "mallory"),
        ("remote-email", "mallory@example.com"),
    ];
    assert!(!allowed(&mut client, check("GET", CATALOGS, mallory)).await);
    // A banned user is denied, whatever she holds.
    let carol = &[
        ("remote-user", "carol"),
        ("remote-email", "carol@example.com"),
    ];
    assert!(!allowed(&mut client, check("GET", CATALOGS, carol)).await);
    // `remote-user` naming a Neon Auth user id wins over the email.
    let by_id = &[
        ("remote-user", ALICE),
        ("remote-email", "nobody@example.com"),
    ];
    assert!(allowed(&mut client, check("GET", CATALOGS, by_id)).await);
}

#[tokio::test]
async fn asserted_groups_and_headers_reach_the_context() {
    let mut client = client(&service(false).await).await;
    assert!(!allowed(&mut client, check("GET", "/admin/users", AUTHELIA_ALICE)).await);
    let admin = &[
        ("remote-user", "alice"),
        ("remote-email", "alice@example.com"),
        ("remote-groups", "devs,admins"),
    ];
    assert!(allowed(&mut client, check("GET", "/admin/users", admin)).await);
    for (tenant, expected) in [("acme", true), ("globex", false)] {
        let mut headers = AUTHELIA_ALICE.to_vec();
        headers.push(("x-tenant", tenant));
        assert_eq!(
            allowed(&mut client, check("GET", CATALOGS, &headers)).await,
            expected,
            "{tenant}"
        );
    }
}

#[tokio::test]
async fn a_verified_neon_auth_jwt_is_the_principal() {
    let mut client = client(&service(true).await).await;
    let bearer = |token: String| format!("Bearer {token}");
    let with = |token: String| check("GET", CATALOGS, &[("authorization", &bearer(token))]);
    // `sub` is alice's Neon Auth id.
    assert!(allowed(&mut client, with(jwt(json!({}), 7))).await);
    // An unknown `sub` falls back to a verified email, not an unverified one.
    let unknown = json!({ "sub": "00000000-0000-4000-8000-000000000000" });
    assert!(allowed(&mut client, with(jwt(unknown.clone(), 7))).await);
    let mut unverified = unknown;
    unverified["email_verified"] = json!(false);
    assert!(!allowed(&mut client, with(jwt(unverified, 7))).await);
    // Not the issuer's key, expired, another audience, another issuer.
    assert!(!allowed(&mut client, with(jwt(json!({}), 8))).await);
    let expired = json!({ "exp": now() - 3600, "iat": now() - 7200 });
    assert!(!allowed(&mut client, with(jwt(expired, 7))).await);
    assert!(!allowed(&mut client, with(jwt(json!({ "aud": "https://other" }), 7))).await);
    assert!(!allowed(&mut client, with(jwt(json!({ "iss": "https://evil" }), 7))).await);
    assert!(!allowed(&mut client, with("not.a.jwt".into())).await);
}

#[tokio::test]
async fn a_jwt_counts_only_when_verified() {
    // No issuer configured: the token is never decoded.
    let mut client = client(&service(false).await).await;
    let header = format!("Bearer {}", jwt(json!({}), 7));
    assert!(
        !allowed(
            &mut client,
            check("GET", CATALOGS, &[("authorization", &header)])
        )
        .await
    );
}

#[tokio::test]
async fn authelia_headers_win_over_a_jwt() {
    let mut client = client(&service(true).await).await;
    // The forwarded JWT is alice's, but the gateway asserts mallory.
    let header = format!("Bearer {}", jwt(json!({}), 7));
    let headers = &[
        ("remote-user", "mallory"),
        ("remote-email", "mallory@example.com"),
        ("authorization", header.as_str()),
    ];
    assert!(!allowed(&mut client, check("GET", CATALOGS, headers)).await);
}

#[tokio::test]
async fn what_does_not_map_is_a_deny() {
    let mut client = client(&service(false).await).await;
    // No identity at all.
    assert!(!allowed(&mut client, check("GET", CATALOGS, &[])).await);
    // A method the schema doesn't declare.
    assert!(!allowed(&mut client, check("PROPFIND", CATALOGS, AUTHELIA_ALICE)).await);
    // No HTTP request, no host.
    assert!(!allowed(&mut client, CheckRequest::default()).await);
    let mut hostless = check("GET", CATALOGS, AUTHELIA_ALICE);
    let http = hostless
        .attributes
        .as_mut()
        .and_then(|a| a.request.as_mut())
        .and_then(|r| r.http.as_mut())
        .unwrap();
    http.host.clear();
    http.headers.remove(":authority");
    assert!(!allowed(&mut client, hostless).await);
    // A source address that isn't an IP is a Cedar error: a deny.
    let mut bad_ip = check("GET", CATALOGS, AUTHELIA_ALICE);
    bad_ip.attributes.as_mut().unwrap().source = Some(Peer {
        address: Some(Address {
            address: Some(address::Address::SocketAddress(SocketAddress {
                address: "not-an-ip".into(),
                ..SocketAddress::default()
            })),
        }),
        ..Peer::default()
    });
    assert!(!allowed(&mut client, bad_ip).await);
}

#[tokio::test]
async fn authenticates_the_gateway() {
    let mut client = client(&service(false).await).await;
    for bearer in [None, Some("wrong"), Some("")] {
        let status = send(&mut client, bearer, check("GET", CATALOGS, AUTHELIA_ALICE))
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::Unauthenticated, "{bearer:?}");
    }
    // Another caller is decided in its own namespace, which has no such action.
    let response = send(
        &mut client,
        Some(OTHER_TOKEN),
        check("GET", CATALOGS, AUTHELIA_ALICE),
    )
    .await
    .unwrap();
    assert_eq!(response.status.unwrap().code, Code::PermissionDenied as i32);
}

#[tokio::test]
async fn unresolved_principals_decide_by_policy_when_enabled() {
    let dave = &[
        ("remote-user", "dave"),
        ("remote-email", "dave@example.com"),
    ];
    let mut on = client(&unresolved_service(NobodyResolver, true).await).await;
    assert!(allowed(&mut on, check("GET", CATALOGS, dave)).await);
    assert!(!allowed(&mut on, check("DELETE", CATALOGS, dave)).await);
    // The bare user is `remote-user`, not the email.
    let by_email = &[("remote-email", "dave@example.com"), ("remote-user", "d")];
    assert!(!allowed(&mut on, check("GET", CATALOGS, by_email)).await);
    let mut off = client(&unresolved_service(NobodyResolver, false).await).await;
    assert!(!allowed(&mut off, check("GET", CATALOGS, dave)).await);
}

#[tokio::test]
async fn reads_envoys_raw_header_map() {
    use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
    let mut client = client(&service(false).await).await;
    let mut raw = check("GET", CATALOGS, AUTHELIA_ALICE);
    let http = raw
        .attributes
        .as_mut()
        .and_then(|a| a.request.as_mut())
        .and_then(|r| r.http.as_mut())
        .unwrap();
    let headers = std::mem::take(&mut http.headers);
    http.header_map = Some(HeaderMap {
        headers: headers
            .into_iter()
            .map(|(key, value)| HeaderValue {
                key,
                raw_value: value.into_bytes(),
                ..HeaderValue::default()
            })
            .collect(),
    });
    assert!(allowed(&mut client, raw).await);
}

#[test]
fn the_reference_policies_check() {
    let dir = |name: &str| format!("{}/policies/{name}", env!("CARGO_MANIFEST_DIR")).into();
    let config = crate::Config {
        policy_dirs: vec![dir("gateway")],
        ..crate::Config::default()
    };
    let actions = embed::check(&config).unwrap();
    assert_eq!(actions.len(), 7);
    assert!(actions.iter().all(|a| a.entity_type == "Gateway::Action"));
    // Both reference namespaces together, as a stack with UC and a gateway runs.
    let config = crate::Config {
        policy_dirs: vec![dir("gateway"), dir("unitycatalog-opa")],
        ..crate::Config::default()
    };
    assert_eq!(embed::check(&config).unwrap().len(), 7 + 26);
}
