//! The PDP against a real Postgres: `pdp migrate`'s schema, entities from
//! `authz.*` and a stand-in for Neon Auth's `neon_auth."user"`.
//!
//! `PDP_TEST_DATABASE_URL` points at a server the tests may create databases
//! on; each test gets its own. Unset, those tests skip.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, header};
use http_body_util::BodyExt;
use olai_pdp::embed::{self, Service};
use olai_pdp::{Caller, Config, UnresolvedPrincipals};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "svc-secret";

const ADMIN: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const GRANTEE: &str = "aaaaaaaa-0000-0000-0000-000000000002";
const MEMBER: &str = "aaaaaaaa-0000-0000-0000-000000000003";
const UNVERIFIED: &str = "aaaaaaaa-0000-0000-0000-000000000004";
const STRANGER: &str = "aaaaaaaa-0000-0000-0000-000000000099";
const ROBOT: &str = "bbbbbbbb-0000-0000-0000-000000000001";
const DISABLED_ROBOT: &str = "bbbbbbbb-0000-0000-0000-000000000002";

const SCHEMA: &str = r#"
namespace Svc {
  entity Table {
    privileges?: Set<String>,
    inherited_privileges?: Set<String>,
  };
  action select appliesTo {
    principal: [Lakehouse::User, Lakehouse::ServiceAccount],
    resource: [Table],
  };
}
"#;

const POLICIES: &str = r#"
@id("admin")
permit (principal is Lakehouse::User, action, resource)
when { principal.neon_role == "admin" };

@id("select")
permit (principal, action == Svc::Action::"select", resource)
when { resource has privileges && resource.privileges.contains("SELECT") };
"#;

const FIXTURES: &str = r#"
CREATE SCHEMA neon_auth;
CREATE TABLE neon_auth."user" (
    id              uuid PRIMARY KEY,
    email           text,
    "emailVerified" bool,
    role            text,
    banned          bool,
    "banExpires"    timestamptz
);
INSERT INTO neon_auth."user" (id, email, "emailVerified", role, banned) VALUES
    ('aaaaaaaa-0000-0000-0000-000000000001', 'admin@example.com', true, 'admin', false),
    ('aaaaaaaa-0000-0000-0000-000000000002', 'Alice@Example.com', true, NULL, false),
    ('aaaaaaaa-0000-0000-0000-000000000003', 'member@example.com', true, 'user', false),
    ('aaaaaaaa-0000-0000-0000-000000000004', 'bob@example.com', false, 'user', false);
INSERT INTO authz.service_accounts (id, name, disabled_at) VALUES
    ('bbbbbbbb-0000-0000-0000-000000000001', 'robot', NULL),
    ('bbbbbbbb-0000-0000-0000-000000000002', 'disabled-robot', now());
INSERT INTO authz.groups (id, name) VALUES
    ('cccccccc-0000-0000-0000-000000000001', 'analysts');
INSERT INTO authz.memberships (group_id, principal_type, principal_id) VALUES
    ('cccccccc-0000-0000-0000-000000000001', 'user', 'aaaaaaaa-0000-0000-0000-000000000003');
INSERT INTO authz.grants (subject_type, subject_id, privilege, object_type, object_id) VALUES
    ('user', 'aaaaaaaa-0000-0000-0000-000000000002', 'SELECT', 'Svc::Table', 't'),
    ('group', 'cccccccc-0000-0000-0000-000000000001', 'SELECT', 'Svc::Table', 't'),
    ('service_account', 'bbbbbbbb-0000-0000-0000-000000000001', 'SELECT', 'Svc::Table', 't'),
    ('service_account', 'bbbbbbbb-0000-0000-0000-000000000002', 'SELECT', 'Svc::Table', 't'),
    ('user', 'aaaaaaaa-0000-0000-0000-000000000002', 'SELECT', 'UnityCatalogOpa::Catalog', 'analytics'),
    ('user', 'aaaaaaaa-0000-0000-0000-000000000004', 'SELECT', 'UnityCatalogOpa::Catalog', 'analytics');
"#;

/// A fresh database on the test server, migrated and seeded.
async fn fresh_db() -> Option<(String, PgPool)> {
    let Ok(base) = std::env::var("PDP_TEST_DATABASE_URL") else {
        eprintln!("PDP_TEST_DATABASE_URL is not set; skipping");
        return None;
    };
    let server = PgPoolOptions::new().connect(&base).await.unwrap();
    let name = format!("pdp_test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&server)
        .await
        .unwrap();
    server.close().await;
    let url = format!("{}/{name}", base.rsplit_once('/').unwrap().0);
    embed::migrate(&url).await.unwrap();
    embed::migrate(&url)
        .await
        .expect("migrating again is a no-op");
    let pool = PgPoolOptions::new().connect(&url).await.unwrap();
    sqlx::raw_sql(FIXTURES).execute(&pool).await.unwrap();
    Some((url, pool))
}

/// A directory with the `Svc` schema and policies, removed on drop.
struct PolicyDir(PathBuf);

impl PolicyDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("olai-pdp-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("svc.cedarschema"), SCHEMA).unwrap();
        std::fs::write(dir.join("svc.cedar"), POLICIES).unwrap();
        Self(dir)
    }
}

impl Drop for PolicyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn start(url: &str, dir: &PolicyDir, neon_auth: bool) -> Service {
    let config = Config {
        database_url: Some(url.into()),
        policy_dirs: vec![dir.0.clone()],
        callers: vec![Caller::new("SVC", "Svc")],
        entity_ttl: Duration::ZERO,
        neon_auth,
        ..Config::default()
    };
    embed::start_with_secrets(&config, Vec::new(), |key| {
        (key == "AUTHZ_TOKEN_SVC").then(|| TOKEN.to_string())
    })
    .await
    .unwrap()
}

async fn decide(service: &Service, principal_type: &str, principal: &str) -> Value {
    let body = json!({
        "principal": { "type": principal_type, "id": principal },
        "action": { "type": "Svc::Action", "id": "select" },
        "resource": { "type": "Svc::Table", "id": "t" },
    });
    let request = Request::post("/v1/authorize")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = service.router().oneshot(request).await.unwrap();
    assert!(response.status().is_success());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn user(service: &Service, id: &str) -> Value {
    decide(service, "Lakehouse::User", id).await
}

#[tokio::test]
async fn decides_over_the_databases_entities() {
    let Some((url, pool)) = fresh_db().await else {
        return;
    };
    let dir = PolicyDir::new();
    let service = start(&url, &dir, true).await;

    let admin = user(&service, ADMIN).await;
    assert_eq!(admin["decision"], "allow", "{admin}");
    assert_eq!(admin["policies"], json!(["admin"]));
    for id in [GRANTEE, MEMBER] {
        let body = user(&service, id).await;
        assert_eq!(body["decision"], "allow", "{id}: {body}");
        assert_eq!(body["policies"], json!(["select"]));
    }
    let stranger = user(&service, STRANGER).await;
    assert_eq!(stranger["decision"], "deny");
    assert!(
        stranger["errors"].to_string().contains("no Neon Auth user"),
        "{stranger}"
    );

    let robot = decide(&service, "Lakehouse::ServiceAccount", ROBOT).await;
    assert_eq!(robot["decision"], "allow", "{robot}");
    let disabled = decide(&service, "Lakehouse::ServiceAccount", DISABLED_ROBOT).await;
    assert_eq!(disabled["decision"], "deny");
    assert_eq!(disabled["policies"], json!(["disabled"]));

    // A ban counts from the next request: the principal is never cached.
    sqlx::query(r#"UPDATE neon_auth."user" SET banned = true WHERE id = $1::uuid"#)
        .bind(ADMIN)
        .execute(&pool)
        .await
        .unwrap();
    let banned = user(&service, ADMIN).await;
    assert_eq!(banned["decision"], "deny");
    assert_eq!(banned["policies"], json!(["banned"]));
    // An expired ban doesn't.
    sqlx::query(
        r#"UPDATE neon_auth."user" SET "banExpires" = now() - interval '1 minute' WHERE id = $1::uuid"#,
    )
    .bind(ADMIN)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(user(&service, ADMIN).await["decision"], "allow");
    pool.close().await;
}

#[tokio::test]
async fn without_neon_auth_a_user_is_denied() {
    let Some((url, pool)) = fresh_db().await else {
        return;
    };
    pool.close().await;
    let dir = PolicyDir::new();
    let service = start(&url, &dir, false).await;
    let admin = user(&service, ADMIN).await;
    assert_eq!(admin["decision"], "deny");
    assert!(
        admin["errors"].to_string().contains("no user source"),
        "{admin}"
    );
    let robot = decide(&service, "Lakehouse::ServiceAccount", ROBOT).await;
    assert_eq!(robot["decision"], "allow", "{robot}");
}

/// Needs no server: nothing listens on the port.
#[tokio::test]
async fn an_unreachable_database_is_a_quick_deny() {
    let dir = PolicyDir::new();
    let service = start("postgres://127.0.0.1:1/pdp", &dir, true).await;
    let started = Instant::now();
    let body = user(&service, ADMIN).await;
    assert_eq!(body["decision"], "deny");
    assert!(
        body["errors"].to_string().contains("loading entities"),
        "{body}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// UC Java's recorded `SELECT` on `analytics.reports.orders` over the trusted
/// listener's OPA route, with the reference policies: alice (`Alice@Example.com`, a SELECT on
/// the catalog) is resolved by her verified email; bob, holding the same grant
/// with an unverified email, resolves to nobody.
#[tokio::test]
async fn the_opa_route_over_the_database() {
    let Some((url, pool)) = fresh_db().await else {
        return;
    };
    let config = Config {
        database_url: Some(url.clone()),
        policy_dirs: vec![concat!(env!("CARGO_MANIFEST_DIR"), "/policies/unitycatalog-opa").into()],
        callers: vec![Caller::new("UCJAVA", "UnityCatalogOpa")],
        trusted_caller: Some("UCJAVA".into()),
        entity_ttl: Duration::ZERO,
        neon_auth: true,
        ..Config::default()
    };
    let service = embed::start_with_secrets(&config, Vec::new(), |_| None)
        .await
        .unwrap();
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/opa/uc-java/select-table.json")).unwrap();
    let allow = |email: &'static str, external_id: Option<&'static str>| {
        let mut body = fixture.clone();
        body["input"]["principal"] =
            json!({ "id": "uc-id", "email": email, "external_id": external_id });
        let request = Request::post("/v1/data/uc/authz")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let router = service.trusted_router().unwrap();
        async move {
            let response = router.oneshot(request).await.unwrap();
            assert!(response.status().is_success());
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let answer: Value = serde_json::from_slice(&bytes).unwrap();
            answer["result"]["allow"].as_bool().unwrap()
        }
    };
    assert!(allow("alice@example.com", None).await, "a verified email");
    assert!(
        allow("alice@example.com", Some("subject-123")).await,
        "an unknown external_id"
    );
    assert!(
        allow("nobody@example.com", Some(GRANTEE)).await,
        "the external_id first"
    );
    assert!(!allow("bob@example.com", None).await, "an unverified email");
    assert!(
        allow("bob@example.com", Some(UNVERIFIED)).await,
        "an external_id needs no verified email"
    );
    assert!(!allow("member@example.com", None).await, "no grant");
    pool.close().await;
}

/// UC Java in a stack without Neon Auth (`PDP_NEON_AUTH` off), with
/// `PDP_UNRESOLVED_PRINCIPALS=user`: its recorded inputs decide by policy, the
/// principals bare users keyed by their `external_id` or email, with groups
/// and grants from `authz` by that id; UC's built-in `admin` by an operator's
/// always-allow.
#[tokio::test]
async fn unresolved_principals_over_the_database() {
    let Some((url, pool)) = fresh_db().await else {
        return;
    };
    sqlx::raw_sql(
        r#"
        INSERT INTO authz.groups (id, name) VALUES
            ('cccccccc-0000-0000-0000-000000000002', 'readers');
        INSERT INTO authz.memberships (group_id, principal_type, principal_id) VALUES
            ('cccccccc-0000-0000-0000-000000000002', 'user', 'bob@example.com');
        INSERT INTO authz.grants (subject_type, subject_id, privilege, object_type, object_id) VALUES
            ('user', 'subject-123', 'USE_CATALOG', 'UnityCatalogOpa::Catalog', 'analytics'),
            ('group', 'cccccccc-0000-0000-0000-000000000002', 'SELECT', 'UnityCatalogOpa::Catalog', 'analytics');
        "#,
    )
    .execute(&pool)
    .await
    .unwrap();
    // Only the operator's always-allow, next to the reference policies.
    let dir = PolicyDir(std::env::temp_dir().join(format!("olai-pdp-{}", Uuid::new_v4().simple())));
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::write(
        dir.0.join("admin.cedar"),
        r#"@id("uc-admin") permit (principal == Lakehouse::User::"admin", action, resource);"#,
    )
    .unwrap();
    let mut config = Config {
        database_url: Some(url.clone()),
        policy_dirs: vec![
            concat!(env!("CARGO_MANIFEST_DIR"), "/policies/unitycatalog-opa").into(),
            dir.0.clone(),
        ],
        callers: vec![Caller::new("UCJAVA", "UnityCatalogOpa")],
        trusted_caller: Some("UCJAVA".into()),
        entity_ttl: Duration::ZERO,
        neon_auth: false,
        unresolved_principals: UnresolvedPrincipals::User,
        ..Config::default()
    };
    let service = embed::start_with_secrets(&config, Vec::new(), |_| None)
        .await
        .unwrap();
    let allow = |service: Service, body: Value| async move {
        let request = Request::post("/v1/data/uc/authz")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = service
            .trusted_router()
            .unwrap()
            .oneshot(request)
            .await
            .unwrap();
        assert!(response.status().is_success());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let answer: Value = serde_json::from_slice(&bytes).unwrap();
        answer["result"]["allow"].as_bool().unwrap()
    };
    let fixture = |text: &str| -> Value { serde_json::from_str(text).unwrap() };
    for (body, expected, why) in [
        (
            fixture(include_str!("fixtures/opa/uc-java/use-catalog.json")),
            true,
            "USE_CATALOG granted to alice's external_id",
        ),
        (
            fixture(include_str!("fixtures/opa/uc-java/select-table.json")),
            false,
            "alice holds no SELECT",
        ),
        (
            fixture(include_str!("fixtures/opa/uc-java/select-table-bob.json")),
            true,
            "bob's email is in a group holding SELECT",
        ),
        (
            fixture(include_str!("fixtures/opa/uc-java/modify-table.json")),
            false,
            "nothing grants MODIFY",
        ),
        (
            fixture(include_str!(
                "fixtures/opa/uc-java/admin-create-external-location.json"
            )),
            true,
            "UC's admin, by the always-allow",
        ),
    ] {
        assert_eq!(allow(service.clone(), body).await, expected, "{why}");
    }

    // Off (the default), the same inputs are denied before any policy runs.
    config.unresolved_principals = UnresolvedPrincipals::Deny;
    let strict = embed::start_with_secrets(&config, Vec::new(), |_| None)
        .await
        .unwrap();
    let admin = fixture(include_str!(
        "fixtures/opa/uc-java/admin-create-external-location.json"
    ));
    assert!(!allow(strict, admin).await);
    pool.close().await;
}
