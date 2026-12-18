//! The PDP as a service a host embeds: [`start`] builds the router a host
//! serves (`pdp serve`, or a host that drives it in-process, such as a Neon
//! Function), [`migrate`] applies the `authz` schema it reads.

use std::sync::Arc;

use axum::Router;
use olai_auth::wire::AuthorizeRequest;
use olai_auth::{BoxError, CedarAuthorizer, EntityLoader, async_trait};
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::http::{AppState, Callers};
use crate::loader::{PgEntityLoader, PrincipalResolver};
use crate::opa::ContextShapes;
use crate::policy::{ActionRef, PolicySet};
use crate::{Config, Error, UnresolvedPrincipals};

/// The schema `migrate` applies olai-auth's migrations to.
pub const AUTHZ_SCHEMA: &str = "authz";

/// A started PDP: its router and the actions of its schema.
#[derive(Clone)]
pub struct Service {
    router: Router,
    trusted_router: Option<Router>,
    actions: Arc<Vec<ActionRef>>,
}

impl Service {
    /// The router: `GET /health`, `POST /v1/authorize`, `POST /v1/authorize/batch`,
    /// and the OPA-compatible `POST /v1/data/{package}`, each with a caller's
    /// bearer secret.
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// The trusted listener's router, with a
    /// [`trusted_caller`](Config::trusted_caller): `GET /health` and
    /// `POST /v1/data/{package}`, every request as that caller, with no
    /// credential. Serve it on its own listener, where nothing but that
    /// caller can reach it, never next to [`router`](Self::router).
    pub fn trusted_router(&self) -> Option<Router> {
        self.trusted_router.clone()
    }

    /// The actions of the composed schema, sorted.
    pub fn actions(&self) -> &[ActionRef] {
        &self.actions
    }
}

/// Load and validate the policies (strict mode, so a bad policy never serves),
/// read the callers' secrets from the environment and prepare the connection
/// pool (connected on first use). Never migrates.
pub async fn start(config: &Config) -> Result<Service, Error> {
    // Collected first: `std::env::Vars` isn't `Send`, and the future must be.
    let vars: Vec<String> = std::env::vars().map(|(key, _)| key).collect();
    start_with_secrets(config, vars, |key| std::env::var(key).ok()).await
}

/// [`start`] with the callers' secrets from `secret` instead of the process
/// environment; `vars` are the names a misnamed secret is looked for in.
pub async fn start_with_secrets(
    config: &Config,
    vars: impl IntoIterator<Item = String>,
    secret: impl Fn(&str) -> Option<String>,
) -> Result<Service, Error> {
    config.check()?;
    let set = PolicySet::load(config.builtin_policies, &config.policy_dirs)?;
    let actions = set.actions()?;
    let database_url = config
        .database_url
        .as_deref()
        .ok_or_else(|| Error::Config("set PDP_DATABASE_URL or DATABASE_URL".into()))?;
    let loader = PgEntityLoader::new(database_url, config.entity_ttl, config.neon_auth)?;
    let callers = Callers::new(
        &config.callers,
        config.trusted_caller.as_deref(),
        &config.token_prefix,
        vars,
        secret,
    );
    let resolver = loader.resolver();
    let unresolved: Option<Box<dyn EntityLoader>> = match config.unresolved_principals {
        UnresolvedPrincipals::User => {
            tracing::warn!(
                "PDP_UNRESOLVED_PRINCIPALS=user: principals no user source knows are decided \
                 as bare users; only callers that authenticate their users should reach the PDP"
            );
            Some(Box::new(loader.bare()))
        }
        UnresolvedPrincipals::Deny => None,
    };
    service(&set, loader, unresolved, resolver, callers, actions)
}

/// Validate the policies without a database: the actions of the schema, or why
/// the set would not serve.
pub fn check(config: &Config) -> Result<Vec<ActionRef>, Error> {
    let set = PolicySet::load(config.builtin_policies, &config.policy_dirs)?;
    let actions = set.actions()?;
    CedarAuthorizer::new(&set.schema, &set.policies, NoEntities)
        .map_err(|e| Error::Policy(e.to_string()))?;
    ContextShapes::from_schema(&set.schema).map_err(Error::Policy)?;
    Ok(actions)
}

/// The service over `loader`, and with `unresolved` the loader of principals
/// the resolver doesn't find.
pub(crate) fn service(
    set: &PolicySet,
    loader: impl EntityLoader,
    unresolved: Option<Box<dyn EntityLoader>>,
    resolver: impl PrincipalResolver,
    callers: Callers,
    actions: Vec<ActionRef>,
) -> Result<Service, Error> {
    let authorizer = CedarAuthorizer::new(&set.schema, &set.policies, loader)
        .map_err(|e| Error::Policy(e.to_string()))?;
    let unresolved = unresolved
        .map(|loader| CedarAuthorizer::new(&set.schema, &set.policies, Boxed(loader)))
        .transpose()
        .map_err(|e| Error::Policy(e.to_string()))?;
    let contexts = ContextShapes::from_schema(&set.schema).map_err(Error::Policy)?;
    if callers.is_empty() {
        tracing::warn!("no caller has a secret: every authorization request is a 401");
    }
    let state = Arc::new(AppState {
        authorizer,
        unresolved,
        callers,
        resolver: Box::new(resolver),
        contexts,
    });
    Ok(Service {
        router: crate::http::router(state.clone()),
        trusted_router: crate::http::trusted_router(state),
        actions: Arc::new(actions),
    })
}

/// Apply olai-auth's `authz` migrations (service accounts, API keys, groups,
/// memberships, grants, the `authz_reader` role) to the database at
/// `database_url`. Use a direct connection: the migrator holds a session
/// advisory lock.
pub async fn migrate(database_url: &str) -> Result<(), Error> {
    let options: PgConnectOptions = database_url
        .parse()
        .map_err(|e| Error::Config(format!("invalid database url: {e}")))?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|e| Error::Database(e.to_string()))?;
    let migrated = olai_auth::migrate(&pool, AUTHZ_SCHEMA)
        .await
        .map_err(|e| Error::Database(e.to_string()));
    pool.close().await;
    migrated
}

/// A boxed loader, as a loader.
struct Boxed(Box<dyn EntityLoader>);

#[async_trait]
impl EntityLoader for Boxed {
    async fn load(&self, request: &AuthorizeRequest) -> Result<Value, BoxError> {
        self.0.load(request).await
    }

    async fn load_batch(&self, requests: &[AuthorizeRequest]) -> Vec<Result<Value, BoxError>> {
        self.0.load_batch(requests).await
    }
}

/// The loader of [`check`], which never decides.
struct NoEntities;

#[async_trait]
impl EntityLoader for NoEntities {
    async fn load(&self, _: &AuthorizeRequest) -> Result<Value, BoxError> {
        Err("no entities".into())
    }
}
