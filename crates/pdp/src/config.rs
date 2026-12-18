//! The PDP's configuration, from the environment ([`Config::from_env`]) or
//! built by an embedding host.

use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use crate::Error;

/// The prefix of a caller's secret: `AUTHZ_TOKEN_<NAME>` holds the bearer
/// token of the caller `<NAME>`.
pub const DEFAULT_TOKEN_PREFIX: &str = "AUTHZ_TOKEN_";

/// How long the loader reuses a principal's groups and grants.
pub const DEFAULT_ENTITY_TTL: Duration = Duration::from_secs(2);

/// The port `pdp serve` listens on.
pub const DEFAULT_PORT: u16 = 8080;

/// The port conventionally given to the ext_authz listener
/// ([`Config::ext_authz_port`]), as OPA's Envoy plugin uses. The listener is
/// off unless a port is set.
pub const EXT_AUTHZ_PORT: u16 = 9191;

/// How the ext_authz route verifies a JWT the gateway forwards in the checked
/// request's `Authorization` header (Neon Auth). Unset, a JWT is ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtAuthzJwt {
    /// The `iss` a token must carry, e.g. `https://…/neondb/auth`.
    pub issuer: String,
    /// Where the issuer's JWKS document is.
    pub jwks_url: String,
    /// The `aud` values accepted (at least one).
    pub audiences: Vec<String>,
}

/// What the OPA route (and the ext_authz route) do with a principal the
/// resolver doesn't find.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnresolvedPrincipals {
    /// Deny it before any policy runs (the default).
    #[default]
    Deny,
    /// Decide for it as a bare `Lakehouse::User`, its id the principal's
    /// `external_id`, else its `email`, with the schema's safe defaults (not
    /// banned, not verified, no role) and its groups and grants from `authz`
    /// by that id. Nothing proves such a principal exists: enable it only
    /// where the caller authenticates its users.
    User,
}

impl FromStr for UnresolvedPrincipals {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        match value.trim().to_ascii_lowercase().as_str() {
            "deny" => Ok(Self::Deny),
            "user" => Ok(Self::User),
            _ => Err(Error::Config(format!(
                "invalid PDP_UNRESOLVED_PRINCIPALS {value:?}: expected deny or user"
            ))),
        }
    }
}

/// A service that may ask for decisions: its name, which names its secret
/// (`<token_prefix><name>`), and the Cedar namespace it may ask about. A caller
/// asks only about actions of its own namespace (`UnityCatalog::Action::"select"`
/// for `UNITYCATALOG=UnityCatalog`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The caller's name, e.g. `UNITYCATALOG`.
    pub name: String,
    /// Its Cedar namespace, e.g. `UnityCatalog`.
    pub namespace: String,
}

impl Caller {
    /// The caller `name`, asking about `namespace`.
    pub fn new(name: impl Into<String>, namespace: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            namespace: namespace.into(),
        }
    }
}

/// What the PDP decides over, and where it reads its entities.
///
/// Holds no secrets: the callers' tokens are read from the environment when
/// the service starts.
#[derive(Debug, Clone)]
pub struct Config {
    /// The Postgres holding the `authz` schema (and `neon_auth`, with
    /// [`neon_auth`](Self::neon_auth)).
    pub database_url: Option<String>,
    /// Directories of `*.cedarschema` fragments and `*.cedar` policies, read
    /// in file name order after the built-in ones.
    pub policy_dirs: Vec<PathBuf>,
    /// Include the built-in `Lakehouse` schema and its baseline policies
    /// ([`crate::policy::BUILTIN`]). The loader builds `Lakehouse::*`
    /// principals, so turn this off only to supply that schema yourself.
    pub builtin_policies: bool,
    /// The services that may call.
    pub callers: Vec<Caller>,
    /// The caller of the trusted listener: one of [`callers`](Self::callers),
    /// as which every request there is decided, with no credential. For a
    /// client that sends none (UC Java 0.8). It needs no secret, and has the
    /// trusted listener only (`POST /v1/data/{package}`) unless it has one.
    ///
    /// The network is what authenticates it: serve the trusted listener only
    /// where nothing but that client can reach it.
    pub trusted_caller: Option<String>,
    /// The address `pdp serve` binds the trusted listener on.
    pub trusted_host: IpAddr,
    /// The port of `pdp serve`'s trusted listener. Required with a
    /// [`trusted_caller`](Self::trusted_caller), for `pdp serve`.
    pub trusted_port: Option<u16>,
    /// The prefix of the callers' secrets in the environment.
    pub token_prefix: String,
    /// How long the loader reuses a principal's groups and grants (never when
    /// zero). The principal itself is never cached.
    pub entity_ttl: Duration,
    /// Load `Lakehouse::User` principals from Neon Auth's `neon_auth."user"`.
    /// Without it, a user principal is a deny.
    pub neon_auth: bool,
    /// What the OPA route does with a principal the resolver doesn't find.
    pub unresolved_principals: UnresolvedPrincipals,
    /// The address `pdp serve` binds the ext_authz listener on.
    pub ext_authz_host: IpAddr,
    /// The port of `pdp serve`'s ext_authz listener (Envoy's
    /// `envoy.service.auth.v3.Authorization`, gRPC). Off when unset. Needs the
    /// `ext-authz` feature.
    pub ext_authz_port: Option<u16>,
    /// How the ext_authz route verifies a forwarded JWT, if it does.
    pub ext_authz_jwt: Option<ExtAuthzJwt>,
    /// The address `pdp serve` binds.
    pub host: IpAddr,
    /// The port `pdp serve` listens on.
    pub port: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            database_url: None,
            policy_dirs: Vec::new(),
            builtin_policies: true,
            callers: Vec::new(),
            trusted_caller: None,
            trusted_host: IpAddr::from([127, 0, 0, 1]),
            trusted_port: None,
            token_prefix: DEFAULT_TOKEN_PREFIX.into(),
            entity_ttl: DEFAULT_ENTITY_TTL,
            neon_auth: false,
            unresolved_principals: UnresolvedPrincipals::Deny,
            ext_authz_host: IpAddr::from([0, 0, 0, 0]),
            ext_authz_port: None,
            ext_authz_jwt: None,
            host: IpAddr::from([0, 0, 0, 0]),
            port: DEFAULT_PORT,
        }
    }
}

impl Config {
    /// The configuration in the environment:
    ///
    /// | Variable | Field | Default |
    /// |---|---|---|
    /// | `PDP_DATABASE_URL`, else `DATABASE_URL` | [`database_url`](Self::database_url) | none |
    /// | `PDP_POLICY_DIRS` (`:`-separated) | [`policy_dirs`](Self::policy_dirs) | none |
    /// | `PDP_BUILTIN_POLICIES` | [`builtin_policies`](Self::builtin_policies) | `true` |
    /// | `PDP_CALLERS` (`NAME=Namespace,…`) | [`callers`](Self::callers) | none |
    /// | `PDP_TRUSTED_CALLER` (`NAME`) | [`trusted_caller`](Self::trusted_caller) | none |
    /// | `PDP_TRUSTED_HOST` | [`trusted_host`](Self::trusted_host) | `127.0.0.1` |
    /// | `PDP_TRUSTED_PORT` | [`trusted_port`](Self::trusted_port) | none |
    /// | `PDP_TOKEN_PREFIX` | [`token_prefix`](Self::token_prefix) | `AUTHZ_TOKEN_` |
    /// | `AUTHZ_ENTITY_TTL_MS` | [`entity_ttl`](Self::entity_ttl) | `2000` |
    /// | `PDP_NEON_AUTH` | [`neon_auth`](Self::neon_auth) | `false` |
    /// | `PDP_UNRESOLVED_PRINCIPALS` (`deny`, `user`) | [`unresolved_principals`](Self::unresolved_principals) | `deny` |
    /// | `PDP_EXT_AUTHZ_HOST` | [`ext_authz_host`](Self::ext_authz_host) | `0.0.0.0` |
    /// | `PDP_EXT_AUTHZ_PORT` | [`ext_authz_port`](Self::ext_authz_port) | none (off) |
    /// | `PDP_EXT_AUTHZ_JWT_ISSUER`, `PDP_EXT_AUTHZ_JWKS_URL`, `PDP_EXT_AUTHZ_JWT_AUDIENCE` (`,`-separated) | [`ext_authz_jwt`](Self::ext_authz_jwt) | none |
    /// | `PDP_HOST` | [`host`](Self::host) | `0.0.0.0` |
    /// | `PDP_PORT` | [`port`](Self::port) | `8080` |
    ///
    /// An empty variable is unset.
    pub fn from_env() -> Result<Self, Error> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// [`from_env`](Self::from_env) over `lookup` instead of the process
    /// environment.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let get = |key: &str| lookup(key).filter(|value| !value.is_empty());
        let mut config = Self {
            database_url: get("PDP_DATABASE_URL").or_else(|| get("DATABASE_URL")),
            ..Self::default()
        };
        if let Some(dirs) = get("PDP_POLICY_DIRS") {
            config.policy_dirs = dirs
                .split(':')
                .filter(|dir| !dir.is_empty())
                .map(PathBuf::from)
                .collect();
        }
        if let Some(value) = get("PDP_BUILTIN_POLICIES") {
            config.builtin_policies = parse_bool("PDP_BUILTIN_POLICIES", &value)?;
        }
        if let Some(value) = get("PDP_CALLERS") {
            config.callers = parse_callers(&value)?;
        }
        config.trusted_caller = get("PDP_TRUSTED_CALLER").map(|name| name.trim().to_string());
        if let Some(host) = get("PDP_TRUSTED_HOST") {
            config.trusted_host = host
                .parse()
                .map_err(|e| Error::Config(format!("invalid PDP_TRUSTED_HOST {host:?}: {e}")))?;
        }
        if let Some(port) = get("PDP_TRUSTED_PORT") {
            config.trusted_port =
                Some(port.parse().map_err(|e| {
                    Error::Config(format!("invalid PDP_TRUSTED_PORT {port:?}: {e}"))
                })?);
        }
        if let Some(prefix) = get("PDP_TOKEN_PREFIX") {
            config.token_prefix = prefix;
        }
        if let Some(ms) = get("AUTHZ_ENTITY_TTL_MS") {
            config.entity_ttl = u64::from_str(&ms)
                .map(Duration::from_millis)
                .map_err(|e| Error::Config(format!("invalid AUTHZ_ENTITY_TTL_MS {ms:?}: {e}")))?;
        }
        if let Some(value) = get("PDP_NEON_AUTH") {
            config.neon_auth = parse_bool("PDP_NEON_AUTH", &value)?;
        }
        if let Some(value) = get("PDP_UNRESOLVED_PRINCIPALS") {
            config.unresolved_principals = value.parse()?;
        }
        if let Some(host) = get("PDP_EXT_AUTHZ_HOST") {
            config.ext_authz_host = host
                .parse()
                .map_err(|e| Error::Config(format!("invalid PDP_EXT_AUTHZ_HOST {host:?}: {e}")))?;
        }
        if let Some(port) = get("PDP_EXT_AUTHZ_PORT") {
            config.ext_authz_port =
                Some(port.parse().map_err(|e| {
                    Error::Config(format!("invalid PDP_EXT_AUTHZ_PORT {port:?}: {e}"))
                })?);
        }
        let issuer = get("PDP_EXT_AUTHZ_JWT_ISSUER");
        let jwks_url = get("PDP_EXT_AUTHZ_JWKS_URL");
        let audiences: Vec<String> = get("PDP_EXT_AUTHZ_JWT_AUDIENCE")
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        config.ext_authz_jwt = match (issuer, jwks_url) {
            (Some(issuer), Some(jwks_url)) => Some(ExtAuthzJwt {
                issuer,
                jwks_url,
                audiences,
            }),
            (None, None) if audiences.is_empty() => None,
            _ => {
                return Err(Error::Config(
                    "PDP_EXT_AUTHZ_JWT_ISSUER, PDP_EXT_AUTHZ_JWKS_URL and \
                     PDP_EXT_AUTHZ_JWT_AUDIENCE go together"
                        .into(),
                ));
            }
        };
        if let Some(host) = get("PDP_HOST") {
            config.host = host
                .parse()
                .map_err(|e| Error::Config(format!("invalid PDP_HOST {host:?}: {e}")))?;
        }
        if let Some(port) = get("PDP_PORT") {
            config.port = port
                .parse()
                .map_err(|e| Error::Config(format!("invalid PDP_PORT {port:?}: {e}")))?;
        }
        config.check()?;
        Ok(config)
    }

    /// Fails when the [`trusted_caller`](Self::trusted_caller) isn't one of
    /// the [`callers`](Self::callers), a trusted port is set without one, two
    /// listeners share a port, or a JWT verification has no audience.
    pub fn check(&self) -> Result<(), Error> {
        if let Some(port) = self.ext_authz_port
            && (port == self.port || Some(port) == self.trusted_port)
        {
            return Err(Error::Config(format!(
                "PDP_EXT_AUTHZ_PORT {port} is taken by another listener: ext_authz needs its own"
            )));
        }
        if let Some(jwt) = &self.ext_authz_jwt
            && jwt.audiences.is_empty()
        {
            return Err(Error::Config(
                "PDP_EXT_AUTHZ_JWT_AUDIENCE is required with PDP_EXT_AUTHZ_JWT_ISSUER: \
                 a verifier without an audience accepts no token"
                    .into(),
            ));
        }
        if let Some(name) = &self.trusted_caller
            && !self.callers.iter().any(|c| &c.name == name)
        {
            return Err(Error::Config(format!(
                "PDP_TRUSTED_CALLER names {name:?}, which is not in PDP_CALLERS"
            )));
        }
        match self.trusted_port {
            Some(_) if self.trusted_caller.is_none() => Err(Error::Config(
                "PDP_TRUSTED_PORT is set without PDP_TRUSTED_CALLER".into(),
            )),
            Some(port) if port == self.port => Err(Error::Config(format!(
                "PDP_TRUSTED_PORT {port} is PDP_PORT: the trusted listener needs its own"
            ))),
            _ => Ok(()),
        }
    }
}

/// `NAME=Namespace,…`, e.g. `UNITYCATALOG=UnityCatalog,HEADWATERS=Headwaters`.
fn parse_callers(value: &str) -> Result<Vec<Caller>, Error> {
    let mut callers: Vec<Caller> = Vec::new();
    for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (name, namespace) = entry
            .split_once('=')
            .map(|(n, ns)| (n.trim(), ns.trim()))
            .filter(|(n, ns)| !n.is_empty() && !ns.is_empty())
            .ok_or_else(|| {
                Error::Config(format!(
                    "invalid PDP_CALLERS entry {entry:?}: expected NAME=Namespace"
                ))
            })?;
        if callers.iter().any(|c| c.name == name) {
            return Err(Error::Config(format!("PDP_CALLERS names {name:?} twice")));
        }
        callers.push(Caller::new(name, namespace));
    }
    Ok(callers)
}

fn parse_bool(key: &str, value: &str) -> Result<bool, Error> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::Config(format!(
            "invalid {key} {value:?}: expected true or false"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn config(vars: &[(&str, &str)]) -> Result<Config, Error> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|key| vars.get(key).cloned())
    }

    #[test]
    fn defaults() {
        let config = config(&[]).unwrap();
        assert_eq!(config.database_url, None);
        assert!(config.builtin_policies);
        assert!(config.callers.is_empty());
        assert_eq!(config.token_prefix, "AUTHZ_TOKEN_");
        assert_eq!(config.entity_ttl, Duration::from_secs(2));
        assert!(!config.neon_auth);
        assert_eq!(config.unresolved_principals, UnresolvedPrincipals::Deny);
        assert_eq!(config.port, 8080);
        assert_eq!(config.trusted_caller, None);
        assert_eq!(config.trusted_host, IpAddr::from([127, 0, 0, 1]));
        assert_eq!(config.ext_authz_host, IpAddr::from([0, 0, 0, 0]));
        assert_eq!(config.ext_authz_port, None);
        assert_eq!(config.ext_authz_jwt, None);
    }

    #[test]
    fn reads_every_variable() {
        let config = config(&[
            ("DATABASE_URL", "postgres://fallback"),
            ("PDP_DATABASE_URL", "postgres://pdp"),
            ("PDP_POLICY_DIRS", "/a:/b:"),
            ("PDP_BUILTIN_POLICIES", "false"),
            (
                "PDP_CALLERS",
                " UNITYCATALOG=UnityCatalog , HEADWATERS=Headwaters",
            ),
            ("PDP_TRUSTED_CALLER", "UNITYCATALOG"),
            ("PDP_TRUSTED_HOST", "10.0.0.2"),
            ("PDP_TRUSTED_PORT", "8181"),
            ("PDP_TOKEN_PREFIX", "PDP_TOKEN_"),
            ("AUTHZ_ENTITY_TTL_MS", "0"),
            ("PDP_NEON_AUTH", "yes"),
            ("PDP_UNRESOLVED_PRINCIPALS", "User"),
            ("PDP_EXT_AUTHZ_HOST", "10.0.0.3"),
            ("PDP_EXT_AUTHZ_PORT", "9191"),
            ("PDP_EXT_AUTHZ_JWT_ISSUER", "https://auth.example.com"),
            ("PDP_EXT_AUTHZ_JWKS_URL", "https://auth.example.com/jwks"),
            ("PDP_EXT_AUTHZ_JWT_AUDIENCE", "a, b"),
            ("PDP_HOST", "127.0.0.1"),
            ("PDP_PORT", "9000"),
        ])
        .unwrap();
        assert_eq!(config.database_url.as_deref(), Some("postgres://pdp"));
        assert_eq!(
            config.policy_dirs,
            vec![PathBuf::from("/a"), PathBuf::from("/b")]
        );
        assert!(!config.builtin_policies);
        assert_eq!(
            config.callers,
            vec![
                Caller::new("UNITYCATALOG", "UnityCatalog"),
                Caller::new("HEADWATERS", "Headwaters"),
            ]
        );
        assert_eq!(config.trusted_caller.as_deref(), Some("UNITYCATALOG"));
        assert_eq!(config.trusted_host, IpAddr::from([10, 0, 0, 2]));
        assert_eq!(config.trusted_port, Some(8181));
        assert_eq!(config.token_prefix, "PDP_TOKEN_");
        assert!(config.entity_ttl.is_zero());
        assert!(config.neon_auth);
        assert_eq!(config.unresolved_principals, UnresolvedPrincipals::User);
        assert_eq!(config.host, IpAddr::from([127, 0, 0, 1]));
        assert_eq!(config.port, 9000);
        assert_eq!(config.ext_authz_host, IpAddr::from([10, 0, 0, 3]));
        assert_eq!(config.ext_authz_port, Some(EXT_AUTHZ_PORT));
        assert_eq!(
            config.ext_authz_jwt,
            Some(ExtAuthzJwt {
                issuer: "https://auth.example.com".into(),
                jwks_url: "https://auth.example.com/jwks".into(),
                audiences: vec!["a".into(), "b".into()],
            })
        );
    }

    #[test]
    fn database_url_falls_back() {
        let config =
            config(&[("DATABASE_URL", "postgres://db"), ("PDP_DATABASE_URL", "")]).unwrap();
        assert_eq!(config.database_url.as_deref(), Some("postgres://db"));
    }

    #[test]
    fn refuses_bad_values() {
        for vars in [
            [("PDP_CALLERS", "UNITYCATALOG")],
            [("PDP_CALLERS", "=UnityCatalog")],
            [("PDP_CALLERS", "A=X,A=Y")],
            [("PDP_NEON_AUTH", "maybe")],
            [("PDP_UNRESOLVED_PRINCIPALS", "allow")],
            [("AUTHZ_ENTITY_TTL_MS", "-1")],
            [("PDP_PORT", "http")],
            [("PDP_TRUSTED_CALLER", "NOBODY")],
            [("PDP_TRUSTED_PORT", "8181")],
            [("PDP_EXT_AUTHZ_PORT", "grpc")],
            [("PDP_EXT_AUTHZ_PORT", "8080")],
            [("PDP_EXT_AUTHZ_JWT_ISSUER", "https://auth.example.com")],
            [("PDP_EXT_AUTHZ_JWKS_URL", "https://auth.example.com/jwks")],
            [("PDP_EXT_AUTHZ_JWT_AUDIENCE", "a")],
        ] {
            assert!(config(&vars).is_err(), "{vars:?}");
        }
        let same_port = config(&[
            ("PDP_CALLERS", "UC=UnityCatalogOpa"),
            ("PDP_TRUSTED_CALLER", "UC"),
            ("PDP_TRUSTED_PORT", "8080"),
        ]);
        assert!(same_port.is_err());
        let no_audience = config(&[
            ("PDP_EXT_AUTHZ_JWT_ISSUER", "https://auth.example.com"),
            ("PDP_EXT_AUTHZ_JWKS_URL", "https://auth.example.com/jwks"),
        ]);
        assert!(no_audience.is_err());
        let trusted_clash = config(&[
            ("PDP_CALLERS", "UC=UnityCatalogOpa"),
            ("PDP_TRUSTED_CALLER", "UC"),
            ("PDP_TRUSTED_PORT", "8181"),
            ("PDP_EXT_AUTHZ_PORT", "8181"),
        ]);
        assert!(trusted_clash.is_err());
    }
}
