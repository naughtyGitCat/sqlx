//! Support for an explicit list of interchangeable MySQL/OceanBase endpoints.
//!
//! The list is opt-in. When it is not configured, the driver keeps using the
//! single `host`/`port` (or Unix socket) exactly as before.

use std::collections::HashSet;
use std::fmt::{self, Formatter};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use sqlx_core::net::UrlHost;

use crate::error::Error;

/// How long an endpoint that failed with a transport error is skipped.
pub(crate) const COOLDOWN: Duration = Duration::from_secs(1);

/// How a new physical connection chooses among configured endpoints.
///
/// The strategy only changes candidate selection. It does not add health
/// checks, weights or discovery, and it never moves an existing session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MySqlEndpointStrategy {
    /// Start at the next endpoint in round-robin order.
    ///
    /// This is the default and matches the behavior when no endpoint list is
    /// configured.
    #[default]
    RoundRobin,

    /// Always start at the first configured endpoint and fall back through the
    /// list in priority order, skipping endpoints that are cooling down after
    /// a recent transport failure.
    FailOver,
}

impl fmt::Display for MySqlEndpointStrategy {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RoundRobin => "round-robin",
            Self::FailOver => "failover",
        })
    }
}

impl FromStr for MySqlEndpointStrategy {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        // Deliberately no trimming: the canonical wire values have no
        // whitespace. `RoundRobin` (camel case, no hyphen) is accepted as an
        // alias because that is how the enum variant is spelled in Rust.
        match value.to_ascii_lowercase().as_str() {
            "round-robin" | "roundrobin" => Ok(Self::RoundRobin),
            "failover" => Ok(Self::FailOver),
            _ => Err(config_error(format!(
                "invalid MySQL endpoint strategy `{value}`; expected `round-robin` or `failover`"
            ))),
        }
    }
}

/// The error for selecting [`MySqlEndpointStrategy::FailOver`] without a
/// candidate list.
pub(crate) fn failover_requires_endpoints() -> Error {
    config_error("the `failover` endpoint strategy requires an explicit `endpoints` list")
}

/// One selectable `host:port` candidate.
#[derive(Debug, Clone)]
pub(crate) struct MySqlEndpoint {
    pub(crate) host: UrlHost,
    pub(crate) port: u16,
}

impl MySqlEndpoint {
    /// Render the endpoint for logs and URL round-tripping.
    ///
    /// `UrlHost`'s `Display` implementation adds brackets around a bare IPv6
    /// address and keeps them when the address was supplied bracketed.
    pub(crate) fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Canonical identity used to reject duplicate candidates.
    fn canonical_key(&self) -> String {
        format!(
            "{}:{}",
            self.host.stripped().to_ascii_lowercase(),
            self.port
        )
    }

    fn parse(value: &str) -> Result<Self, Error> {
        let value = value.trim();

        if value.is_empty() {
            return Err(config_error(
                "`endpoints` contains an empty candidate; expected `host:port`",
            ));
        }

        if let Some(rest) = value.strip_prefix('[') {
            // Bracketed form: `[<ipv6>]:<port>`.
            let (host, after_host) = rest.split_once(']').ok_or_else(|| {
                config_error(format!(
                    "invalid MySQL endpoint `{value}`: missing closing `]`"
                ))
            })?;

            let port = after_host.strip_prefix(':').ok_or_else(|| {
                config_error(format!(
                    "invalid MySQL endpoint `{value}`: expected `[host]:port`"
                ))
            })?;

            let ip: IpAddr = host.parse().map_err(|_| {
                config_error(format!(
                    "invalid MySQL endpoint `{value}`: bracketed host must be an IPv6 address"
                ))
            })?;

            if !ip.is_ipv6() {
                return Err(config_error(format!(
                    "invalid MySQL endpoint `{value}`: brackets are only supported for IPv6 addresses"
                )));
            }

            let port = parse_port(value, port)?;

            return Ok(Self {
                host: UrlHost::from(format!("[{}]", ip)),
                port,
            });
        }

        let (host, port) = value.rsplit_once(':').ok_or_else(|| {
            config_error(format!(
                "invalid MySQL endpoint `{value}`: expected an explicit `host:port`"
            ))
        })?;

        if host.is_empty() {
            return Err(config_error(format!(
                "invalid MySQL endpoint `{value}`: host is empty"
            )));
        }

        if host.contains(':') {
            return Err(config_error(format!(
                "invalid MySQL endpoint `{value}`: IPv6 addresses must be bracketed, e.g. `[::1]:3306`"
            )));
        }

        let host = normalize_host(value, host)?;
        let port = parse_port(value, port)?;

        Ok(Self {
            host: UrlHost::from(host),
            port,
        })
    }
}

fn parse_port(endpoint: &str, port: &str) -> Result<u16, Error> {
    if port.is_empty() {
        return Err(config_error(format!(
            "invalid MySQL endpoint `{endpoint}`: port is empty"
        )));
    }

    let port: u16 = port.parse().map_err(|_| {
        config_error(format!(
            "invalid MySQL endpoint `{endpoint}`: port must be an integer in 1..=65535"
        ))
    })?;

    if port == 0 {
        return Err(config_error(format!(
            "invalid MySQL endpoint `{endpoint}`: port must be in 1..=65535"
        )));
    }

    Ok(port)
}

fn normalize_host(endpoint: &str, host: &str) -> Result<String, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        // An unbracketed IPv6 literal would have been split on the last `:`
        // above and rejected; an IPv4 literal is canonicalized here.
        if ip.is_ipv6() {
            return Err(config_error(format!(
                "invalid MySQL endpoint `{endpoint}`: IPv6 addresses must be bracketed"
            )));
        }

        return Ok(ip.to_string());
    }

    validate_hostname(endpoint, host)?;

    let host = host.strip_suffix('.').unwrap_or(host);

    Ok(host.to_ascii_lowercase())
}

fn validate_hostname(endpoint: &str, host: &str) -> Result<(), Error> {
    if host.len() > 253 {
        return Err(config_error(format!(
            "invalid MySQL endpoint `{endpoint}`: hostname is longer than 253 bytes"
        )));
    }

    // A single trailing dot is a valid fully-qualified name.
    let host = host.strip_suffix('.').unwrap_or(host);

    if host.is_empty() {
        return Err(config_error(format!(
            "invalid MySQL endpoint `{endpoint}`: host is empty"
        )));
    }

    for label in host.split('.') {
        if label.is_empty() {
            return Err(config_error(format!(
                "invalid MySQL endpoint `{endpoint}`: hostname contains an empty label"
            )));
        }

        if label.len() > 63 {
            return Err(config_error(format!(
                "invalid MySQL endpoint `{endpoint}`: hostname label is longer than 63 bytes"
            )));
        }

        if label.starts_with('-') || label.ends_with('-') {
            return Err(config_error(format!(
                "invalid MySQL endpoint `{endpoint}`: hostname label may not start or end with `-`"
            )));
        }

        // Underscores are accepted because MySQL instance hostnames deployed
        // in private networks frequently use them.
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(config_error(format!(
                "invalid MySQL endpoint `{endpoint}`: hostname contains an invalid character"
            )));
        }
    }

    Ok(())
}

fn config_error(message: impl Into<String>) -> Error {
    Error::Configuration(Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        message.into(),
    )))
}

/// Parse a list of `host:port` strings.
pub(crate) fn parse_endpoints<I, S>(values: I) -> Result<Vec<MySqlEndpoint>, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut endpoints = Vec::new();
    let mut seen = HashSet::new();

    for value in values {
        let endpoint = MySqlEndpoint::parse(value.as_ref())?;

        if !seen.insert(endpoint.canonical_key()) {
            return Err(config_error(format!(
                "duplicate MySQL endpoint `{}`",
                endpoint.authority()
            )));
        }

        endpoints.push(endpoint);
    }

    if endpoints.is_empty() {
        return Err(config_error(
            "`endpoints` must contain at least one `host:port` candidate",
        ));
    }

    Ok(endpoints)
}

/// Shared, cloneable selection state for a set of interchangeable endpoints.
///
/// The round-robin cursor and the cooldown clock live here, so cloning the
/// `MySqlConnectOptions` (as the pool does) keeps every physical connection on
/// the same rotation. Nothing is global.
#[derive(Debug)]
pub(crate) struct EndpointState {
    endpoints: Vec<MySqlEndpoint>,
    next: AtomicUsize,
    cooldowns: Mutex<Vec<Option<Instant>>>,
}

impl EndpointState {
    pub(crate) fn new(endpoints: Vec<MySqlEndpoint>) -> Self {
        let cooldowns = vec![None; endpoints.len()];

        Self {
            endpoints,
            next: AtomicUsize::new(0),
            cooldowns: Mutex::new(cooldowns),
        }
    }

    pub(crate) fn endpoints(&self) -> &[MySqlEndpoint] {
        &self.endpoints
    }

    pub(crate) fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    /// Compute the candidate order for one new physical connection.
    ///
    /// For [`MySqlEndpointStrategy::RoundRobin`] the cursor advances once per
    /// invocation, independent of how many candidates are actually attempted.
    /// [`MySqlEndpointStrategy::FailOver`] keeps the configured priority order
    /// and does not touch the cursor. Endpoints that are cooling down are
    /// omitted. The lock is only held while reading the cooldown timestamps;
    /// network I/O never happens under it.
    pub(crate) fn plan(&self, strategy: MySqlEndpointStrategy) -> Vec<usize> {
        self.plan_at(strategy, Instant::now())
    }

    fn plan_at(&self, strategy: MySqlEndpointStrategy, now: Instant) -> Vec<usize> {
        let len = self.endpoints.len();

        if len == 0 {
            return Vec::new();
        }

        let start = match strategy {
            MySqlEndpointStrategy::RoundRobin => self.next.fetch_add(1, Ordering::Relaxed) % len,
            MySqlEndpointStrategy::FailOver => 0,
        };

        let cooldowns = self
            .cooldowns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        (0..len)
            .map(|offset| (start + offset) % len)
            .filter(|&index| cooldowns[index].is_none_or(|until| until <= now))
            .collect()
    }

    /// Mark `index` as unavailable until the cooldown expires.
    pub(crate) fn cool_down(&self, index: usize) {
        self.cool_down_at(index, Instant::now());
    }

    fn cool_down_at(&self, index: usize, now: Instant) {
        let mut cooldowns = self
            .cooldowns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if let Some(slot) = cooldowns.get_mut(index) {
            *slot = Some(now + COOLDOWN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(value: &str) -> MySqlEndpoint {
        MySqlEndpoint::parse(value).unwrap_or_else(|error| panic!("{value}: {error}"))
    }

    #[test]
    fn parses_hostname_ipv4_and_bracketed_ipv6() {
        assert_eq!(
            endpoint("db1.example.com:3306").authority(),
            "db1.example.com:3306"
        );
        assert_eq!(endpoint("127.0.0.1:3306").authority(), "127.0.0.1:3306");
        assert_eq!(
            endpoint("[2001:db8::1]:3307").authority(),
            "[2001:db8::1]:3307"
        );
        assert_eq!(endpoint("[::1]:3306").authority(), "[::1]:3306");
    }

    #[test]
    fn canonicalizes_hostname_case() {
        assert_eq!(
            endpoint("DB1.Example.COM:3306").authority(),
            "db1.example.com:3306"
        );
    }

    #[test]
    fn rejects_missing_or_invalid_ports() {
        for value in [
            "db.example.com",
            "db.example.com:",
            "db.example.com:0",
            "db.example.com:65536",
            "db.example.com:http",
        ] {
            assert!(
                MySqlEndpoint::parse(value).is_err(),
                "expected `{value}` to be rejected"
            );
        }
    }

    #[test]
    fn rejects_unbracketed_ipv6() {
        let error = MySqlEndpoint::parse("2001:db8::1:3306").unwrap_err();
        assert!(error.to_string().contains("bracketed"), "{error}");
    }

    #[test]
    fn rejects_empty_list() {
        let error = parse_endpoints(std::iter::empty::<&str>()).unwrap_err();
        assert!(error.to_string().contains("at least one"), "{error}");
    }

    #[test]
    fn rejects_empty_candidate() {
        assert!(parse_endpoints(["db.example.com:3306", ""]).is_err());
    }

    #[test]
    fn rejects_duplicate_canonical_endpoints() {
        let error = parse_endpoints(["DB.example.com:3306", "db.example.com:3306"]).unwrap_err();
        assert!(error.to_string().contains("duplicate"), "{error}");

        let error = parse_endpoints(["[::1]:3306", "[0:0:0:0:0:0:0:1]:3306"]).unwrap_err();
        assert!(error.to_string().contains("duplicate"), "{error}");
    }

    #[test]
    fn rotation_advances_once_per_plan() {
        let state = EndpointState::new(parse_endpoints(["a:1", "b:2", "c:3"]).unwrap());

        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, Instant::now()),
            vec![0, 1, 2]
        );
        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, Instant::now()),
            vec![1, 2, 0]
        );
        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, Instant::now()),
            vec![2, 0, 1]
        );
        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, Instant::now()),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn failover_keeps_priority_order_and_does_not_advance_the_cursor() {
        let state = EndpointState::new(parse_endpoints(["a:1", "b:2", "c:3"]).unwrap());

        for _ in 0..4 {
            assert_eq!(
                state.plan_at(MySqlEndpointStrategy::FailOver, Instant::now()),
                vec![0, 1, 2]
            );
        }

        // The failover plans did not move the round-robin cursor, which still
        // starts from the first candidate.
        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, Instant::now()),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn cooled_endpoint_is_skipped_until_expiry() {
        let state = EndpointState::new(parse_endpoints(["a:1", "b:2"]).unwrap());
        let now = Instant::now();

        state.cool_down_at(0, now);

        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, now),
            vec![1]
        );
        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, now + COOLDOWN / 2),
            vec![1]
        );
        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::RoundRobin, now + COOLDOWN),
            vec![0, 1]
        );
    }

    #[test]
    fn failover_skips_cooling_endpoint_and_fails_back_after_expiry() {
        let state = EndpointState::new(parse_endpoints(["a:1", "b:2"]).unwrap());
        let now = Instant::now();

        state.cool_down_at(0, now);

        // The preferred endpoint is skipped while cooling down...
        assert_eq!(state.plan_at(MySqlEndpointStrategy::FailOver, now), vec![1]);
        // ...and is tried first again once the cooldown expires.
        assert_eq!(
            state.plan_at(MySqlEndpointStrategy::FailOver, now + COOLDOWN),
            vec![0, 1]
        );
    }

    #[test]
    fn parses_canonical_and_case_insensitive_strategies() {
        for value in ["round-robin", "ROUND-ROBIN", "RoundRobin", "roundrobin"] {
            assert_eq!(
                value.parse::<MySqlEndpointStrategy>().unwrap(),
                MySqlEndpointStrategy::RoundRobin,
                "{value}"
            );
        }

        for value in ["failover", "FailOver", "FAILOVER"] {
            assert_eq!(
                value.parse::<MySqlEndpointStrategy>().unwrap(),
                MySqlEndpointStrategy::FailOver,
                "{value}"
            );
        }

        for value in [
            "fail-over",
            "round_robin",
            "roundrobin ",
            " failover",
            "primary",
        ] {
            assert!(
                value.parse::<MySqlEndpointStrategy>().is_err(),
                "expected `{value}` to be rejected"
            );
        }
    }

    #[test]
    fn strategy_display_uses_canonical_strings() {
        assert_eq!(MySqlEndpointStrategy::RoundRobin.to_string(), "round-robin");
        assert_eq!(MySqlEndpointStrategy::FailOver.to_string(), "failover");
        assert_eq!(
            MySqlEndpointStrategy::default(),
            MySqlEndpointStrategy::RoundRobin
        );
    }

    #[test]
    fn state_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}

        // The options (and therefore the state) are cloned into pool
        // connection tasks.
        assert_send_sync::<EndpointState>();
    }

    #[test]
    fn all_cooling_produces_empty_plan() {
        let state = EndpointState::new(parse_endpoints(["a:1", "b:2"]).unwrap());
        let now = Instant::now();

        state.cool_down_at(0, now);
        state.cool_down_at(1, now);

        assert!(state
            .plan_at(MySqlEndpointStrategy::RoundRobin, now)
            .is_empty());
        assert_eq!(
            state
                .plan_at(MySqlEndpointStrategy::RoundRobin, now + COOLDOWN)
                .len(),
            2
        );
    }
}
