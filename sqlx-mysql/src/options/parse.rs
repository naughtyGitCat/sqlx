use std::str::FromStr;

use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use sqlx_core::Url;

use crate::{error::Error, MySqlEndpointStrategy, MySqlSslMode};

use super::MySqlConnectOptions;

impl MySqlConnectOptions {
    pub(crate) fn parse_from_url(url: &Url) -> Result<Self, Error> {
        let mut options = Self::new();

        if let Some(host) = url.host_str() {
            options = options.host(host);
        }

        if let Some(port) = url.port() {
            options = options.port(port);
        }

        let username = url.username();
        if !username.is_empty() {
            options = options.username(
                &percent_decode_str(username)
                    .decode_utf8()
                    .map_err(Error::config)?,
            );
        }

        if let Some(password) = url.password() {
            options = options.password(
                &percent_decode_str(password)
                    .decode_utf8()
                    .map_err(Error::config)?,
            );
        }

        let path = url.path().trim_start_matches('/');
        if !path.is_empty() {
            options = options.database(
                &percent_decode_str(path)
                    .decode_utf8()
                    .map_err(Error::config)?,
            );
        }

        for (key, value) in url.query_pairs().into_iter() {
            match &*key {
                "sslmode" | "ssl-mode" => {
                    options = options.ssl_mode(value.parse().map_err(Error::config)?);
                }

                "sslca" | "ssl-ca" => {
                    options = options.ssl_ca(&*value);
                }

                "charset" => {
                    options = options.charset(&value);
                }

                "collation" => {
                    options = options.collation(&value);
                }

                "sslcert" | "ssl-cert" => options = options.ssl_client_cert(&*value),

                "sslkey" | "ssl-key" => options = options.ssl_client_key(&*value),

                "tls-sni-servername" => options = options.tls_sni_servername(&value),

                "statement-cache-capacity" => {
                    options =
                        options.statement_cache_capacity(value.parse().map_err(Error::config)?);
                }

                "socket" => {
                    options = options.socket(&*value);
                }

                "endpoints" => {
                    options = options.endpoints(value.split(','))?;
                }

                "endpoint-strategy" => {
                    options = options.endpoint_strategy(value.parse()?);
                }

                "timezone" | "time-zone" => {
                    options = options.timezone(Some(value.to_string()));
                }

                _ => {}
            }
        }

        // `endpoint-strategy` may appear before or after `endpoints` in the
        // query string, so validate the combination only after reading all
        // parameters.
        if options.endpoint_strategy == MySqlEndpointStrategy::FailOver
            && options.endpoints.is_none()
        {
            return Err(super::endpoints::failover_requires_endpoints());
        }

        if options.endpoints.is_some() && options.socket.is_some() {
            return Err(Error::Configuration(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "`endpoints` cannot be combined with `socket`",
            ))));
        }

        Ok(options)
    }

    pub(crate) fn build_url(&self) -> Url {
        let mut url = Url::parse(&format!(
            "mysql://{}@{}:{}",
            self.username, self.host, self.port
        ))
        .expect("BUG: generated un-parseable URL");

        if let Some(password) = &self.password {
            let password = utf8_percent_encode(password, NON_ALPHANUMERIC).to_string();
            let _ = url.set_password(Some(&password));
        }

        if let Some(database) = &self.database {
            url.set_path(database);
        }

        let ssl_mode = match self.ssl_options.ssl_mode {
            MySqlSslMode::Disabled => "DISABLED",
            MySqlSslMode::Preferred => "PREFERRED",
            MySqlSslMode::Required => "REQUIRED",
            MySqlSslMode::VerifyCa => "VERIFY_CA",
            MySqlSslMode::VerifyIdentity => "VERIFY_IDENTITY",
        };
        url.query_pairs_mut().append_pair("ssl-mode", ssl_mode);

        if let Some(ssl_ca) = &self.ssl_options.ssl_ca {
            url.query_pairs_mut()
                .append_pair("ssl-ca", &ssl_ca.to_string());
        }

        url.query_pairs_mut().append_pair("charset", &self.charset);

        if let Some(collation) = &self.collation {
            url.query_pairs_mut().append_pair("charset", collation);
        }

        if let Some(ssl_client_cert) = &self.ssl_options.ssl_client_cert {
            url.query_pairs_mut()
                .append_pair("ssl-cert", &ssl_client_cert.to_string());
        }

        if let Some(ssl_client_key) = &self.ssl_options.ssl_client_key {
            url.query_pairs_mut()
                .append_pair("ssl-key", &ssl_client_key.to_string());
        }

        url.query_pairs_mut().append_pair(
            "statement-cache-capacity",
            &self.statement_cache_capacity.to_string(),
        );

        if let Some(socket) = &self.socket {
            url.query_pairs_mut()
                .append_pair("socket", &socket.to_string_lossy());
        }

        if let Some(endpoints) = &self.endpoints {
            let endpoints = endpoints
                .endpoints()
                .iter()
                .map(|endpoint| endpoint.authority())
                .collect::<Vec<_>>()
                .join(",");

            url.query_pairs_mut().append_pair("endpoints", &endpoints);
        }

        // The default strategy is intentionally omitted so that URLs without an
        // explicit strategy round-trip unchanged.
        if self.endpoint_strategy != MySqlEndpointStrategy::RoundRobin {
            url.query_pairs_mut()
                .append_pair("endpoint-strategy", &self.endpoint_strategy.to_string());
        }

        url
    }
}

impl FromStr for MySqlConnectOptions {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let url: Url = s.parse().map_err(Error::config)?;
        Self::parse_from_url(&url)
    }
}

#[test]
fn it_parses_username_with_at_sign_correctly() {
    let url = "mysql://user@hostname:password@hostname:5432/database";
    let opts = MySqlConnectOptions::from_str(url).unwrap();

    assert_eq!("user@hostname", &opts.username);
}

#[test]
fn it_parses_password_with_non_ascii_chars_correctly() {
    let url = "mysql://username:p@ssw0rd@hostname:5432/database";
    let opts = MySqlConnectOptions::from_str(url).unwrap();

    assert_eq!(Some("p@ssw0rd".into()), opts.password);
}

#[test]
fn it_returns_the_parsed_url() {
    let url = "mysql://username:p@ssw0rd@hostname:3306/database";
    let opts = MySqlConnectOptions::from_str(url).unwrap();

    let mut expected_url = Url::parse(url).unwrap();
    // MySqlConnectOptions defaults
    let query_string = "ssl-mode=PREFERRED&charset=utf8mb4&statement-cache-capacity=100";
    expected_url.set_query(Some(query_string));

    assert_eq!(expected_url, opts.build_url());
}

#[test]
fn it_parses_timezone() {
    let opts: MySqlConnectOptions = "mysql://user:password@hostname/database?timezone=%2B08:00"
        .parse()
        .unwrap();
    assert_eq!(opts.timezone.as_deref(), Some("+08:00"));

    let opts: MySqlConnectOptions = "mysql://user:password@hostname/database?time-zone=%2B08:00"
        .parse()
        .unwrap();
    assert_eq!(opts.timezone.as_deref(), Some("+08:00"));
}

#[test]
fn it_parses_and_round_trips_endpoints() {
    let url = "mysql://username:password@ignored.example.com:3306/database?endpoints=db1.example.com:3306,db2.example.com:3307";
    let opts = MySqlConnectOptions::from_str(url).unwrap();

    assert_eq!(
        opts.build_url()
            .query_pairs()
            .into_owned()
            .collect::<Vec<_>>(),
        vec![
            ("ssl-mode".to_string(), "PREFERRED".to_string()),
            ("charset".to_string(), "utf8mb4".to_string()),
            ("statement-cache-capacity".to_string(), "100".to_string()),
            (
                "endpoints".to_string(),
                "db1.example.com:3306,db2.example.com:3307".to_string()
            ),
        ]
    );

    // Parsing the rendered URL keeps the same candidate list.
    let round_tripped = MySqlConnectOptions::from_str(opts.build_url().as_str()).unwrap();
    assert_eq!(
        round_tripped
            .build_url()
            .query_pairs()
            .into_owned()
            .find(|(key, _)| key == "endpoints")
            .map(|(_, value)| value),
        Some("db1.example.com:3306,db2.example.com:3307".to_string())
    );
}

#[test]
fn it_parses_and_round_trips_failover_strategy() {
    let url = "mysql://username:password@ignored.example.com:3306/database?endpoints=db1.example.com:3306,db2.example.com:3307&endpoint-strategy=failover";
    let opts = MySqlConnectOptions::from_str(url).unwrap();

    assert_eq!(opts.endpoint_strategy, MySqlEndpointStrategy::FailOver);

    let pairs = opts
        .build_url()
        .query_pairs()
        .into_owned()
        .collect::<Vec<_>>();
    assert!(pairs.contains(&("endpoint-strategy".to_string(), "failover".to_string())));

    // Parsing the rendered URL keeps the explicit strategy.
    let round_tripped = MySqlConnectOptions::from_str(opts.build_url().as_str()).unwrap();
    assert_eq!(
        round_tripped.endpoint_strategy,
        MySqlEndpointStrategy::FailOver
    );
}

#[test]
fn endpoint_strategy_is_case_insensitive_and_order_independent() {
    // The strategy appears before `endpoints`; it must still be validated
    // against the complete parameter set.
    let opts: MySqlConnectOptions = "mysql://user:password@localhost/db?endpoint-strategy=FailOver&endpoints=db.example.com:3306"
        .parse()
        .unwrap();
    assert_eq!(opts.endpoint_strategy, MySqlEndpointStrategy::FailOver);

    let opts: MySqlConnectOptions = "mysql://user:password@localhost/db?endpoints=db.example.com:3306&endpoint-strategy=RoundRobin"
        .parse()
        .unwrap();
    assert_eq!(opts.endpoint_strategy, MySqlEndpointStrategy::RoundRobin);
}

#[test]
fn invalid_endpoint_strategy_is_rejected() {
    let error = MySqlConnectOptions::from_str(
        "mysql://user:password@localhost/db?endpoints=db.example.com:3306&endpoint-strategy=fail-over",
    )
    .unwrap_err();
    assert!(error.to_string().contains("endpoint strategy"), "{error}");
}

#[test]
fn failover_without_endpoints_is_rejected() {
    for url in [
        "mysql://user:password@localhost/db?endpoint-strategy=failover",
        // Also rejected when the strategy parameter comes first.
        "mysql://user:password@localhost/db?endpoint-strategy=failover&socket=/tmp/mysql.sock",
    ] {
        let error = MySqlConnectOptions::from_str(url).unwrap_err();
        assert!(
            error.to_string().contains("requires an explicit"),
            "{error}"
        );
    }

    // Round-robin without a list is a no-op.
    let opts: MySqlConnectOptions =
        "mysql://user:password@localhost/db?endpoint-strategy=round-robin"
            .parse()
            .unwrap();
    assert!(opts.endpoints.is_none());
}

#[test]
fn default_url_does_not_add_endpoint_strategy() {
    let opts = MySqlConnectOptions::from_str(
        "mysql://user:password@localhost/db?endpoints=db.example.com:3306",
    )
    .unwrap();

    assert!(!opts
        .build_url()
        .query_pairs()
        .any(|(key, _)| key.as_ref() == "endpoint-strategy"));
}

#[test]
fn endpoints_are_rejected_with_socket() {
    let error = MySqlConnectOptions::from_str(
        "mysql://user:password@localhost/db?endpoints=db.example.com:3306&socket=/tmp/mysql.sock",
    )
    .unwrap_err();
    assert!(error.to_string().contains("cannot be combined"), "{error}");

    let error = MySqlConnectOptions::from_str(
        "mysql://user:password@localhost/db?socket=/tmp/mysql.sock&endpoints=db.example.com:3306",
    )
    .unwrap_err();
    assert!(error.to_string().contains("cannot be combined"), "{error}");

    let error = MySqlConnectOptions::new()
        .socket("/tmp/mysql.sock")
        .endpoints(["db.example.com:3306"])
        .unwrap_err();
    assert!(error.to_string().contains("cannot be combined"), "{error}");
}

#[test]
fn empty_endpoints_are_rejected() {
    let error =
        MySqlConnectOptions::from_str("mysql://user:password@localhost/db?endpoints=").unwrap_err();
    assert!(error.to_string().contains("empty"), "{error}");
}

#[test]
fn ipv6_url_round_trips() {
    let url = "mysql://username:p%40ssw0rd@[2001:db8::1]:3306/database";

    let opts = MySqlConnectOptions::from_str(url).unwrap();

    assert_eq!(opts.host.original(), "[2001:db8::1]");
    assert_eq!(opts.host.stripped(), "2001:db8::1");

    assert_eq!(
        opts.build_url().as_str(),
        // `build_url()` adds some parameters that weren't in the URL originally,
        // but this should not be harmful
        "mysql://username:p%40ssw0rd@[2001:db8::1]:3306/database?ssl-mode=PREFERRED&charset=utf8mb4&statement-cache-capacity=100"
    )
}
