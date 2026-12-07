use crate::connection::{MySqlStream, Waiting};
use crate::error::Error;
use crate::net::tls::TlsConfig;
use crate::net::{tls, BufferedSocket, Socket, WithSocket};
use crate::protocol::connect::SslRequest;
use crate::protocol::Capabilities;
use crate::{MySqlConnectOptions, MySqlSslMode};
use std::collections::VecDeque;

struct MapStream {
    server_version: (u16, u16, u16),
    capabilities: Capabilities,
    sequence_id: u8,
    waiting: VecDeque<Waiting>,
}

pub(super) fn maybe_upgrade<'a, S: Socket>(
    stream: MySqlStream<S>,
    options: &'a MySqlConnectOptions,
    endpoint_host: &'a str,
) -> futures_util::future::BoxFuture<'a, Result<MySqlStream, Error>> {
    Box::pin(upgrade(stream, options, endpoint_host))
}

async fn upgrade<S: Socket>(
    mut stream: MySqlStream<S>,
    options: &MySqlConnectOptions,
    endpoint_host: &str,
) -> Result<MySqlStream, Error> {
    let server_supports_tls = stream.capabilities.contains(Capabilities::SSL);

    if matches!(options.ssl_options.ssl_mode, MySqlSslMode::Disabled) || !tls::available() {
        // remove the SSL capability if SSL has been explicitly disabled
        stream.capabilities.remove(Capabilities::SSL);
    }

    // https://www.postgresql.org/docs/12/libpq-ssl.html#LIBPQ-SSL-SSLMODE-STATEMENTS
    match options.ssl_options.ssl_mode {
        MySqlSslMode::Disabled => return Ok(stream.boxed_socket()),

        MySqlSslMode::Preferred => {
            if !tls::available() {
                // Client doesn't support TLS
                tracing::debug!("not performing TLS upgrade: TLS support not compiled in");
                return Ok(stream.boxed_socket());
            }

            if !server_supports_tls {
                // Server doesn't support TLS
                tracing::debug!("not performing TLS upgrade: unsupported by server");
                return Ok(stream.boxed_socket());
            }
        }

        MySqlSslMode::Required | MySqlSslMode::VerifyIdentity | MySqlSslMode::VerifyCa => {
            tls::error_if_unavailable()?;

            if !server_supports_tls {
                // upgrade failed, die
                return Err(Error::Tls("server does not support TLS".into()));
            }
        }
    }

    let connector = if let Some(c) = options.ssl_options.cached_connector.get() {
        c
    } else {
        let tls_config = TlsConfig {
            accept_invalid_certs: !matches!(
                options.ssl_options.ssl_mode,
                MySqlSslMode::VerifyCa | MySqlSslMode::VerifyIdentity
            ),
            accept_invalid_hostnames: !matches!(
                options.ssl_options.ssl_mode,
                MySqlSslMode::VerifyIdentity
            ),
            root_cert_path: options.ssl_options.ssl_ca.as_ref(),
            client_cert_path: options.ssl_options.ssl_client_cert.as_ref(),
            client_key_path: options.ssl_options.ssl_client_key.as_ref(),
        };
        let connector = tls::connector(tls_config).await?;
        options
            .ssl_options
            .cached_connector
            .get_or_init(|| connector)
    };

    // Request TLS upgrade
    stream.write_packet(SslRequest {
        max_packet_size: super::MAX_PACKET_SIZE,
        charset: super::INITIAL_CHARSET,
    })?;

    stream.flush().await?;

    tls::handshake(
        stream.socket.into_inner(),
        tls_server_name(options, endpoint_host),
        connector,
        MapStream {
            server_version: stream.server_version,
            capabilities: stream.capabilities,
            sequence_id: stream.sequence_id,
            waiting: stream.waiting,
        },
    )
    .await
}

/// Pick the name used for TLS SNI and hostname verification.
///
/// An explicitly configured `tls_sni_servername` always wins; otherwise the
/// host of the endpoint that actually accepted the connection is used.
fn tls_server_name<'a>(options: &'a MySqlConnectOptions, endpoint_host: &'a str) -> &'a str {
    options
        .tls_sni_servername
        .as_deref()
        .unwrap_or(endpoint_host)
}

impl WithSocket for MapStream {
    type Output = MySqlStream;

    async fn with_socket<S: Socket>(self, socket: S) -> Self::Output {
        MySqlStream {
            socket: BufferedSocket::new(Box::new(socket)),
            server_version: self.server_version,
            capabilities: self.capabilities,
            sequence_id: self.sequence_id,
            waiting: self.waiting,
            is_tls: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::tls_server_name;
    use crate::MySqlConnectOptions;

    #[test]
    fn tls_uses_the_selected_endpoint_unless_sni_is_explicit() {
        let options = MySqlConnectOptions::new();
        assert_eq!(
            tls_server_name(&options, "db2.example.com"),
            "db2.example.com"
        );

        let options = options.tls_sni_servername("mysql.example.com");
        assert_eq!(
            tls_server_name(&options, "db2.example.com"),
            "mysql.example.com"
        );
    }
}
