use crate::common::StatementCache;
use crate::connection::{tls, MySqlConnectionInner, MySqlStream, MAX_PACKET_SIZE};
use crate::error::Error;
use crate::net::{Socket, SocketIntoBox, WithSocket};
use crate::options::endpoints::{
    failover_requires_endpoints, EndpointState, MySqlEndpoint, MySqlEndpointStrategy,
};
use crate::protocol::connect::{
    AuthSwitchRequest, AuthSwitchResponse, Handshake, HandshakeResponse,
};
use crate::protocol::Capabilities;
use crate::{MySqlConnectOptions, MySqlConnection, MySqlSslMode};
use bytes::buf::Buf;
use bytes::Bytes;
use sqlx_core::rt;
use std::error::Error as StdError;
use std::fmt::{self, Display, Formatter};
use std::io;
use std::time::{Duration, Instant};

/// The longest a single endpoint may take to accept a TCP connection and send
/// its initial greeting.
const ENDPOINT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

/// The longest one routing invocation may spend across all candidates.
const ENDPOINT_ROUTE_TIMEOUT: Duration = Duration::from_secs(5);

impl MySqlConnection {
    pub(crate) async fn establish(options: &MySqlConnectOptions) -> Result<Self, Error> {
        // A typed builder may call `endpoint_strategy` before `endpoints`, so
        // the requirement is enforced here, before any dialing happens.
        if options.endpoint_strategy == MySqlEndpointStrategy::FailOver
            && options.endpoints.is_none()
        {
            return Err(failover_requires_endpoints());
        }

        if options.endpoints.is_some() && options.socket.is_some() {
            return Err(Error::Configuration(Box::new(io::Error::new(
                io::ErrorKind::InvalidInput,
                "`endpoints` cannot be combined with `socket`",
            ))));
        }

        let do_handshake = DoHandshake::new(options)?;

        let stream = if let Some(path) = &options.socket {
            crate::net::connect_uds(path, do_handshake).await??
        } else if let Some(endpoints) = &options.endpoints {
            let (stream, handshake, endpoint) = receive_routed_greeting(options, endpoints).await?;
            complete_handshake(options, endpoint.host.stripped(), stream, handshake).await?
        } else {
            crate::net::connect_tcp((&options.host).into(), options.port, do_handshake).await??
        };

        Ok(Self {
            inner: Box::new(MySqlConnectionInner {
                stream,
                transaction_depth: 0,
                status_flags: Default::default(),
                cache_statement: StatementCache::new(options.statement_cache_capacity),
                log_settings: options.log_settings.clone(),
            }),
        })
    }
}

/// A failure that happened before a valid server greeting was received.
enum GreetingError {
    /// An endpoint-local transport failure. The endpoint may be retried later
    /// (after a cooldown) and another candidate may be tried now.
    Transport(Error),

    /// A server error or malformed data. Do not try another endpoint.
    Fatal(Error),
}

impl GreetingError {
    fn into_error(self) -> Error {
        match self {
            Self::Transport(error) | Self::Fatal(error) => error,
        }
    }
}

/// Try the configured endpoints until one sends a valid greeting.
///
/// Authentication and connection initialization are deliberately performed
/// after the routing loop, without the per-candidate/per-invocation routing
/// timeouts: once a greeting has been accepted, an error must be returned to
/// the caller rather than hidden by trying another node.
async fn receive_routed_greeting<'a>(
    options: &MySqlConnectOptions,
    endpoints: &'a EndpointState,
) -> Result<(MySqlStream, Handshake, &'a MySqlEndpoint), Error> {
    let deadline = Instant::now() + ENDPOINT_ROUTE_TIMEOUT;
    let plan = endpoints.plan(options.endpoint_strategy);
    let skipped = endpoints.endpoint_count() - plan.len();

    if plan.is_empty() {
        return Err(route_error(
            endpoints.endpoint_count(),
            skipped,
            Vec::new(),
            true,
        ));
    }

    let mut failures = Vec::new();

    for index in plan {
        let endpoint = &endpoints.endpoints()[index];
        let remaining = deadline.saturating_duration_since(Instant::now());

        if remaining.is_zero() {
            break;
        }

        let attempt_timeout = std::cmp::min(remaining, ENDPOINT_ATTEMPT_TIMEOUT);

        match rt::timeout(attempt_timeout, connect_and_greet(options, endpoint)).await {
            // A valid greeting was received. From here on, errors are fatal
            // for this connection attempt and are not retried elsewhere.
            Ok(Ok((stream, handshake))) => return Ok((stream, handshake, endpoint)),

            Ok(Err(GreetingError::Transport(error))) => {
                endpoints.cool_down(index);
                failures.push((endpoint.authority(), error));
            }

            Ok(Err(GreetingError::Fatal(error))) => return Err(error),

            Err(_) => {
                endpoints.cool_down(index);
                failures.push((
                    endpoint.authority(),
                    Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "timed out waiting for a MySQL greeting from `{}`",
                            endpoint.authority()
                        ),
                    )),
                ));
            }
        }
    }

    Err(route_error(
        endpoints.endpoint_count(),
        skipped,
        failures,
        false,
    ))
}

/// Dial one endpoint and read (but do not answer) its initial greeting.
///
/// The caller wraps this in the routing timeout. On the `async-io` runtimes,
/// DNS resolution runs on a blocking executor and may outlive the timeout, but
/// the connection attempt itself is dropped and never used.
async fn connect_and_greet(
    options: &MySqlConnectOptions,
    endpoint: &MySqlEndpoint,
) -> Result<(MySqlStream, Handshake), GreetingError> {
    let socket = crate::net::connect_tcp((&endpoint.host).into(), endpoint.port, SocketIntoBox)
        .await
        .map_err(classify_transport_error)?;

    receive_greeting(MySqlStream::with_socket(options, socket)).await
}

async fn receive_greeting<S: Socket>(
    mut stream: MySqlStream<S>,
) -> Result<(MySqlStream<S>, Handshake), GreetingError> {
    let packet = stream
        .recv_packet()
        .await
        .map_err(classify_greeting_error)?;

    let handshake: Handshake = packet.decode().map_err(GreetingError::Fatal)?;

    let mut server_version = handshake.server_version.split('.');

    let server_version_major: u16 = server_version
        .next()
        .unwrap_or_default()
        .parse()
        .unwrap_or(0);

    let server_version_minor: u16 = server_version
        .next()
        .unwrap_or_default()
        .parse()
        .unwrap_or(0);

    let server_version_patch: u16 = server_version
        .next()
        .unwrap_or_default()
        .parse()
        .unwrap_or(0);

    stream.server_version = (
        server_version_major,
        server_version_minor,
        server_version_patch,
    );

    stream.capabilities &= handshake.server_capabilities;
    stream.capabilities |= Capabilities::PROTOCOL_41;

    Ok((stream, handshake))
}

fn classify_transport_error(error: Error) -> GreetingError {
    match error {
        Error::Io(error) if is_retryable_transport_error(&error) => {
            GreetingError::Transport(Error::Io(error))
        }
        other => GreetingError::Fatal(other),
    }
}

fn classify_greeting_error(error: Error) -> GreetingError {
    match error {
        Error::Io(error) if is_retryable_transport_error(&error) => {
            GreetingError::Transport(Error::Io(error))
        }
        // A database error here is an explicit server rejection (for example,
        // "host is blocked") and malformed packets are protocol errors. Trying
        // another node would only hide the real failure.
        other => GreetingError::Fatal(other),
    }
}

/// Errors that are endpoint-local and safe to fail over on.
///
/// Everything happened while dialing or before a greeting was accepted, so no
/// statement was sent. Cancellation and unknown error kinds are handled by the
/// caller and never reach this predicate.
fn is_retryable_transport_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::NotConnected
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::NotFound
            // DNS resolution failures are reported as `Other` on some
            // platforms. They are still pre-greeting and endpoint-local.
            | io::ErrorKind::Other
    )
}

fn route_error(
    configured: usize,
    skipped: usize,
    failures: Vec<(String, Error)>,
    all_cooling: bool,
) -> Error {
    Error::Io(io::Error::new(
        // Deliberately not `ConnectionRefused`: the connection pool treats that
        // kind as transient and would retry the entire endpoint set in a loop.
        // One routing invocation has already tried every eligible candidate.
        io::ErrorKind::ConnectionAborted,
        AllEndpointsFailed {
            configured,
            skipped,
            failures,
            all_cooling,
        },
    ))
}

#[derive(Debug)]
struct AllEndpointsFailed {
    configured: usize,
    skipped: usize,
    failures: Vec<(String, Error)>,
    all_cooling: bool,
}

impl Display for AllEndpointsFailed {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.all_cooling {
            write!(
                f,
                "all {} configured MySQL endpoint(s) are cooling down after recent transport failures",
                self.configured
            )
        } else if self.failures.is_empty() {
            write!(
                f,
                "the MySQL endpoint routing budget expired before any of {} configured endpoint(s) could be attempted",
                self.configured
            )
        } else {
            write!(
                f,
                "failed to connect to any of {} configured MySQL endpoint(s)",
                self.configured
            )?;

            if self.skipped > 0 {
                write!(f, " ({} skipped while cooling down)", self.skipped)?;
            }

            write!(f, ":")?;

            for (index, (endpoint, error)) in self.failures.iter().enumerate() {
                if index > 0 {
                    write!(f, ";")?;
                }

                write!(f, " {endpoint}: {error}")?;
            }

            Ok(())
        }
    }
}

impl StdError for AllEndpointsFailed {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self.failures.first() {
            Some((_, error)) => Some(error),
            None => None,
        }
    }
}

struct DoHandshake<'a> {
    options: &'a MySqlConnectOptions,
}

impl<'a> DoHandshake<'a> {
    fn new(options: &'a MySqlConnectOptions) -> Result<Self, Error> {
        if options.enable_cleartext_plugin
            && matches!(
                options.ssl_options.ssl_mode,
                MySqlSslMode::Disabled | MySqlSslMode::Preferred
            )
        {
            log::warn!("Security warning: sending cleartext passwords without requiring SSL");
        }

        Ok(Self { options })
    }

    async fn do_handshake<S: Socket>(self, socket: S) -> Result<MySqlStream, Error> {
        let DoHandshake { options } = self;

        let stream = MySqlStream::with_socket(options, socket);
        let (stream, handshake) = receive_greeting(stream)
            .await
            .map_err(GreetingError::into_error)?;

        complete_handshake(options, options.host.stripped(), stream, handshake).await
    }
}

/// TLS upgrade, authentication, and the tail of the MySQL connection phase.
///
/// `server_name` is the host of the endpoint that actually sent the greeting;
/// it is used for TLS SNI and hostname verification unless an explicit
/// `tls-sni-servername` was configured.
async fn complete_handshake<S: Socket>(
    options: &MySqlConnectOptions,
    server_name: &str,
    stream: MySqlStream<S>,
    handshake: Handshake,
) -> Result<MySqlStream, Error> {
    let stream = tls::maybe_upgrade(stream, options, server_name).await?;
    authenticate(options, stream, handshake).await
}

async fn authenticate(
    options: &MySqlConnectOptions,
    mut stream: MySqlStream,
    handshake: Handshake,
) -> Result<MySqlStream, Error> {
    let mut plugin = handshake.auth_plugin;
    let mut nonce = handshake.auth_plugin_data;

    let auth_response = if let (Some(plugin), Some(password)) = (plugin, &options.password) {
        Some(plugin.scramble(&mut stream, password, &nonce).await?)
    } else {
        None
    };

    stream.write_packet(HandshakeResponse {
        charset: super::INITIAL_CHARSET,
        max_packet_size: MAX_PACKET_SIZE,
        username: &options.username,
        database: options.database.as_deref(),
        auth_plugin: plugin,
        auth_response: auth_response.as_deref(),
    })?;

    stream.flush().await?;

    loop {
        let packet = stream.recv_packet().await?;
        match packet[0] {
            0x00 => {
                let _ok = packet.ok()?;

                break;
            }

            0xfe => {
                let switch: AuthSwitchRequest =
                    packet.decode_with(options.enable_cleartext_plugin)?;

                plugin = Some(switch.plugin);
                nonce = switch.data.chain(Bytes::new());

                let response = switch
                    .plugin
                    .scramble(
                        &mut stream,
                        options.password.as_deref().unwrap_or_default(),
                        &nonce,
                    )
                    .await?;

                stream.write_packet(AuthSwitchResponse(response))?;
                stream.flush().await?;
            }

            id => {
                if let (Some(plugin), Some(password)) = (plugin, &options.password) {
                    if plugin.handle(&mut stream, packet, password, &nonce).await? {
                        // plugin signaled authentication is ok
                        break;
                    }

                    // plugin signaled to continue authentication
                } else {
                    return Err(err_protocol!(
                        "unexpected packet 0x{:02x} during authentication",
                        id
                    ));
                }
            }
        }
    }

    Ok(stream)
}

impl WithSocket for DoHandshake<'_> {
    type Output = Result<MySqlStream, Error>;

    async fn with_socket<S: Socket>(self, socket: S) -> Self::Output {
        self.do_handshake(socket).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pre_greeting_transport_errors_are_retryable() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::TimedOut,
            io::ErrorKind::NotConnected,
            io::ErrorKind::AddrNotAvailable,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::NetworkDown,
            io::ErrorKind::NotFound,
            io::ErrorKind::Other,
        ] {
            assert!(
                is_retryable_transport_error(&io::Error::from(kind)),
                "{kind:?} should be retryable"
            );
        }

        for kind in [
            io::ErrorKind::InvalidData,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Unsupported,
        ] {
            assert!(
                !is_retryable_transport_error(&io::Error::from(kind)),
                "{kind:?} should not be retryable"
            );
        }
    }

    #[test]
    fn all_down_error_does_not_look_transient_to_the_pool() {
        let error = route_error(2, 0, Vec::new(), true);

        match error {
            Error::Io(error) => {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
                assert!(error.to_string().contains("cooling down"));
            }
            other => panic!("expected an I/O error, got {other:?}"),
        }
    }
}
