//! Deterministic tests for the opt-in MySQL endpoint list.
//!
//! All servers are fake MySQL servers bound to `127.0.0.1` ports chosen by the
//! OS. Nothing here needs a real database.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use sqlx::{Connection, Error};
use sqlx_core::connection::ConnectOptions;
use sqlx_core::rt;
use sqlx_mysql::{MySqlConnectOptions, MySqlEndpointStrategy, MySqlSslMode};

/// Initial MySQL 8.0 greeting, taken verbatim from the protocol unit test.
const HANDSHAKE: &[u8] = b"\n8.0.18\x00\x19\x00\x00\x00\x114aB0c\x06g\x00\xff\xff\xff\x02\x00\xff\xc7\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00tL\x03s\x0f[4\rl4. \x00caching_sha2_password\x00";

#[derive(Clone, Copy)]
enum Behavior {
    /// Greet and accept authentication.
    Accept,
    /// Greet and reject authentication with a MySQL ERR packet.
    RejectAuth,
    /// Accept the TCP connection but never send a greeting.
    HangBeforeGreeting,
    /// Greet, then delay the authentication result past the routing budget.
    HangAfterGreeting,
    /// Accept the TCP connection and close it without a greeting.
    CloseBeforeGreeting,
}

struct FakeServer {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
}

fn spawn_server(behavior: Behavior) -> FakeServer {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake MySQL server");
    let addr = listener.local_addr().expect("fake MySQL server address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = accepts.clone();

    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };

            counter.fetch_add(1, Ordering::SeqCst);

            // One handler per connection so that a cancelled client cannot
            // block the next attempt.
            thread::spawn(move || handle_connection(behavior, stream));
        }
    });

    FakeServer { addr, accepts }
}

fn handle_connection(behavior: Behavior, mut stream: TcpStream) {
    match behavior {
        Behavior::HangBeforeGreeting => {
            thread::sleep(Duration::from_secs(10));
            return;
        }
        Behavior::CloseBeforeGreeting => return,
        Behavior::Accept | Behavior::RejectAuth | Behavior::HangAfterGreeting => {}
    }

    write_packet(&mut stream, 0, HANDSHAKE);

    // Wait for the client's HandshakeResponse.
    let Some(_) = read_packet(&mut stream) else {
        return;
    };

    match behavior {
        Behavior::Accept => write_packet(&mut stream, 2, &OK_PACKET),
        Behavior::RejectAuth => write_packet(&mut stream, 2, ERR_PACKET),
        Behavior::HangAfterGreeting => {
            thread::sleep(Duration::from_millis(2_300));
            write_packet(&mut stream, 2, &OK_PACKET);
        }
        Behavior::HangBeforeGreeting | Behavior::CloseBeforeGreeting => unreachable!(),
    }
}

const OK_PACKET: [u8; 7] = [0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
const ERR_PACKET: &[u8] = b"\xff\x15\x04#28000Access denied";

fn write_packet(stream: &mut TcpStream, sequence_id: u8, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("fake MySQL packet fits in u32");
    let mut header = [0u8; 4];
    header[..3].copy_from_slice(&len.to_le_bytes()[..3]);
    header[3] = sequence_id;

    // The peer may have gone away (cancelled connect); a fake server should
    // never panic because of that.
    let _ = stream.write_all(&header);
    let _ = stream.write_all(payload);
    let _ = stream.flush();
}

fn read_packet(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).ok()?;

    let len =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;

    Some(payload)
}

fn endpoint(server: &FakeServer) -> String {
    format!("{}:{}", server.addr.ip(), server.addr.port())
}

fn base_options() -> MySqlConnectOptions {
    MySqlConnectOptions::new()
        .username("test_user")
        .password("test_password")
        .ssl_mode(MySqlSslMode::Disabled)
        // Avoid the post-connect `SET` statement; these tests only exercise
        // connection establishment.
        .pipes_as_concat(false)
        .no_engine_substitution(false)
        .set_names(false)
        .timezone(None::<String>)
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .expect("bind ephemeral port")
        .local_addr()
        .expect("ephemeral address")
        .port()
}

#[sqlx_macros::test]
async fn single_endpoint_behavior_is_unchanged() {
    let server = spawn_server(Behavior::Accept);
    let options = base_options().host("127.0.0.1").port(server.addr.port());

    let conn = options.connect().await.expect("connect");
    drop(conn);

    assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
}

#[sqlx_macros::test]
async fn rotates_the_starting_endpoint_for_each_physical_connection() {
    let first = spawn_server(Behavior::Accept);
    let second = spawn_server(Behavior::Accept);

    let options = base_options()
        .endpoints([endpoint(&first), endpoint(&second)])
        .expect("valid endpoints");

    for _ in 0..3 {
        let conn = options.connect().await.expect("connect");
        drop(conn);
    }

    assert_eq!(first.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 1);
}

#[sqlx_macros::test]
async fn explicit_round_robin_keeps_rotating() {
    let first = spawn_server(Behavior::Accept);
    let second = spawn_server(Behavior::Accept);

    let options = base_options()
        .endpoints([endpoint(&first), endpoint(&second)])
        .expect("valid endpoints")
        .endpoint_strategy(MySqlEndpointStrategy::RoundRobin);

    for _ in 0..4 {
        let conn = options.connect().await.expect("connect");
        drop(conn);
    }

    assert_eq!(first.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 2);
}

#[sqlx_macros::test]
async fn failover_uses_the_first_healthy_endpoint_for_every_new_connection() {
    let first = spawn_server(Behavior::Accept);
    let second = spawn_server(Behavior::Accept);

    let options = base_options()
        .endpoints([endpoint(&first), endpoint(&second)])
        .expect("valid endpoints")
        .endpoint_strategy(MySqlEndpointStrategy::FailOver);

    for _ in 0..3 {
        let conn = options.connect().await.expect("connect");
        drop(conn);
    }

    // Failover has no rotating cursor: the first candidate serves every new
    // physical connection while it is healthy.
    assert_eq!(first.accepts.load(Ordering::SeqCst), 3);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 0);
}

#[sqlx_macros::test]
async fn failover_strategy_may_be_selected_before_the_endpoint_list() {
    let first = spawn_server(Behavior::Accept);
    let second = spawn_server(Behavior::Accept);

    // `endpoint_strategy` is checked only when connecting, so the builder order
    // must not matter.
    let options = base_options()
        .endpoint_strategy(MySqlEndpointStrategy::FailOver)
        .endpoints([endpoint(&first), endpoint(&second)])
        .expect("valid endpoints");

    for _ in 0..2 {
        let conn = options.connect().await.expect("connect");
        drop(conn);
    }

    assert_eq!(first.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 0);
}

#[sqlx_macros::test]
async fn failover_skips_cooling_endpoint_and_tries_it_again_after_expiry() {
    let flaky = spawn_server(Behavior::CloseBeforeGreeting);
    let healthy = spawn_server(Behavior::Accept);

    let options = base_options()
        .endpoints([endpoint(&flaky), endpoint(&healthy)])
        .expect("valid endpoints")
        .endpoint_strategy(MySqlEndpointStrategy::FailOver);

    // The preferred endpoint fails before its greeting, so the connection
    // falls back to the second one.
    options.connect().await.expect("first connect");
    // The preferred endpoint is cooling down: connect straight to the fallback.
    options.connect().await.expect("second connect");
    options.connect().await.expect("third connect");

    assert_eq!(flaky.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(healthy.accepts.load(Ordering::SeqCst), 3);

    rt::sleep(Duration::from_millis(1_100)).await;

    // The cooldown has expired, so the preferred endpoint is tried first again
    // and failed over from on the next new connection.
    options.connect().await.expect("fourth connect");
    assert_eq!(flaky.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(healthy.accepts.load(Ordering::SeqCst), 4);

    // The failed retry cooled it down again; the fallback serves the next
    // connection.
    options.connect().await.expect("fifth connect");
    assert_eq!(flaky.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(healthy.accepts.load(Ordering::SeqCst), 5);
}

#[sqlx_macros::test]
async fn failover_without_endpoints_fails_before_dialing() {
    let server = spawn_server(Behavior::Accept);

    let options = base_options()
        .host("127.0.0.1")
        .port(server.addr.port())
        .endpoint_strategy(MySqlEndpointStrategy::FailOver);

    let error = options.connect().await.unwrap_err();
    assert!(
        error.to_string().contains("requires an explicit"),
        "{error}"
    );

    // The configuration error is raised before any connection attempt.
    assert_eq!(server.accepts.load(Ordering::SeqCst), 0);
}

#[sqlx_macros::test]
async fn round_robin_without_endpoints_is_a_no_op() {
    let server = spawn_server(Behavior::Accept);

    let options = base_options()
        .host("127.0.0.1")
        .port(server.addr.port())
        .endpoint_strategy(MySqlEndpointStrategy::RoundRobin);

    let conn = options.connect().await.expect("connect");
    drop(conn);

    assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
}

#[sqlx_macros::test]
async fn fails_over_to_a_healthy_endpoint() {
    let healthy = spawn_server(Behavior::Accept);
    let dead_port = free_port();

    // The base `host`/`port` is deliberately dead: an explicit endpoint list
    // replaces it rather than adding to it.
    let options = base_options()
        .host("127.0.0.1")
        .port(dead_port)
        .endpoints([format!("127.0.0.1:{dead_port}"), endpoint(&healthy)])
        .expect("valid endpoints");

    let conn = options
        .connect()
        .await
        .expect("fail over to healthy endpoint");
    drop(conn);

    assert_eq!(healthy.accepts.load(Ordering::SeqCst), 1);
}

#[sqlx_macros::test]
async fn server_rejection_does_not_fail_over() {
    let rejecting = spawn_server(Behavior::RejectAuth);
    let healthy = spawn_server(Behavior::Accept);

    let options = base_options()
        .endpoints([endpoint(&rejecting), endpoint(&healthy)])
        .expect("valid endpoints");

    let error = options.connect().await.unwrap_err();

    // The greeting was received, so this is not an endpoint-routing transport
    // failure; the server's rejection must reach the caller unchanged instead
    // of being followed by a connection to the other endpoint.
    assert!(!matches!(error, Error::Io(_)), "{error}");
    assert_eq!(rejecting.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(healthy.accepts.load(Ordering::SeqCst), 0);
}

#[sqlx_macros::test]
async fn cooling_down_endpoint_is_skipped_until_expiry() {
    let flaky = spawn_server(Behavior::CloseBeforeGreeting);
    let healthy = spawn_server(Behavior::Accept);

    let options = base_options()
        .endpoints([endpoint(&flaky), endpoint(&healthy)])
        .expect("valid endpoints");

    // Start at the flaky endpoint: it fails, the healthy one is used.
    options.connect().await.expect("first connect");
    // Start at the healthy endpoint.
    options.connect().await.expect("second connect");
    // Start at the cooling-down endpoint again: it is skipped.
    options.connect().await.expect("third connect");

    assert_eq!(flaky.accepts.load(Ordering::SeqCst), 1);

    rt::sleep(Duration::from_millis(1_100)).await;

    // Start at the healthy endpoint once more.
    options.connect().await.expect("fourth connect");
    // The cooldown has expired, so the flaky endpoint is tried once more.
    options.connect().await.expect("fifth connect");

    assert_eq!(flaky.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(healthy.accepts.load(Ordering::SeqCst), 5);
}

#[sqlx_macros::test]
async fn all_cooling_fails_fast_without_io() {
    let first = spawn_server(Behavior::CloseBeforeGreeting);
    let second = spawn_server(Behavior::CloseBeforeGreeting);

    let options = base_options()
        .endpoints([endpoint(&first), endpoint(&second)])
        .expect("valid endpoints");

    let error = options.connect().await.unwrap_err();
    assert!(error.to_string().contains("failed to connect"), "{error}");
    assert_eq!(first.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 1);

    let started = Instant::now();
    let error = options.connect().await.unwrap_err();
    let elapsed = started.elapsed();

    assert!(error.to_string().contains("cooling down"), "{error}");
    assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    // No new connection attempts were made.
    assert_eq!(first.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 1);
}

#[sqlx_macros::test]
async fn greeting_budget_is_two_seconds_per_candidate_and_five_seconds_total() {
    let first = spawn_server(Behavior::HangBeforeGreeting);
    let second = spawn_server(Behavior::HangBeforeGreeting);
    let third = spawn_server(Behavior::HangBeforeGreeting);

    let options = base_options()
        .endpoints([endpoint(&first), endpoint(&second), endpoint(&third)])
        .expect("valid endpoints");

    let started = Instant::now();
    let error = options.connect().await.unwrap_err();
    let elapsed = started.elapsed();

    assert!(error.to_string().contains("failed to connect"), "{error}");
    assert_eq!(first.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(third.accepts.load(Ordering::SeqCst), 1);

    // Two full per-candidate timeouts plus the remaining part of the five
    // second routing budget. The upper bound catches an unbounded loop.
    assert!(elapsed >= Duration::from_millis(4_500), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

#[sqlx_macros::test]
async fn authentication_is_not_limited_by_the_routing_budget() {
    let server = spawn_server(Behavior::HangAfterGreeting);

    let options = base_options()
        .endpoints([endpoint(&server)])
        .expect("valid endpoints");

    let started = Instant::now();
    let conn = options
        .connect()
        .await
        .expect("authentication may exceed the two second greeting limit");
    let elapsed = started.elapsed();

    assert!(elapsed >= Duration::from_millis(2_000), "{elapsed:?}");
    drop(conn);
}

/// Opt-in smoke test against a real deployment provisioned by the caller.
///
/// Both variables are read from the environment only; no host is compiled in:
///
/// ```text
/// DATABASE_URL='mysql://user:password@ignored.example.com/db' \
/// SQLX_MYSQL_ENDPOINTS='db1.example.com:3306,db2.example.com:3306' \
///   cargo test --test mysql-endpoints live_endpoints -- --ignored --nocapture
/// ```
#[sqlx_macros::test]
#[ignore = "requires DATABASE_URL and SQLX_MYSQL_ENDPOINTS for a real deployment"]
async fn live_endpoints_smoke() {
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let endpoints =
        std::env::var("SQLX_MYSQL_ENDPOINTS").expect("SQLX_MYSQL_ENDPOINTS must be set");

    let options: MySqlConnectOptions = database_url.parse().expect("valid DATABASE_URL");
    let options = options
        .endpoints(endpoints.split(','))
        .expect("valid SQLX_MYSQL_ENDPOINTS");

    let mut conn = options.connect().await.expect("connect through endpoints");
    let one: i64 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut conn)
        .await
        .expect("SELECT 1");
    assert_eq!(one, 1);

    conn.close().await.expect("close");
}

#[sqlx_macros::test]
async fn caller_cancellation_does_not_cool_down_the_endpoint() {
    let server = spawn_server(Behavior::HangAfterGreeting);

    let options = base_options()
        .endpoints([endpoint(&server)])
        .expect("valid endpoints");

    let result = rt::timeout(Duration::from_millis(200), options.connect()).await;
    assert!(result.is_err(), "the caller timeout should fire");

    // If cancellation had been treated as an unhealthy endpoint, this second
    // attempt would fail fast without a new TCP connection.
    let conn = options
        .connect()
        .await
        .expect("cancellation must not cool the endpoint down");
    drop(conn);

    assert!(server.accepts.load(Ordering::SeqCst) >= 2);
}
