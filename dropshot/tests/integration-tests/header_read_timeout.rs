// Copyright 2026 Oxide Computer Company

//! Tests for `ConfigDropshot::http1_header_read_timeout_secs`, which bounds how
//! long an HTTP/1 connection may wait for request headers, including the idle
//! time between requests on a keep-alive connection.
//!
//! These tests speak HTTP/1.1 over raw sockets so that they control exactly
//! when bytes are sent and can see exactly when the server closes the
//! connection.

use dropshot::{
    ApiDescription, ConfigDropshot, ConfigTls, HttpError, HttpResponseOk,
    HttpServer, RequestContext, ServerBuilder, endpoint,
};
use slog::{Logger, o};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{self, create_log_context};

/// The timeout configured by most of these tests.
const TIMEOUT_SECS: u32 = 1;

/// When we expect the server to close a connection that has been waiting
/// `TIMEOUT_SECS` for headers.  The window is wide so that the tests don't
/// flake on a busy machine, but it still tells a 1-second timeout apart from
/// an immediate close and from the 30-second default.
const EARLIEST_CLOSE: Duration = Duration::from_millis(800);
const LATEST_CLOSE: Duration = Duration::from_secs(5);

/// Upper bound on any single read, so that a broken server fails the test
/// rather than hanging it.
const READ_LIMIT: Duration = Duration::from_secs(20);

#[endpoint {
    method = GET,
    path = "/ping",
}]
async fn ping(
    _rqctx: RequestContext<()>,
) -> Result<HttpResponseOk<String>, HttpError> {
    Ok(HttpResponseOk("pong".to_string()))
}

#[endpoint {
    method = GET,
    path = "/slow",
}]
async fn slow(
    _rqctx: RequestContext<()>,
) -> Result<HttpResponseOk<String>, HttpError> {
    // Longer than `TIMEOUT_SECS`.
    tokio::time::sleep(Duration::from_secs(2)).await;
    Ok(HttpResponseOk("done".to_string()))
}

fn start_server(
    log: &Logger,
    timeout_secs: u32,
    tls: Option<ConfigTls>,
) -> HttpServer<()> {
    let mut api = ApiDescription::new();
    api.register(ping).unwrap();
    api.register(slow).unwrap();
    let config = ConfigDropshot {
        http1_header_read_timeout_secs: NonZeroU32::new(timeout_secs).unwrap(),
        ..Default::default()
    };
    ServerBuilder::new(api, (), log.clone())
        .config(config)
        .tls(tls)
        .start()
        .unwrap()
}

/// Sends `GET path` on `conn` and returns the status line of the response.
async fn get<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut S,
    path: &str,
) -> String {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    conn.flush().await.unwrap();
    read_response(conn).await
}

/// Reads exactly one response (with a `content-length` body) from `conn` and
/// returns its status line.
async fn read_response<S: AsyncRead + Unpin>(conn: &mut S) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(head_len) =
            buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
        {
            let head = std::str::from_utf8(&buf[..head_len]).unwrap();
            let body_len = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .expect("response has no content-length");
            if buf.len() >= head_len + body_len {
                assert_eq!(buf.len(), head_len + body_len, "extra bytes");
                return head.lines().next().unwrap().to_string();
            }
        }
        let n = tokio::time::timeout(READ_LIMIT, conn.read(&mut chunk))
            .await
            .expect("timed out reading the response")
            .unwrap();
        assert_ne!(n, 0, "connection closed before the response was complete");
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Waits for the server to close `conn` without sending anything, and
/// returns how long that took.
async fn time_until_closed<S: AsyncRead + Unpin>(conn: &mut S) -> Duration {
    let start = Instant::now();
    let mut buf = [0u8; 1024];
    let result = tokio::time::timeout(READ_LIMIT, conn.read(&mut buf))
        .await
        .expect("server did not close the connection");
    let elapsed = start.elapsed();
    match result {
        Ok(0) => (),
        Ok(n) => panic!(
            "expected the connection to close, but read {n} bytes: {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
        // A reset is also a close.  Over TLS, the server closing the socket
        // without a close_notify shows up as an unexpected EOF.
        Err(error) => assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
            ),
            "unexpected error waiting for close: {error}"
        ),
    }
    elapsed
}

fn assert_closed_after_timeout(elapsed: Duration) {
    assert!(
        (EARLIEST_CLOSE..=LATEST_CLOSE).contains(&elapsed),
        "expected the server to close the connection after about \
         {TIMEOUT_SECS}s, but it took {elapsed:?}"
    );
}

#[tokio::test]
async fn test_header_read_timeout_closes_idle_connection() {
    let logctx = create_log_context("header_read_timeout_idle");
    let log = logctx.log.new(o!());
    let server = start_server(&log, TIMEOUT_SECS, None);

    let mut conn = TcpStream::connect(server.local_addr()).await.unwrap();
    assert_eq!(get(&mut conn, "/ping").await, "HTTP/1.1 200 OK");
    assert_closed_after_timeout(time_until_closed(&mut conn).await);

    server.close().await.unwrap();
    logctx.cleanup_successful();
}

#[tokio::test]
async fn test_header_read_timeout_closes_idle_connection_tls() {
    let logctx = create_log_context("header_read_timeout_idle_tls");
    let log = logctx.log.new(o!());
    let (certs, key) = common::generate_tls_key();
    let (serialized_certs, serialized_key) =
        common::tls_key_to_buffer(&certs, &key);
    let tls =
        ConfigTls::AsBytes { certs: serialized_certs, key: serialized_key };
    let server = start_server(&log, TIMEOUT_SECS, Some(tls));

    let mut root_store = rustls::RootCertStore { roots: vec![] };
    root_store.add(certs[certs.len() - 1].clone()).unwrap();
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let tcp = TcpStream::connect(server.local_addr()).await.unwrap();
    let server_name =
        rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut conn = connector.connect(server_name, tcp).await.unwrap();

    assert_eq!(get(&mut conn, "/ping").await, "HTTP/1.1 200 OK");
    assert_closed_after_timeout(time_until_closed(&mut conn).await);

    server.close().await.unwrap();
    logctx.cleanup_successful();
}

#[tokio::test]
async fn test_header_read_timeout_closes_incomplete_headers() {
    let logctx = create_log_context("header_read_timeout_incomplete");
    let log = logctx.log.new(o!());
    let server = start_server(&log, TIMEOUT_SECS, None);

    // Send the request line and then nothing else.
    let mut conn = TcpStream::connect(server.local_addr()).await.unwrap();
    conn.write_all(b"GET /ping HTTP/1.1\r\n").await.unwrap();
    assert_closed_after_timeout(time_until_closed(&mut conn).await);

    server.close().await.unwrap();
    logctx.cleanup_successful();
}

#[tokio::test]
async fn test_header_read_timeout_closes_silent_connection() {
    let logctx = create_log_context("header_read_timeout_silent");
    let log = logctx.log.new(o!());
    let server = start_server(&log, TIMEOUT_SECS, None);

    // Connect and send nothing at all.
    let mut conn = TcpStream::connect(server.local_addr()).await.unwrap();
    assert_closed_after_timeout(time_until_closed(&mut conn).await);

    server.close().await.unwrap();
    logctx.cleanup_successful();
}

#[tokio::test]
async fn test_header_read_timeout_does_not_limit_handlers() {
    let logctx = create_log_context("header_read_timeout_handler");
    let log = logctx.log.new(o!());
    let server = start_server(&log, TIMEOUT_SECS, None);

    // The handler takes 2 seconds, longer than the timeout.  The timeout only
    // applies while waiting for headers, so the response still arrives.
    let mut conn = TcpStream::connect(server.local_addr()).await.unwrap();
    assert_eq!(get(&mut conn, "/slow").await, "HTTP/1.1 200 OK");

    server.close().await.unwrap();
    logctx.cleanup_successful();
}

#[tokio::test]
async fn test_header_read_timeout_restarts_for_each_request() {
    let logctx = create_log_context("header_read_timeout_restarts");
    let log = logctx.log.new(o!());
    let server = start_server(&log, TIMEOUT_SECS, None);

    // Four requests on one connection, 600ms apart.  Each gap is shorter than
    // the timeout but together they are longer, so this only passes if the
    // timer measures the idle time before each request rather than the age
    // of the connection.
    let mut conn = TcpStream::connect(server.local_addr()).await.unwrap();
    for _ in 0..3 {
        assert_eq!(get(&mut conn, "/ping").await, "HTTP/1.1 200 OK");
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    assert_eq!(get(&mut conn, "/ping").await, "HTTP/1.1 200 OK");

    server.close().await.unwrap();
    logctx.cleanup_successful();
}

#[tokio::test]
async fn test_header_read_timeout_largest_value() {
    let logctx = create_log_context("header_read_timeout_largest");
    let log = logctx.log.new(o!());

    // The largest value must not overflow when hyper adds it to the current
    // time, which would panic in every connection task.
    let server = start_server(&log, u32::MAX, None);
    let mut conn = TcpStream::connect(server.local_addr()).await.unwrap();
    assert_eq!(get(&mut conn, "/ping").await, "HTTP/1.1 200 OK");
    assert_eq!(get(&mut conn, "/ping").await, "HTTP/1.1 200 OK");

    server.close().await.unwrap();
    logctx.cleanup_successful();
}
