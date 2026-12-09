//! Public Studio server contract over real loopback TCP: token, cookie, JSON
//! controls, malformed requests and SSE.

use stack_studio::server::{start, ServerConfig, ServerHandle};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn config() -> ServerConfig {
    ServerConfig {
        port: 0,
        seed: 321,
        open_browser: false,
        tick_ms: 20,
    }
}

fn connect(handle: &ServerHandle) -> TcpStream {
    let mut stream = TcpStream::connect(handle.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = &mut stream;
    stream
}

fn request(handle: &ServerHandle, raw: &str) -> String {
    let mut stream = connect(handle);
    stream.write_all(raw.as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

#[test]
fn token_cookie_controls_and_malformed_http() {
    let handle = start(config()).unwrap();
    let token = handle.token.as_str().to_string();
    let denied = request(
        &handle,
        "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(denied.starts_with("HTTP/1.1 403"));

    let index = request(
        &handle,
        &format!("GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    );
    assert!(index.starts_with("HTTP/1.1 200"));
    assert!(index.contains("Set-Cookie: stack_token="));
    assert!(index.contains("Content-Security-Policy"));
    assert!(index.contains("Stack"));

    let cookie = request(
        &handle,
        &format!(
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: stack_token={token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(cookie.starts_with("HTTP/1.1 200"));
    assert!(cookie.contains("\"nodes\""));
    assert!(cookie.contains("\"scenario\""));

    let no_header = request(
        &handle,
        &format!(
            "POST /api/control?token={token} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{{\"action\":\"pause\"}}"
        ),
    );
    assert!(no_header.starts_with("HTTP/1.1 403"));

    let bad_type = request(
        &handle,
        &format!(
            "POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Stack-Token: {token}\r\nContent-Type: text/plain\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{{\"action\":\"pause\"}}"
        ),
    );
    assert!(bad_type.starts_with("HTTP/1.1 415"));

    let step = request(
        &handle,
        &format!(
            "POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Stack-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: 25\r\nConnection: close\r\n\r\n{{\"action\":\"step\",\"ms\":50}}"
        ),
    );
    assert!(step.starts_with("HTTP/1.1 200"));
    assert!(handle.state().lock().unwrap().simulation().now_us() >= 50_000);

    let malformed = request(
        &handle,
        &format!(
            "POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Stack-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: nope\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(malformed.starts_with("HTTP/1.1 400"));

    let missing = request(
        &handle,
        &format!(
            "GET /assets/missing.js?token={token} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(missing.starts_with("HTTP/1.1 404"));
}

#[test]
fn sse_initial_state_is_streamed() {
    let handle = start(config()).unwrap();
    let token = handle.token.as_str().to_string();
    let mut stream = connect(&handle);
    let raw = format!("GET /api/stream?token={token} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    stream.write_all(raw.as_bytes()).unwrap();
    let mut buffer = [0u8; 8192];
    let mut text = String::new();
    for _ in 0..8 {
        let n = stream.read(&mut buffer).unwrap();
        text.push_str(&String::from_utf8_lossy(&buffer[..n]));
        if text.contains("event: state") {
            break;
        }
    }
    assert!(text.contains("text/event-stream"));
    assert!(text.contains("event: state"));
    assert!(text.contains("\"seed\":321"));
    assert!(handle.active_sse() <= 1);
}
