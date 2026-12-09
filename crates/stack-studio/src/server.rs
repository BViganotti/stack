//! Loopback HTTP/SSE Studio server with a capability token.

use crate::assets;
use crate::auth::{token_from_cookie, Token};
use crate::http::{self, HttpError, Request, Response};
use crate::json::Value;
use crate::state::StudioState;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Maximum concurrent HTTP connections.
pub const MAX_CONNECTIONS: usize = 32;
/// Maximum concurrent SSE clients.
pub const MAX_SSE_CLIENTS: usize = 6;

/// Server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Bind port; 0 chooses a free port.
    pub port: u16,
    /// Demo seed.
    pub seed: u64,
    /// Open the default browser after binding.
    pub open_browser: bool,
    /// Background simulation tick in milliseconds.
    pub tick_ms: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            port: 0,
            seed: 0x5eed_1234,
            open_browser: true,
            tick_ms: 100,
        }
    }
}

/// A running Studio server.
pub struct ServerHandle {
    /// Bound address.
    pub addr: SocketAddr,
    /// Capability token.
    pub token: Token,
    state: Arc<Mutex<StudioState>>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<std::thread::JoinHandle<()>>,
    tick_thread: Option<std::thread::JoinHandle<()>>,
    active_sse: Arc<AtomicUsize>,
}

impl ServerHandle {
    /// Capability URL including the token.
    pub fn url(&self) -> String {
        format!("http://{}/?token={}", self.addr, self.token.as_str())
    }

    /// Shared state for tests.
    pub fn state(&self) -> &Arc<Mutex<StudioState>> {
        &self.state
    }

    /// Number of active SSE clients.
    pub fn active_sse(&self) -> usize {
        self.active_sse.load(Ordering::SeqCst)
    }

    /// Stops the server and joins threads.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.tick_thread.take() {
            let _ = thread.join();
        }
    }

    /// Blocks until the accept loop stops. Used by the launcher.
    pub fn wait(mut self) {
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Binds, starts the event/ticker threads and returns a handle. Does not open
/// the browser; callers decide that.
pub fn start(config: ServerConfig) -> std::io::Result<ServerHandle> {
    let listener = TcpListener::bind(("127.0.0.1", config.port))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let token = Token::generate();
    let state = Arc::new(Mutex::new(
        StudioState::new(config.seed)
            .map_err(|err| std::io::Error::other(format!("simulation: {err}")))?,
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let active_sse = Arc::new(AtomicUsize::new(0));

    let tick_state = Arc::clone(&state);
    let tick_stop = Arc::clone(&stop);
    let tick_ms = config.tick_ms.max(10);
    let tick_thread = std::thread::Builder::new()
        .name("stack-studio-ticker".to_string())
        .spawn(move || {
            while !tick_stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(tick_ms));
                if tick_stop.load(Ordering::Relaxed) {
                    break;
                }
                let mut state = lock(&tick_state);
                state.tick(tick_ms);
            }
        })?;

    let accept_state = Arc::clone(&state);
    let accept_stop = Arc::clone(&stop);
    let accept_token = token.clone();
    let accept_sse = Arc::clone(&active_sse);
    let accept_thread = std::thread::Builder::new()
        .name("stack-studio-http".to_string())
        .spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            while !accept_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let current = active.fetch_add(1, Ordering::SeqCst);
                        if current >= MAX_CONNECTIONS {
                            active.fetch_sub(1, Ordering::SeqCst);
                            let _ = write_response(
                                stream,
                                &Response::text(429, "too many connections"),
                            );
                            continue;
                        }
                        let state = Arc::clone(&accept_state);
                        let stop = Arc::clone(&accept_stop);
                        let token = accept_token.clone();
                        let active_clone = Arc::clone(&active);
                        let sse = Arc::clone(&accept_sse);
                        let _ = std::thread::Builder::new()
                            .name("stack-studio-client".to_string())
                            .spawn(move || {
                                serve_connection(stream, token, state, stop, sse);
                                active_clone.fetch_sub(1, Ordering::SeqCst);
                            });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })?;

    Ok(ServerHandle {
        addr,
        token,
        state,
        stop,
        accept_thread: Some(accept_thread),
        tick_thread: Some(tick_thread),
        active_sse,
    })
}

fn lock(state: &Arc<Mutex<StudioState>>) -> MutexGuard<'_, StudioState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn serve_connection(
    mut stream: TcpStream,
    token: Token,
    state: Arc<Mutex<StudioState>>,
    stop: Arc<AtomicBool>,
    active_sse: Arc<AtomicUsize>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let request = match http::parse(&mut stream) {
        Ok(request) => request,
        Err(err) => {
            let status = match err {
                HttpError::BodyTooLarge => 413,
                HttpError::TooManyHeaders | HttpError::HeaderTooLarge => 431,
                _ => 400,
            };
            let _ = write_response(stream, &Response::text(status, &err.to_string()));
            return;
        }
    };
    if request.path == "/favicon.ico" {
        let _ = write_response(stream, &Response::empty(204));
        return;
    }
    if !authorized(&request, &token, false) {
        let _ = write_response(stream, &Response::text(403, "invalid or missing token"));
        return;
    }
    if request.path == "/api/stream" && request.method == "GET" {
        if active_sse.fetch_add(1, Ordering::SeqCst) >= MAX_SSE_CLIENTS {
            active_sse.fetch_sub(1, Ordering::SeqCst);
            let _ = write_response(stream, &Response::text(429, "too many streams"));
            return;
        }
        stream_events(stream, state, stop);
        active_sse.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let response = route(&request, &token, &state);
    let _ = write_response(stream, &response);
}

fn authorized(request: &Request, token: &Token, header_only: bool) -> bool {
    if let Some(value) = request.header("x-stack-token") {
        if token.verify(value) {
            return true;
        }
    }
    if header_only {
        return false;
    }
    if let Some(value) = request.param("token") {
        if token.verify(value) {
            return true;
        }
    }
    if let Some(cookie) = request.header("cookie") {
        if let Some(value) = token_from_cookie(cookie) {
            if token.verify(value) {
                return true;
            }
        }
    }
    false
}

fn route(request: &Request, token: &Token, state: &Arc<Mutex<StudioState>>) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => Response::html(assets::INDEX_HTML)
            .header("Set-Cookie", &token.cookie_header()),
        ("GET", path) if path.starts_with("/assets/") => match assets::get(path) {
            Some(asset) => {
                let mut response = Response::new(200, asset.mime, asset.bytes.to_vec());
                response
                    .headers
                    .push(("Set-Cookie".to_string(), token.cookie_header()));
                response
            }
            None => Response::text(404, "asset not found"),
        },
        ("GET", "/api/state") => Response::json(&lock(state).snapshot(260)),
        ("POST", "/api/control") => {
            if !authorized(request, token, true) {
                return Response::text(403, "control requires x-stack-token");
            }
            if !request.is_json() {
                return Response::text(415, "application/json required");
            }
            let Ok(value) = request.json() else {
                return Response::text(400, "invalid JSON body");
            };
            let mut studio = lock(state);
            match apply_control(&mut studio, &value) {
                Ok(()) => Response::json(&studio.snapshot(260))
                    .header("Set-Cookie", &token.cookie_header()),
                Err(message) => Response::text(400, message),
            }
        }
        ("GET", "/api/health") => Response::json(&Value::object([
            ("ok", Value::Bool(true)),
            ("version", Value::String(assets::VERSION.to_string())),
        ])),
        (_, "/api/control") => Response::text(405, "method not allowed"),
        (_, path) if path.starts_with("/api/") => Response::text(404, "unknown API route"),
        _ => Response::text(404, "not found"),
    }
}

fn apply_control(state: &mut StudioState, value: &Value) -> Result<(), &'static str> {
    let action = value
        .get("action")
        .and_then(Value::as_str)
        .ok_or("missing action")?;
    match action {
        "play" => state.set_playing(true),
        "pause" => state.set_playing(false),
        "step" => {
            let ms = value
                .get("ms")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .clamp(1, 2_000);
            state.step_ms(ms);
        }
        "reset" => {
            let seed = value.get("seed").and_then(Value::as_u64).unwrap_or(0);
            state.reset(seed);
        }
        "speed" => {
            let percent = value
                .get("percent")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .clamp(10, 800) as u32;
            state.set_speed(percent);
        }
        "link" => {
            let link = value
                .get("link")
                .and_then(Value::as_u64)
                .ok_or("missing link id")? as u32;
            if let Some(up) = value.get("up").and_then(Value::as_bool) {
                state.set_link_up(link, up).map_err(|_| "bad link")?;
            }
            if let Some(ppm) = value.get("loss_ppm").and_then(Value::as_u64) {
                state
                    .set_link_loss(link, ppm.min(1_000_000) as u32)
                    .map_err(|_| "bad link")?;
            }
        }
        _ => return Err("unknown action"),
    }
    Ok(())
}

fn write_response(mut stream: TcpStream, response: &Response) -> std::io::Result<()> {
    stream.write_all(&response.encode())?;
    stream.flush()
}

fn stream_events(
    mut stream: TcpStream,
    state: Arc<Mutex<StudioState>>,
    stop: Arc<AtomicBool>,
) {
    let headers = "HTTP/1.1 200 OK\r\n\
Content-Type: text/event-stream; charset=utf-8\r\n\
Cache-Control: no-cache, no-store\r\n\
Connection: keep-alive\r\n\
X-Content-Type-Options: nosniff\r\n\
X-Frame-Options: DENY\r\n\
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
\r\n\
retry: 1000\n\n";
    if stream.write_all(headers.as_bytes()).is_err() {
        return;
    }
    let _ = stream.flush();
    let start = std::time::Instant::now();
    let mut last_version = u64::MAX;
    let mut last_heartbeat = std::time::Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if start.elapsed() > Duration::from_secs(900) {
            break;
        }
        let (version, json) = {
            let studio = lock(&state);
            (studio.version(), studio.snapshot(120).to_string())
        };
        if version != last_version {
            last_version = version;
            let frame = format!("id: {version}\nevent: state\ndata: {json}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() {
                break;
            }
            if stream.flush().is_err() {
                break;
            }
        }
        if last_heartbeat.elapsed() >= Duration::from_secs(15) {
            last_heartbeat = std::time::Instant::now();
            if stream.write_all(b": heartbeat\n\n").is_err() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

/// Opens the default browser, unless `STACK_NO_OPEN` is set.
pub fn open_browser(url: &str) {
    if std::env::var_os("STACK_NO_OPEN").is_some() {
        return;
    }
    #[cfg(target_os = "macos")]
    let command = "open";
    #[cfg(target_os = "windows")]
    let command = "cmd";
    #[cfg(all(unix, not(target_os = "macos")))]
    let command = "xdg-open";
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new(command);
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut cmd = std::process::Command::new(command);
        cmd.args(["/C", "start", ""]);
        cmd
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = std::process::Command::new(command);
    let _ = cmd.arg(url).spawn();
}

/// Reads one raw HTTP response for tests and small clients.
pub fn read_response(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    stream.read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ServerConfig {
        ServerConfig {
            port: 0,
            seed: 42,
            open_browser: false,
            tick_ms: 20,
        }
    }

    fn connect(handle: &ServerHandle) -> TcpStream {
        let stream = TcpStream::connect(handle.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    }

    fn request(handle: &ServerHandle, method: &str, path: &str, extra: &str, body: &str) -> String {
        let mut stream = connect(handle);
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(raw.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn requires_token_and_serves_assets() {
        let handle = start(config()).unwrap();
        let token = handle.token.as_str().to_string();
        let denied = request(&handle, "GET", "/api/state", "", "");
        assert!(denied.starts_with("HTTP/1.1 403"));

        let ok = request(&handle, "GET", &format!("/api/state?token={token}"), "", "");
        assert!(ok.starts_with("HTTP/1.1 200"));
        assert!(ok.contains("Content-Security-Policy"));
        assert!(ok.contains("\"scenario\":\"dhcp-dns-lossy-transfer\""));

        let index = request(
            &handle,
            "GET",
            &format!("/?token={token}"),
            "",
            "",
        );
        assert!(index.starts_with("HTTP/1.1 200"));
        assert!(index.contains("Set-Cookie: stack_token="));
        assert!(index.contains("app.js"));

        let css = request(
            &handle,
            "GET",
            &format!("/assets/style.css?token={token}"),
            "",
            "",
        );
        assert!(css.starts_with("HTTP/1.1 200"));
        assert!(css.contains("text/css"));
    }

    #[test]
    fn control_requires_json_and_header_token() {
        let handle = start(config()).unwrap();
        let token = handle.token.as_str().to_string();
        let body = r#"{"action":"step","ms":50}"#;
        let no_header = request(
            &handle,
            "POST",
            &format!("/api/control?token={token}"),
            "Content-Type: application/json\r\n",
            body,
        );
        assert!(no_header.starts_with("HTTP/1.1 403"));

        let wrong_type = request(
            &handle,
            "POST",
            "/api/control",
            &format!("X-Stack-Token: {token}\r\nContent-Type: text/plain\r\n"),
            body,
        );
        assert!(wrong_type.starts_with("HTTP/1.1 415"));

        let ok = request(
            &handle,
            "POST",
            "/api/control",
            &format!("X-Stack-Token: {token}\r\nContent-Type: application/json\r\n"),
            body,
        );
        assert!(ok.starts_with("HTTP/1.1 200"));
        assert!(ok.contains("\"time_us\""));
        assert!(handle.state().lock().unwrap().simulation().now_us() >= 50_000);
    }

    #[test]
    fn control_actions_and_errors() {
        let handle = start(config()).unwrap();
        let token = handle.token.as_str().to_string();
        let post = |body: &str| {
            request(
                &handle,
                "POST",
                "/api/control",
                &format!("X-Stack-Token: {token}\r\nContent-Type: application/json\r\n"),
                body,
            )
        };
        assert!(post(r#"{"action":"speed","percent":1000}"#).contains("\"speed\":800"));
        assert!(post(r#"{"action":"link","link":1,"up":false,"loss_ppm":123}"#).contains("\"up\":false"));
        assert!(post(r#"{"action":"reset","seed":77}"#).contains("\"seed\":77"));
        assert!(post(r#"{"action":"nope"}"#).starts_with("HTTP/1.1 400"));
        assert!(post("not json").starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn sse_sends_initial_snapshot() {
        let handle = start(config()).unwrap();
        let token = handle.token.as_str().to_string();
        let mut stream = connect(&handle);
        let raw = format!(
            "GET /api/stream?token={token} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        );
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
        assert!(text.contains("200 OK"));
        assert!(text.contains("text/event-stream"));
        assert!(text.contains("event: state"));
        assert!(text.contains("\"nodes\""));
    }
}
