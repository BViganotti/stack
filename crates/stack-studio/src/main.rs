//! Stack Studio launcher. Starts the loopback server, opens the browser and
//! waits. No CLI subcommands, no interactive terminal prompts.

use stack_studio::server::{self, ServerConfig};

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
}

fn main() -> std::process::ExitCode {
    let seed = env_u64("STACK_SEED").unwrap_or(0x5eed_1234);
    let port = env_u64("STACK_PORT").unwrap_or(0) as u16;
    let config = ServerConfig {
        port,
        seed,
        open_browser: true,
        tick_ms: 100,
    };
    match server::start(config) {
        Ok(handle) => {
            let url = handle.url();
            println!("Stack Studio listening on {url}");
            server::open_browser(&url);
            handle.wait();
            std::process::ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Stack Studio could not start: {err}");
            std::process::ExitCode::from(1)
        }
    }
}
