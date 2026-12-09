//! Stack Studio: loopback HTTP/SSE server, JSON and embedded assets.

pub mod assets;
pub mod auth;
pub mod http;
pub mod json;
pub mod server;
pub mod state;

pub use assets::Asset;
pub use auth::Token;
pub use http::{HttpError, Request, Response};
pub use json::Value;
pub use server::{ServerConfig, ServerHandle};
pub use state::StudioState;
