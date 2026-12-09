//! Assets compiled into the Studio binary. There is no disk or CDN access at
//! runtime.

/// One embedded asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asset {
    /// Response content type.
    pub mime: &'static str,
    /// Asset bytes.
    pub bytes: &'static [u8],
}

/// The Studio shell.
pub const INDEX_HTML: &str = include_str!("../../../assets/index.html");
/// Styles (no external fonts).
pub const STYLE_CSS: &str = include_str!("../../../assets/style.css");
/// Original browser application.
pub const APP_JS: &str = include_str!("../../../assets/app.js");

/// Resolves an embedded asset path.
pub fn get(path: &str) -> Option<Asset> {
    match path {
        "/" | "/index.html" => Some(Asset {
            mime: "text/html; charset=utf-8",
            bytes: INDEX_HTML.as_bytes(),
        }),
        "/assets/style.css" => Some(Asset {
            mime: "text/css; charset=utf-8",
            bytes: STYLE_CSS.as_bytes(),
        }),
        "/assets/app.js" => Some(Asset {
            mime: "text/javascript; charset=utf-8",
            bytes: APP_JS.as_bytes(),
        }),
        _ => None,
    }
}

/// Stable build-facing version string (not a network call).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_assets_resolve_with_bounded_mime() {
        let index = get("/").unwrap();
        assert!(index.mime.starts_with("text/html"));
        assert!(index.bytes.len() > 100);
        assert!(get("/assets/style.css")
            .unwrap()
            .mime
            .starts_with("text/css"));
        assert!(get("/assets/app.js")
            .unwrap()
            .mime
            .starts_with("text/javascript"));
        assert!(get("/etc/passwd").is_none());
        assert!(get("/../Cargo.toml").is_none());
    }

    #[test]
    fn version_is_non_empty() {
        assert!(!VERSION.is_empty());
    }
}
