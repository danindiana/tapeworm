//! User configuration loaded from `<config_dir>/tapeworm/config.toml`.
//! All fields are optional — missing keys fall back to compiled-in defaults.
//! Unknown fields are rejected so `tapeworm config validate` catches typos.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default)]
    pub(crate) ollama: OllamaConfig,
    #[serde(default)]
    pub(crate) display: DisplayConfig,
    #[serde(default)]
    pub(crate) privacy: PrivacyConfig,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OllamaConfig {
    #[serde(default = "default_ollama_url")]
    pub(crate) url: String,
    #[serde(default = "default_ollama_model")]
    pub(crate) model: String,
    /// Embed each command inline during `record` (requires Ollama to be reachable).
    #[serde(default)]
    pub(crate) auto_embed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DisplayConfig {
    #[serde(default = "default_log_limit")]
    pub(crate) log_limit: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrivacyConfig {
    /// Directory prefixes whose commands are never recorded (supports leading `~/`).
    #[serde(default)]
    pub(crate) exclude_paths: Vec<String>,
    /// Case-sensitive substrings: commands containing any of these are never recorded.
    #[serde(default)]
    pub(crate) exclude_patterns: Vec<String>,
}

impl PrivacyConfig {
    /// Returns true if a command run in `cwd` should be skipped based on privacy rules.
    pub(crate) fn should_exclude(&self, cmd: &str, cwd: &str) -> bool {
        let home = dirs::home_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let cwd_path = Path::new(cwd);

        for raw_dir in &self.exclude_paths {
            let trimmed = raw_dir.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
                if !home.is_empty() {
                    format!("{home}/{rest}")
                } else {
                    trimmed.to_string()
                }
            } else if trimmed == "~" && !home.is_empty() {
                home.clone()
            } else {
                trimmed.to_string()
            };
            if cwd_path.starts_with(Path::new(&expanded)) {
                return true;
            }
        }

        for pat in &self.exclude_patterns {
            if !pat.is_empty() && cmd.contains(pat.as_str()) {
                return true;
            }
        }

        false
    }
}

fn default_ollama_url() -> String {
    crate::embed::DEFAULT_URL.to_string()
}
fn default_ollama_model() -> String {
    crate::embed::DEFAULT_MODEL.to_string()
}
fn default_log_limit() -> usize {
    50
}

impl Default for OllamaConfig {
    fn default() -> Self {
        Self {
            url: default_ollama_url(),
            model: default_ollama_model(),
            auto_embed: false,
        }
    }
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            log_limit: default_log_limit(),
        }
    }
}

pub(crate) fn config_path() -> PathBuf {
    let mut p = dirs::config_local_dir().unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".config")
    });
    p.push("tapeworm");
    p.push("config.toml");
    p
}

/// Load config from disk. Missing file → default config (never an error).
pub(crate) fn load() -> Config {
    let path = config_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Config::default();
    };
    match toml::from_str::<Config>(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "tapeworm: warning: could not parse config at {}: {}",
                path.display(),
                e
            );
            Config::default()
        }
    }
}

/// Severity of a validation issue.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Severity {
    Error,
    Warning,
}

/// A single validation issue with its severity and message.
#[derive(Debug, Clone)]
pub(crate) struct Issue {
    pub(crate) severity: Severity,
    pub(crate) message: String,
}

impl Issue {
    fn err(msg: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            message: msg.into(),
        }
    }
    fn warn(msg: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            message: msg.into(),
        }
    }
}

/// Validate a loaded config and return any issues found.
/// An empty Vec means the config is fully valid.
pub(crate) fn validate(cfg: &Config) -> Vec<Issue> {
    let mut issues: Vec<Issue> = Vec::new();

    // ollama.url must look like an HTTP URL
    let url = cfg.ollama.url.trim();
    if url.is_empty() {
        issues.push(Issue::err("ollama.url is empty"));
    } else if !url.starts_with("http://") && !url.starts_with("https://") {
        issues.push(Issue::err(format!(
            "ollama.url does not start with http:// or https://: {:?}",
            url
        )));
    } else if url.contains(char::is_whitespace) {
        issues.push(Issue::err(format!(
            "ollama.url contains whitespace: {:?}",
            url
        )));
    }

    // ollama.model must be non-empty
    if cfg.ollama.model.trim().is_empty() {
        issues.push(Issue::err("ollama.model is empty"));
    }

    // display.log_limit: 0 would silently show nothing
    if cfg.display.log_limit == 0 {
        issues.push(Issue::err(
            "display.log_limit is 0 — `tapeworm log` would show no output",
        ));
    } else if cfg.display.log_limit > 10_000 {
        issues.push(Issue::warn(format!(
            "display.log_limit is {} — very large default may be slow on big histories",
            cfg.display.log_limit
        )));
    }

    if cfg
        .privacy
        .exclude_paths
        .iter()
        .any(|p| p.trim().is_empty())
    {
        issues.push(Issue::warn("privacy.exclude_paths contains an empty entry"));
    }
    if cfg.privacy.exclude_patterns.iter().any(|p| p.is_empty()) {
        issues.push(Issue::warn(
            "privacy.exclude_patterns contains an empty entry",
        ));
    }

    issues
}

/// Write a default config file if none exists. Returns the path.
pub(crate) fn init_default() -> Result<PathBuf> {
    let path = config_path();
    if path.exists() {
        return Ok(path);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let default_text = r#"# tapeworm configuration
# All values shown are defaults — delete any line to use the default.

[ollama]
url   = "http://localhost:11434"
model = "nomic-embed-text"
# Set to true to embed each command inline during `record`.
# Requires Ollama to be reachable; failures are silently ignored.
auto_embed = false

[display]
log_limit = 50

[privacy]
# Directory prefixes whose commands are never recorded (supports ~/...).
exclude_paths = []
# Substrings: commands containing any entry are never recorded.
exclude_patterns = []
"#;
    std::fs::write(&path, default_text)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> Config {
        Config::default()
    }

    #[test]
    fn default_config_is_valid() {
        assert!(validate(&valid()).is_empty());
    }

    #[test]
    fn https_url_is_valid() {
        let mut cfg = valid();
        cfg.ollama.url = "https://remote.example.com:11434".to_string();
        assert!(validate(&cfg).is_empty());
    }

    #[test]
    fn empty_url_is_error() {
        let mut cfg = valid();
        cfg.ollama.url = String::new();
        let issues = validate(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("url")));
    }

    #[test]
    fn non_http_url_is_error() {
        for bad in &["ftp://localhost:11434", "localhost:11434", "//localhost"] {
            let mut cfg = valid();
            cfg.ollama.url = bad.to_string();
            let issues = validate(&cfg);
            assert!(issues.iter().any(|i| i.severity == Severity::Error));
        }
    }

    #[test]
    fn url_with_whitespace_is_error() {
        let mut cfg = valid();
        cfg.ollama.url = "http://local host:11434".to_string();
        let issues = validate(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("whitespace")));
    }

    #[test]
    fn empty_model_is_error() {
        let mut cfg = valid();
        cfg.ollama.model = String::new();
        let issues = validate(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("model")));
    }

    #[test]
    fn whitespace_only_model_is_error() {
        let mut cfg = valid();
        cfg.ollama.model = "   ".to_string();
        let issues = validate(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Error));
    }

    #[test]
    fn zero_log_limit_is_error() {
        let mut cfg = valid();
        cfg.display.log_limit = 0;
        let issues = validate(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Error));
    }

    #[test]
    fn large_log_limit_is_warning_not_error() {
        let mut cfg = valid();
        cfg.display.log_limit = 50_000;
        let issues = validate(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Warning));
        assert!(!issues.iter().any(|i| i.severity == Severity::Error));
    }

    #[test]
    fn multiple_issues_all_reported() {
        let mut cfg = valid();
        cfg.ollama.url = "not-a-url".to_string();
        cfg.ollama.model = String::new();
        cfg.display.log_limit = 0;
        let issues = validate(&cfg);
        let error_count = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .count();
        assert!(error_count >= 3);
    }

    #[test]
    fn unknown_fields_rejected() {
        assert!(toml::from_str::<Config>("[olama]\nurl = \"http://localhost:11434\"").is_err());
        assert!(toml::from_str::<Config>("[ollama]\nauto_embeded = true").is_err());
    }

    #[test]
    fn privacy_exclusions_respect_path_boundary_and_patterns() {
        let p = PrivacyConfig {
            exclude_paths: vec!["/tmp/secrets".to_string()],
            exclude_patterns: vec!["vault login".to_string()],
        };
        assert!(p.should_exclude("ls", "/tmp/secrets"));
        assert!(p.should_exclude("ls", "/tmp/secrets/sub"));
        assert!(!p.should_exclude("ls", "/tmp/secrets2"));
        assert!(p.should_exclude("vault login -method=oidc", "/home/user"));
        assert!(!p.should_exclude("cargo test", "/home/user"));
    }
}
