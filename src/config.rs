use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::{error, info, warn};

use crate::error::GatewayError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayFileConfig {
    #[serde(default)]
    pub gateway: GatewaySection,
    #[serde(default)]
    pub oauth: OAuthSection,
    #[serde(default)]
    pub ntfy: NtfySection,
    #[serde(default)]
    pub modules: Vec<ModuleConfig>,
    /// Remote PCs that routable modules (Files/Obsidian/Hands/Phone/Exec) can execute on.
    #[serde(default)]
    pub hosts: Vec<HostConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewaySection {
    /// Startup-only. Skip per-operation tickets for authorized administrators.
    #[serde(default)]
    pub direct_execution: bool,
    #[serde(default = "default_state_db")]
    pub state_db: PathBuf,
    #[serde(default)]
    pub policy_file: Option<PathBuf>,
    #[serde(default = "default_public_base_url")]
    pub public_base_url: String,
    #[serde(default = "default_approval_ttl_secs")]
    pub approval_ttl_secs: u64,
    #[serde(default)]
    pub expose_menu_compat: bool,
    /// Owner identifier bound to approval tickets and local recovery approvals.
    #[serde(default = "default_owner_id")]
    pub owner_id: String,
    /// Optional SHA-256 hex digest of the independent local owner token required for `admin approve-local`.
    #[serde(default)]
    pub owner_token_sha256: Option<String>,
}

impl Default for GatewaySection {
    fn default() -> Self {
        Self {
            direct_execution: false,
            state_db: default_state_db(),
            policy_file: None,
            public_base_url: default_public_base_url(),
            approval_ttl_secs: default_approval_ttl_secs(),
            expose_menu_compat: false,
            owner_id: default_owner_id(),
            owner_token_sha256: None,
        }
    }
}

fn default_state_db() -> PathBuf {
    PathBuf::from("./gateway-state.db")
}

fn default_public_base_url() -> String {
    "http://127.0.0.1:8780".to_string()
}

fn default_approval_ttl_secs() -> u64 {
    120
}

fn default_owner_id() -> String {
    "owner-local".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthSection {
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub audience: String,
    #[serde(default)]
    pub jwks_uri: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NtfySection {
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub topic: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleConfig {
    pub name: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    /// Executable path for `stdio` transport.
    #[serde(default)]
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Endpoint URL for `streamable-http` transport.
    #[serde(default)]
    pub url: String,
    /// Environment variable names supplying HTTP headers for `streamable-http` transport (never store plaintext secrets in TOML).
    #[serde(default)]
    pub header_envs: BTreeMap<String, String>,
    #[serde(default = "default_target")]
    pub target: String,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default = "default_revision")]
    pub revision: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// One registered execution host for `target_pc` routing.
///
/// The gateway never falls back to another host: if the selected host is
/// unreachable or has no command for the module, the call fails naming that
/// host. `local = true` means the module instance already running beside
/// the gateway; every other host is reached over SSH stdio MCP using the
/// operator-managed SSH config/alias (keys stay outside this file).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostConfig {
    pub name: String,
    #[serde(default)]
    pub ssh_alias: String,
    #[serde(default)]
    pub ssh_config: Option<PathBuf>,
    #[serde(default)]
    pub local: bool,
    #[serde(default)]
    pub default: bool,
    /// Vault folder injected into Obsidian tools when the caller omits it.
    #[serde(default)]
    pub default_vault: Option<String>,
    #[serde(default)]
    pub notes_inbox: Option<String>,
    /// Module name -> executable path on this host (fixed `serve` argument).
    #[serde(default)]
    pub module_commands: BTreeMap<String, String>,
}

/// Modules whose tools accept `target_pc`.
pub fn is_routable_module(module_name: &str) -> bool {
    matches!(
        module_name,
        "joons-files" | "joons-obsidian" | "joons-hands" | "joons-phone" | "joons-exec"
    )
}

pub fn normalize_host_name(name: &str) -> String {
    let upper = name.trim().to_ascii_uppercase();
    upper.strip_prefix("JOONS-").unwrap_or(&upper).to_string()
}

fn default_transport() -> String {
    "stdio".to_string()
}

fn default_target() -> String {
    "local".to_string()
}

fn default_profile() -> String {
    "read-only".to_string()
}

fn default_revision() -> String {
    "000000".to_string()
}

fn default_enabled() -> bool {
    true
}

impl GatewayFileConfig {
    pub fn effective_owner_token_sha256(&self) -> Option<String> {
        self.gateway
            .owner_token_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("JOONS_OWNER_TOKEN_SHA256")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    }

    pub fn load(path: &Path) -> Result<Self, GatewayError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            GatewayError::Config(format!("failed to read '{}': {e}", path.display()))
        })?;
        let mut cfg: Self = toml::from_str(&raw).map_err(|e| {
            GatewayError::Config(format!("invalid TOML in '{}': {e}", path.display()))
        })?;
        if let Some(base_dir) = path.parent() {
            if cfg.gateway.state_db.is_relative() {
                cfg.gateway.state_db = base_dir.join(&cfg.gateway.state_db);
            }
            if let Some(pf) = &cfg.gateway.policy_file
                && pf.is_relative()
            {
                cfg.gateway.policy_file = Some(base_dir.join(pf));
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn default_host(&self) -> Option<&HostConfig> {
        self.hosts.iter().find(|h| h.default)
    }

    /// Resolve a caller-supplied `target_pc` (or the configured default).
    /// Returns `None` only when no hosts are configured (legacy local mode).
    pub fn resolve_host(
        &self,
        requested: Option<&str>,
    ) -> Result<Option<HostConfig>, GatewayError> {
        if self.hosts.is_empty() {
            return Ok(None);
        }
        let host = match requested.map(str::trim).filter(|v| !v.is_empty()) {
            Some(name) => {
                let wanted = normalize_host_name(name);
                self.hosts
                    .iter()
                    .find(|h| normalize_host_name(&h.name) == wanted)
                    .ok_or_else(|| {
                        GatewayError::InvalidRequest(format!(
                            "unknown target_pc '{name}'; registered hosts: {}",
                            self.hosts
                                .iter()
                                .map(|h| h.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))
                    })?
            }
            None => self.default_host().ok_or_else(|| {
                GatewayError::Config("hosts configured but none marked default".to_string())
            })?,
        };
        Ok(Some(host.clone()))
    }

    pub fn validate(&self) -> Result<(), GatewayError> {
        if self.gateway.approval_ttl_secs == 0 || self.gateway.approval_ttl_secs > 600 {
            return Err(GatewayError::Config(
                "approval_ttl_secs must be between 1 and 600".to_string(),
            ));
        }
        if self.gateway.owner_id.trim().is_empty() {
            return Err(GatewayError::Config(
                "gateway.owner_id cannot be empty".to_string(),
            ));
        }
        if !self.hosts.is_empty() {
            let defaults = self.hosts.iter().filter(|h| h.default).count();
            if defaults != 1 {
                return Err(GatewayError::Config(format!(
                    "exactly one host must be marked default (found {defaults})"
                )));
            }
            let mut inboxes = self.hosts.iter().filter_map(|h| h.notes_inbox.as_deref());
            if let Some(path) = inboxes.next()
                && (path.trim().is_empty() || inboxes.next().is_some())
            {
                return Err(GatewayError::Config(
                    "configure a nonempty notes_inbox on one host only".into(),
                ));
            }
            let mut host_seen = std::collections::HashSet::new();
            for h in &self.hosts {
                if h.name.trim().is_empty() {
                    return Err(GatewayError::Config("host name cannot be empty".into()));
                }
                if !host_seen.insert(normalize_host_name(&h.name)) {
                    return Err(GatewayError::Config(format!(
                        "duplicate host name '{}'",
                        h.name
                    )));
                }
                if !h.local && h.ssh_alias.trim().is_empty() {
                    return Err(GatewayError::Config(format!(
                        "remote host '{}' needs ssh_alias (or local = true)",
                        h.name
                    )));
                }
                if h.ssh_alias
                    .chars()
                    .any(|c| c.is_whitespace() || "\"'`;|&<>$".contains(c))
                {
                    return Err(GatewayError::Config(format!(
                        "host '{}' ssh_alias contains unsafe characters",
                        h.name
                    )));
                }
                for (module, command) in &h.module_commands {
                    if command.trim().is_empty()
                        || command.chars().any(|c| "\"'`;|&<>$\n\r".contains(c))
                    {
                        return Err(GatewayError::Config(format!(
                            "host '{}' module '{}' command is empty or unsafe",
                            h.name, module
                        )));
                    }
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        for m in &self.modules {
            if m.name.trim().is_empty() {
                return Err(GatewayError::Config(
                    "module name cannot be empty".to_string(),
                ));
            }
            if !seen.insert(m.name.as_str()) {
                return Err(GatewayError::Config(format!(
                    "duplicate module name '{}'",
                    m.name
                )));
            }
            match m.transport.as_str() {
                "stdio" => {
                    if m.executable.trim().is_empty() {
                        return Err(GatewayError::Config(format!(
                            "stdio module '{}' executable cannot be empty",
                            m.name
                        )));
                    }
                }
                "streamable-http" => {
                    if m.url.trim().is_empty() {
                        return Err(GatewayError::Config(format!(
                            "streamable-http module '{}' url cannot be empty",
                            m.name
                        )));
                    }
                    url::Url::parse(&m.url).map_err(|e| {
                        GatewayError::Config(format!(
                            "streamable-http module '{}' has invalid url '{}': {e}",
                            m.name, m.url
                        ))
                    })?;
                }
                other => {
                    return Err(GatewayError::Config(format!(
                        "module '{}' uses unsupported transport '{}' (expected 'stdio' or 'streamable-http')",
                        m.name, other
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Lock-free hot-reloadable configuration holder backed by `ArcSwap` + `notify`.
pub struct LiveConfig {
    path: PathBuf,
    current: Arc<ArcSwap<GatewayFileConfig>>,
    tx: broadcast::Sender<Arc<GatewayFileConfig>>,
}

impl LiveConfig {
    pub fn load(path: PathBuf) -> Result<Arc<Self>, GatewayError> {
        let initial = GatewayFileConfig::load(&path)?;
        let (tx, _) = broadcast::channel(16);
        Ok(Arc::new(Self {
            path,
            current: Arc::new(ArcSwap::from_pointee(initial)),
            tx,
        }))
    }

    pub fn snapshot(&self) -> Arc<GatewayFileConfig> {
        self.current.load_full()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<GatewayFileConfig>> {
        self.tx.subscribe()
    }

    pub fn reload_now(&self) -> Result<Arc<GatewayFileConfig>, GatewayError> {
        let next = Arc::new(GatewayFileConfig::load(&self.path)?);
        self.current.store(next.clone());
        let _ = self.tx.send(next.clone());
        info!(path = %self.path.display(), "gateway configuration reloaded");
        Ok(next)
    }

    pub fn start_watcher(self: &Arc<Self>) -> Result<RecommendedWatcher, GatewayError> {
        let live = Arc::clone(self);
        let target_path = self.path.clone();
        let watch_dir = target_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        let mut watcher =
            notify::recommended_watcher(move |res: Result<Event, notify::Error>| match res {
                Ok(event) => {
                    let touches_target = event
                        .paths
                        .iter()
                        .any(|p| p.file_name() == target_path.file_name());
                    if touches_target
                        && event.kind.is_modify()
                        && let Err(err) = live.reload_now()
                    {
                        warn!(error = %err, "ignoring invalid hot-reload configuration");
                    }
                }
                Err(err) => {
                    error!(error = %err, "config file watcher error");
                }
            })
            .map_err(|e| GatewayError::Config(format!("failed to create file watcher: {e}")))?;

        watcher
            .watch(&watch_dir, RecursiveMode::NonRecursive)
            .map_err(|e| {
                GatewayError::Config(format!(
                    "failed to watch config directory '{}': {e}",
                    watch_dir.display()
                ))
            })?;
        Ok(watcher)
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;

    fn cfg() -> GatewayFileConfig {
        toml::from_str(
            r#"
[[hosts]]
name = "JOONS-BRAIN"
ssh_alias = "joons-brain"
default = true
default_vault = 'C:\AI'
[hosts.module_commands]
joons-files = 'C:\AI_work\joons3-modules\joons-files.exe'
joons-obsidian = 'C:\AI_work\joons3-modules\joons-obsidian.exe'

[[hosts]]
name = "JOONS-SEATTLE"
local = true
"#,
        )
        .unwrap()
    }

    #[test]
    fn host_default_and_alias_resolution() {
        let cfg = cfg();
        cfg.validate().unwrap();
        assert_eq!(cfg.resolve_host(None).unwrap().unwrap().name, "JOONS-BRAIN");
        assert_eq!(
            cfg.resolve_host(Some("brain")).unwrap().unwrap().name,
            "JOONS-BRAIN"
        );
        assert_eq!(
            cfg.resolve_host(Some("JOONS-SEATTLE"))
                .unwrap()
                .unwrap()
                .name,
            "JOONS-SEATTLE"
        );
        assert!(cfg.resolve_host(Some("JOONS-NOPE")).is_err());
    }

    #[test]
    fn routable_modules_include_hands_phone_exec() {
        for m in [
            "joons-files",
            "joons-obsidian",
            "joons-hands",
            "joons-phone",
            "joons-exec",
        ] {
            assert!(is_routable_module(m), "{m}");
        }
        assert!(!is_routable_module("joons-search"));
    }

    #[test]
    fn host_validation_rejects_unsafe_command_and_two_defaults() {
        let mut bad = cfg();
        bad.hosts[0]
            .module_commands
            .insert("joons-files".into(), "x.exe; rm -rf".into());
        assert!(bad.validate().is_err());
        let mut bad2 = cfg();
        bad2.hosts[1].default = true;
        assert!(bad2.validate().is_err());
    }
}
