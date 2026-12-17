use anyhow::{Context, Result};
use pcon_protocol::{
    DEFAULT_AGENT_PORT, cert_pem_fingerprint_sha256, generate_self_signed_tls, random_hex_token,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayAgentConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub url: String,
    pub room_id: String,
    pub agent_token: String,
    pub client_token: String,
}

fn default_true() -> bool {
    true
}

impl RelayAgentConfig {
    pub fn is_active(&self) -> bool {
        self.enabled
            && !self.url.trim().is_empty()
            && !self.room_id.trim().is_empty()
            && !self.agent_token.trim().is_empty()
            && !self.client_token.trim().is_empty()
    }

    pub fn config_hash(&self) -> String {
        pcon_protocol::relay_config_hash(&self.url, &self.room_id, &self.client_token)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub pc_name: String,
    pub port: u16,
    #[serde(default)]
    pub mac_override: Option<String>,
    #[serde(default)]
    pub lan_ip_override: Option<String>,
    #[serde(default)]
    pub broadcast_override: Option<String>,
    #[serde(default)]
    pub wan_host_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayAgentConfig>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            pc_name: default_hostname(),
            port: DEFAULT_AGENT_PORT,
            mac_override: None,
            lan_ip_override: None,
            broadcast_override: None,
            wan_host_override: None,
            relay: None,
        }
    }
}

pub fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "PCON-PC".to_string())
}

pub fn resolve_data_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("PCON_DATA_DIR")
        && !env_dir.trim().is_empty()
    {
        return PathBuf::from(env_dir);
    }
    if let Ok(program_data) = std::env::var("ProgramData") {
        let service_dir = PathBuf::from(&program_data).join("PCON");
        match fs::metadata(service_dir.join("config.json")) {
            Ok(_) => return service_dir,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                // Directory is ACL-locked for the PCONAgent Windows Service; return it so callers
                // fail loudly with an Administrator elevation hint instead of silently writing to LOCALAPPDATA.
                return service_dir;
            }
            Err(_) => {
                if let Err(dir_err) = fs::read_dir(&service_dir)
                    && dir_err.kind() == std::io::ErrorKind::PermissionDenied
                {
                    return service_dir;
                }
            }
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("PCON");
    }
    PathBuf::from(".pcon-data")
}

pub fn service_data_dir() -> PathBuf {
    std::env::var("ProgramData")
        .map(|p| PathBuf::from(p).join("PCON"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData\PCON"))
}

pub fn load_or_create_config(data_dir: &Path, port_override: Option<u16>) -> Result<AgentConfig> {
    fs::create_dir_all(data_dir).with_context(|| {
        format!(
            "failed to access data dir {} (if PCONAgent is installed as a Windows Service, re-run in PowerShell as Administrator)",
            data_dir.display()
        )
    })?;
    let cfg_path = data_dir.join("config.json");
    let mut cfg = if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path).with_context(|| {
            format!(
                "failed to read {} (re-run in PowerShell as Administrator)",
                cfg_path.display()
            )
        })?;
        serde_json::from_str::<AgentConfig>(&raw).context("failed to parse config.json")?
    } else {
        let default_cfg = AgentConfig::default();
        let raw = serde_json::to_string_pretty(&default_cfg)?;
        fs::write(&cfg_path, raw).with_context(|| {
            format!(
                "failed to write {} (if PCONAgent is installed as a Windows Service, re-run in PowerShell as Administrator)",
                cfg_path.display()
            )
        })?;
        default_cfg
    };

    if let Some(port) = port_override {
        cfg.port = port;
    }
    Ok(cfg)
}

pub fn save_config(data_dir: &Path, cfg: &AgentConfig) -> Result<()> {
    fs::create_dir_all(data_dir)
        .with_context(|| format!("failed to create data dir {}", data_dir.display()))?;
    let cfg_path = data_dir.join("config.json");
    let tmp_path = data_dir.join("config.json.tmp");
    let raw = serde_json::to_string_pretty(cfg)?;
    fs::write(&tmp_path, raw)
        .with_context(|| format!("failed to write {}", tmp_path.display()))?;
    fs::rename(&tmp_path, &cfg_path)
        .with_context(|| format!("failed to replace {}", cfg_path.display()))?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct TlsMaterial {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub fingerprint_sha256: String,
}

pub fn load_or_generate_tls(data_dir: &Path, pc_name: &str) -> Result<TlsMaterial> {
    fs::create_dir_all(data_dir)?;
    let cert_path = data_dir.join("tls_cert.pem");
    let key_path = data_dir.join("tls_key.pem");

    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)?;
        let fingerprint_sha256 = cert_pem_fingerprint_sha256(&cert_pem)
            .context("failed to compute fingerprint for existing tls_cert.pem")?;
        return Ok(TlsMaterial {
            cert_path,
            key_path,
            fingerprint_sha256,
        });
    }

    let generated = generate_self_signed_tls(pc_name)?;
    fs::write(&cert_path, &generated.cert_pem)?;
    fs::write(&key_path, &generated.key_pem)?;

    Ok(TlsMaterial {
        cert_path,
        key_path,
        fingerprint_sha256: generated.fingerprint_sha256,
    })
}

pub fn write_local_admin_token(data_dir: &Path) -> Result<String> {
    let token = random_hex_token(32);
    let path = data_dir.join("local_admin.token");
    fs::write(&path, &token)?;
    Ok(token)
}

pub fn read_local_admin_token(data_dir: &Path) -> Result<String> {
    let path = data_dir.join("local_admin.token");
    let token = fs::read_to_string(&path).with_context(|| {
        format!(
            "could not read {} — is pcon-agent currently running?",
            path.display()
        )
    })?;
    Ok(token.trim().to_string())
}
