//! Configuration: one JSON file (`unifi-monitoring.config.json`). Secrets never
//! live here; the API key and the SNMPv3 passphrase come from the environment
//! or from files named by `*_FILE` variables.

use serde::Deserialize;
use serde_json::Value;

pub const DEFAULT_CONFIG_PATH: &str = "unifi-monitoring.config.json";

#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UnifiSec {
    pub mode: String,
    pub console_id: Option<String>,
    pub console_name: Option<String>,
    pub site_id: Option<String>,
    pub site_name: Option<String>,
    pub base_url: Option<String>,
}

impl Default for UnifiSec {
    fn default() -> Self {
        UnifiSec {
            mode: "cloud".into(),
            console_id: None,
            console_name: None,
            site_id: None,
            site_name: None,
            base_url: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Mon {
    pub zone_name: String,
    pub network_name: String,
    pub vlan_id: Option<i64>,
    pub subnet: Option<String>,
    pub binding_prefix: String,
}

impl Default for Mon {
    fn default() -> Self {
        Mon {
            zone_name: "Monitoring".into(),
            network_name: "Monitoring".into(),
            vlan_id: None,
            subnet: None,
            binding_prefix: "mon: ".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HostPort {
    pub host: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Collector {
    pub ipfix: Option<HostPort>,
    pub syslog: Option<HostPort>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Snmp {
    pub username: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Netflow {
    pub network_names: Vec<String>,
    pub refresh_rate: Option<i64>,
    pub export_frequency: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Expect {
    pub tcp_established_timeout: Option<i64>,
}

impl Default for Expect {
    fn default() -> Self {
        Expect {
            tcp_established_timeout: Some(86400),
        }
    }
}

/// One desired binding (`ports` may be a JSON string or number).
#[derive(Debug, Clone, Deserialize)]
pub struct BindingCfg {
    pub src: String,
    pub dst: String,
    pub ports: Value,
    pub proto: Option<String>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub unifi: UnifiSec,
    pub monitoring: Mon,
    pub collector: Collector,
    pub snmp: Snmp,
    pub netflow: Netflow,
    pub expect: Expect,
    pub bindings: Vec<BindingCfg>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let raw: Value = serde_json::from_str(text).map_err(|e| format!("config is not valid JSON: {e}"))?;
        // An explicit null for tcpEstablishedTimeout switches that check off.
        let off = raw.pointer("/expect/tcpEstablishedTimeout").is_some_and(Value::is_null);
        let mut c: Config = serde_json::from_value(raw).map_err(|e| format!("config: {e}"))?;
        if off {
            c.expect.tcp_established_timeout = None;
        }
        c.validate()?;
        Ok(c)
    }

    pub fn load(path: &std::path::Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "cannot read config {}: {}. Copy unifi-monitoring.config.example.json and edit it.",
                path.display(),
                e.kind()
            )
        })?;
        Config::parse(&text)
    }

    fn validate(&self) -> Result<(), String> {
        match self.unifi.mode.as_str() {
            "cloud" => {}
            "local" => {
                if self.unifi.base_url.is_none() {
                    return Err("unifi.baseUrl is required when unifi.mode is local".into());
                }
                return Err("unifi.mode local is not supported by this build yet: the shared client speaks the cloud connector (https://api.ui.com). Use cloud mode.".into());
            }
            _ => return Err("unifi.mode must be \"cloud\" or \"local\"".into()),
        }
        if self.monitoring.zone_name.is_empty() {
            return Err("monitoring.zoneName is empty".into());
        }
        if self.monitoring.binding_prefix.is_empty() {
            return Err("monitoring.bindingPrefix must not be empty".into());
        }
        Ok(())
    }
}
