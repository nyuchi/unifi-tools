//! TCP reachability probes of hosts worth watching (a hypervisor, a
//! Mac mini, the front door). `PROBES="Name|host|port,port;Name2|host2|port"`.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortProbe {
    pub port: u16,
    pub ok: bool,
    pub ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostProbe {
    pub name: String,
    pub host: String,
    pub ports: Vec<PortProbe>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProbeSpec {
    pub name: String,
    pub host: String,
    pub ports: Vec<u16>,
}

pub fn parse(spec: &str) -> Vec<ProbeSpec> {
    spec.split(';')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .filter_map(|e| {
            let mut p = e.split('|').map(str::trim);
            let name = p.next().unwrap_or("");
            let host = p.next().unwrap_or("");
            let ports: Vec<u16> = p
                .next()
                .unwrap_or("")
                .split(',')
                .filter_map(|x| x.trim().parse::<u16>().ok())
                .filter(|p| *p > 0)
                .collect();
            if host.is_empty() || ports.is_empty() {
                return None;
            }
            Some(ProbeSpec {
                name: if name.is_empty() {
                    host.to_string()
                } else {
                    name.to_string()
                },
                host: host.into(),
                ports,
            })
        })
        .collect()
}

pub async fn probe_port(host: &str, port: u16, timeout: Duration) -> PortProbe {
    let started = Instant::now();
    let ok = matches!(
        tokio::time::timeout(timeout, TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    );
    PortProbe {
        port,
        ok,
        ms: started.elapsed().as_millis() as u64,
    }
}

/// Probe every spec concurrently (1.5 s per port).
pub async fn probe_hosts(specs: &[ProbeSpec]) -> Vec<HostProbe> {
    let mut set = tokio::task::JoinSet::new();
    for (i, s) in specs.iter().cloned().enumerate() {
        set.spawn(async move {
            let mut ports = Vec::new();
            for p in &s.ports {
                ports.push(probe_port(&s.host, *p, Duration::from_millis(1500)).await);
            }
            (
                i,
                HostProbe {
                    name: s.name,
                    host: s.host,
                    ports,
                },
            )
        });
    }
    let mut out: Vec<(usize, HostProbe)> = Vec::new();
    while let Some(Ok(r)) = set.join_next().await {
        out.push(r);
    }
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, p)| p).collect()
}
