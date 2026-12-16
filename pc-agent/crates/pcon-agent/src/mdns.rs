use mdns_sd::{ServiceDaemon, ServiceInfo};
use pcon_protocol::MDNS_SERVICE_TYPE;
use std::collections::HashMap;
use tracing::{info, warn};

pub struct MdnsAdvertiser {
    daemon: Option<ServiceDaemon>,
    fullname: Option<String>,
}

impl MdnsAdvertiser {
    pub fn start(pc_name: &str, lan_ip: &str, port: u16, mac: &str) -> Self {
        let daemon = match ServiceDaemon::new() {
            Ok(d) => d,
            Err(err) => {
                warn!(%err, "failed to initialize mDNS daemon; LAN auto-discovery disabled");
                return Self {
                    daemon: None,
                    fullname: None,
                };
            }
        };

        let host_label: String = pc_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let host_label = if host_label.is_empty() {
            "pcon-pc".to_string()
        } else {
            host_label.to_lowercase()
        };
        let host_name = format!("{host_label}.local.");

        let mut props = HashMap::new();
        props.insert("v".to_string(), "1".to_string());
        props.insert("name".to_string(), pc_name.to_string());
        props.insert("mac".to_string(), mac.to_string());

        match ServiceInfo::new(MDNS_SERVICE_TYPE, pc_name, &host_name, lan_ip, port, props) {
            Ok(info_rec) => {
                let fullname = info_rec.get_fullname().to_string();
                if let Err(err) = daemon.register(info_rec) {
                    warn!(%err, "failed to register mDNS service");
                    return Self {
                        daemon: Some(daemon),
                        fullname: None,
                    };
                }
                info!(%fullname, %lan_ip, port, "mDNS service advertised");
                Self {
                    daemon: Some(daemon),
                    fullname: Some(fullname),
                }
            }
            Err(err) => {
                warn!(%err, "failed to create mDNS ServiceInfo");
                Self {
                    daemon: Some(daemon),
                    fullname: None,
                }
            }
        }
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        if let (Some(daemon), Some(fullname)) = (&self.daemon, &self.fullname) {
            let _ = daemon.unregister(fullname);
        }
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.shutdown();
        }
    }
}
