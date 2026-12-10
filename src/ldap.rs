//! Direct LDAP/Active Directory access from the desktop console.
//!
//! The control plane owns scheduled directory sync, but the person can test a
//! single AD on their LAN without starting the server. This module deliberately
//! supports plain LDAP first (the address in the panel answers on 389); the
//! server keeps LDAPS and StartTLS for other deployments.

use crate::api::{ApiDirectoryComputer, DirectoryDiscovery};
use ldap3::{LdapConn, Scope, SearchEntry};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct LdapConfig {
    pub host: String,
    pub port: u16,
    pub bind_dn: String,
    pub password: String,
    pub base_dn: String,
    pub computer_filter: String,
}

impl LdapConfig {
    pub fn from_state(directory: &crate::model::DirectoryState, password: &str) -> Self {
        Self {
            host: directory.host.trim().to_string(),
            port: directory.port.max(1),
            bind_dn: directory.bind_dn.trim().to_string(),
            password: password.to_string(),
            base_dn: directory.base_dn.trim().to_string(),
            computer_filter: directory.computer_filter.trim().to_string(),
        }
    }

    fn address(&self) -> String {
        format!("ldap://{}:{}", self.host, self.port)
    }
}

/// Bind and read the RootDSE. An empty bind DN asks for an anonymous bind,
/// which many directories allow for the RootDSE even when they refuse a
/// computer search.
pub fn probe(config: &LdapConfig) -> Result<String, String> {
    let address = config.address();
    let mut ldap = LdapConn::new(&address)
        .map_err(|error| format!("Could not reach {address} · {error}"))?;
    bind(&mut ldap, config)?;
    let root = root_dse(&mut ldap)?;
    let _ = ldap.unbind();
    let base = root
        .get("defaultNamingContext")
        .cloned()
        .unwrap_or_else(|| "no naming context reported".into());
    let vendor = root
        .get("vendorName")
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "LDAP directory".into());
    let version = root
        .get("vendorVersion")
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .unwrap_or_default();
    let label = if version.is_empty() {
        vendor
    } else {
        format!("{vendor} {version}")
    };
    let account = if config.bind_dn.is_empty() {
        "anonymous bind".to_string()
    } else {
        format!("bound as {}", config.bind_dn)
    };
    Ok(format!(
        "{address} · {label} · {account} · base {base} · direct from this console"
    ))
}

/// Search computer objects directly and shape the answer like the server's
/// discovery response, so the Deploy screen renders it without special cases.
pub fn discover(config: &LdapConfig) -> Result<DirectoryDiscovery, String> {
    let address = config.address();
    let mut ldap = LdapConn::new(&address)
        .map_err(|error| format!("Could not reach {address} · {error}"))?;
    bind(&mut ldap, config)?;
    let root = root_dse(&mut ldap)?;
    let base = if config.base_dn.is_empty() {
        root.get("defaultNamingContext")
            .cloned()
            .ok_or_else(|| {
                "The directory did not report a naming context; enter the base DN explicitly."
                    .to_string()
            })?
    } else {
        config.base_dn.clone()
    };
    let filter = if config.computer_filter.is_empty() {
        "(objectCategory=computer)".to_string()
    } else {
        config.computer_filter.clone()
    };
    let attrs = vec![
        "dNSHostName",
        "name",
        "distinguishedName",
        "operatingSystem",
        "operatingSystemVersion",
        "operatingSystemServicePack",
        "description",
        "userAccountControl",
    ];
    let (entries, _result) = ldap
        .search(&base, Scope::Subtree, &filter, attrs)
        .map_err(|error| friendly_error("search", error))?
        .success()
        .map_err(|error| friendly_error("search", error))?;
    let mut computers = Vec::with_capacity(entries.len());
    for entry in entries {
        let entry = SearchEntry::construct(entry);
        let dn = entry
            .attrs
            .get("distinguishedName")
            .and_then(|values| values.first())
            .cloned()
            .unwrap_or_default();
        let fqdn = entry
            .attrs
            .get("dNSHostName")
            .and_then(|values| values.first())
            .cloned()
            .unwrap_or_default();
        let name = entry
            .attrs
            .get("name")
            .and_then(|values| values.first())
            .cloned()
            .unwrap_or_default();
        let hostname = if !fqdn.is_empty() {
            fqdn.split('.').next().unwrap_or(&fqdn).to_string()
        } else if !name.is_empty() {
            name
        } else {
            dn.split(',')
                .next()
                .and_then(|part| part.split_once('='))
                .map(|(_, value)| value.to_string())
                .unwrap_or_else(|| "unknown".into())
        };
        let user_account_control = entry
            .attrs
            .get("userAccountControl")
            .and_then(|values| values.first())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        computers.push(ApiDirectoryComputer {
            hostname,
            fqdn: if fqdn.is_empty() { dn.clone() } else { fqdn },
            dn: dn.clone(),
            ou: dn_to_ou(&dn),
            os: first(&entry, "operatingSystem"),
            os_version: first(&entry, "operatingSystemVersion"),
            os_service_pack: first(&entry, "operatingSystemServicePack"),
            description: first(&entry, "description"),
            enabled: user_account_control & 0x2 == 0,
            last_logon: String::new(),
            groups: Vec::new(),
            ring: "Unassigned".into(),
            tags: Vec::new(),
            node_id: String::new(),
            enrolled: false,
            node_status: String::new(),
            agent_version: String::new(),
            last_seen: None,
            last_seen_seconds_ago: None,
        });
    }
    let count = computers.len() as i64;
    let mut details = BTreeMap::new();
    details.insert("address".into(), address);
    details.insert("base_dn".into(), base.clone());
    details.insert("filter".into(), filter.clone());
    details.insert("source".into(), "direct".into());
    Ok(DirectoryDiscovery {
        ok: true,
        base_dn: base,
        filter,
        count,
        enrolled_count: 0,
        online_count: 0,
        pending_count: count,
        computers,
        warnings: Vec::new(),
        details,
    })
}

fn bind(ldap: &mut LdapConn, config: &LdapConfig) -> Result<(), String> {
    if config.bind_dn.is_empty() {
        // A failed anonymous bind should not stop the RootDSE read.
        let _ = ldap.simple_bind("", "");
        return Ok(());
    }
    ldap.simple_bind(&config.bind_dn, &config.password)
        .map_err(|error| friendly_error("bind", error))?
        .success()
        .map(|_| ())
        .map_err(|error| friendly_error("bind", error))
}

fn root_dse(ldap: &mut LdapConn) -> Result<BTreeMap<String, String>, String> {
    let (entries, _) = ldap
        .search(
            "",
            Scope::Base,
            "(objectClass=*)",
            vec![
                "defaultNamingContext",
                "vendorName",
                "vendorVersion",
                "dnsHostName",
                "supportedLDAPVersion",
            ],
        )
        .map_err(|error| friendly_error("RootDSE read", error))?
        .success()
        .map_err(|error| friendly_error("RootDSE read", error))?;
    let Some(entry) = entries.into_iter().next() else {
        return Err("The directory answered but returned an empty RootDSE.".into());
    };
    let entry = SearchEntry::construct(entry);
    let mut details = BTreeMap::new();
    for (key, values) in entry.attrs {
        if let Some(value) = values.first() {
            details.insert(key, value.clone());
        }
    }
    Ok(details)
}

fn first(entry: &SearchEntry, key: &str) -> String {
    entry
        .attrs
        .get(key)
        .and_then(|values| values.first())
        .cloned()
        .unwrap_or_default()
}

pub fn dn_to_ou(dn: &str) -> String {
    let parts: Vec<&str> = dn
        .split(',')
        .map(str::trim)
        .filter(|part| part.to_ascii_uppercase().starts_with("OU="))
        .collect();
    if parts.is_empty() {
        "—".into()
    } else {
        parts.join(", ")
    }
}

fn friendly_error(step: &str, error: impl std::fmt::Display) -> String {
    let text = error.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("code 49") || lower.contains("invalidcredentials") {
        format!(
            "{step} failed · the directory rejected the account or password (LDAP 49). Check the bind DN/UPN and password."
        )
    } else if lower.contains("connection refused") || lower.contains("code 52") {
        format!(
            "{step} failed · the directory is reachable but refused this request. Check the port, transport and account rights."
        )
    } else if lower.contains("code 32") || lower.contains("nosuchobject") {
        format!("{step} failed · the base DN does not exist in this directory.")
    } else {
        format!("{step} failed · {text}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_organisational_units() {
        assert_eq!(
            dn_to_ou("CN=WS-039,OU=Site1,OU=Workstations,DC=example,DC=com"),
            "OU=Site1, OU=Workstations"
        );
        assert_eq!(dn_to_ou("CN=Host,DC=example,DC=com"), "—");
    }

    #[test]
    fn config_uses_the_panel_values() {
        let directory = crate::model::DirectoryState {
            host: " 192.0.2.10 ".into(),
            port: 389,
            use_tls: false,
            base_dn: " DC=example,DC=com ".into(),
            bind_dn: " svc-openpatch@example.com ".into(),
            password_set: false,
            sync_minutes: 30,
            last_sync: String::new(),
            last_error: String::new(),
            computer_filter: " (objectCategory=computer) ".into(),
            tls_ca_pem: String::new(),
            group_roles: String::new(),
            mappings: Vec::new(),
        };
        let config = LdapConfig::from_state(&directory, "secret");
        assert_eq!(config.host, "192.0.2.10");
        assert_eq!(config.base_dn, "DC=example,DC=com");
        assert_eq!(config.bind_dn, "svc-openpatch@example.com");
        assert_eq!(config.address(), "ldap://192.0.2.10:389");
    }
}
