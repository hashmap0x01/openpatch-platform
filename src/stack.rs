//! What makes OpenPatch run, and whether it is actually up.
//!
//! The desktop console is one application. The control plane is a second one
//! and lives in its own container; PostgreSQL and Redis are data services that
//! only that container talks to. This module probes the API and asks Docker
//! Compose what it knows, so the Stack screen never has to guess.

use crate::api;
use serde::Deserialize;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Up,
    Down,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Probe {
    pub state: State,
    pub detail: String,
}

impl Probe {
    fn up(detail: impl Into<String>) -> Self {
        Self {
            state: State::Up,
            detail: detail.into(),
        }
    }

    fn down(detail: impl Into<String>) -> Self {
        Self {
            state: State::Down,
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Service {
    pub service: String,
    pub name: String,
    pub state: String,
    pub status: String,
    pub health: String,
}

#[derive(Clone, Debug)]
pub struct StackStatus {
    pub api: Probe,
    pub services: Vec<Service>,
    pub docker_error: Option<String>,
    pub compose: Option<PathBuf>,
    pub checked_secs: u64,
}

impl StackStatus {
    pub fn service(&self, name: &str) -> Option<&Service> {
        self.services
            .iter()
            .find(|service| service.service.eq_ignore_ascii_case(name))
    }

    pub fn checked_label(&self) -> String {
        let seconds = self.checked_secs % 86_400;
        format!(
            "{:02}:{:02}:{:02} UTC",
            seconds / 3_600,
            (seconds % 3_600) / 60,
            seconds % 60
        )
    }
}

#[derive(Debug, Deserialize)]
struct RawService {
    #[serde(rename = "Service", default)]
    service: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "State", default)]
    state: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "Health", default)]
    health: String,
}

/// Probe the API over HTTP and, when the Compose file can be found, ask
/// `docker compose ps` for the real container states. Both checks are
/// independent: a missing Docker CLI is reported, not treated as "all down".
pub fn probe(base_url: &str, compose: Option<PathBuf>) -> StackStatus {
    let base = api::normalise_url(base_url);
    let api = probe_api(&base);
    let mut services = Vec::new();
    let mut docker_error = None;

    if let Some(path) = &compose {
        match compose_ps(path) {
            Ok(rows) => services = rows,
            Err(error) => docker_error = Some(error),
        }
    }

    StackStatus {
        api,
        services,
        docker_error,
        compose,
        checked_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or(0),
    }
}

fn probe_api(base: &str) -> Probe {
    let url = format!("{base}/api/v1/health");
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(1_200))
        .timeout_read(Duration::from_millis(1_500))
        .build();
    match agent.get(&url).call() {
        Ok(response) => Probe::up(format!(
            "HTTP {} from the health endpoint",
            response.status()
        )),
        Err(ureq::Error::Status(code, _)) => {
            Probe::down(format!("The API answered {url} with HTTP {code}"))
        }
        Err(ureq::Error::Transport(error)) => {
            let mut message = error.to_string();
            if message.len() > 170 {
                message.truncate(167);
                message.push_str("...");
            }
            Probe::down(format!("No API on {url} · {message}"))
        }
    }
}

fn compose_ps(path: &Path) -> Result<Vec<Service>, String> {
    let output = Command::new("docker")
        .arg("compose")
        .arg("-f")
        .arg(path)
        .arg("ps")
        .arg("--format")
        .arg("json")
        .output()
        .map_err(|error| {
            format!(
                "Could not run Docker: {error}. Start Docker Desktop or the docker service."
            )
        })?;

    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "docker compose ps failed: {}",
            shorten(detail.trim(), 220)
        ));
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let rows: Vec<RawService> = if text.trim_start().starts_with('[') {
        serde_json::from_str(text.trim())
            .map_err(|error| format!("Could not read docker compose ps: {error}"))?
    } else {
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| serde_json::from_str::<RawService>(line).ok())
            .collect()
    };

    Ok(rows
        .into_iter()
        .map(|row| Service {
            service: row.service,
            name: row.name,
            state: row.state,
            status: row.status,
            health: row.health,
        })
        .collect())
}

/// Run the one command that starts PostgreSQL, Redis and the API together.
/// It is deliberately explicit: a button press is the only trigger.
pub fn start_compose(path: &Path) -> Result<String, String> {
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let output = Command::new("docker")
        .arg("compose")
        .arg("-f")
        .arg(path)
        .arg("up")
        .arg("-d")
        .arg("--build")
        .current_dir(directory)
        .output()
        .map_err(|error| {
            format!(
                "Could not run Docker: {error}. Install Docker Desktop or start the docker service first."
            )
        })?;

    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        Ok(shorten(text.trim(), 900))
    } else {
        Err(shorten(text.trim(), 900))
    }
}

/// Find `docker-compose.yml` beside the app, above it, or beside the running
/// executable. This keeps the one-click start working when the window is
/// launched from a desktop shortcut instead of a terminal in `app/`.
pub fn find_compose_file() -> Option<PathBuf> {
    let names = ["docker-compose.yml", "docker-compose.yaml", "compose.yml"];
    let mut candidates = Vec::new();

    if let Ok(current) = std::env::current_dir() {
        for ancestor in current.ancestors().take(6) {
            for name in names {
                candidates.push(ancestor.join(name));
            }
            candidates.push(ancestor.join("app").join("docker-compose.yml"));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(directory) = exe.parent() {
            for ancestor in directory.ancestors().take(6) {
                for name in names {
                    candidates.push(ancestor.join(name));
                }
                candidates.push(ancestor.join("app").join("docker-compose.yml"));
            }
        }
    }

    candidates.into_iter().find(|path| path.is_file())
}

/// A tiny TCP check used for the optional "is something already listening"
/// hints. The UI now relies on Docker for the database containers, but this
/// stays useful when the person runs PostgreSQL on the host instead.
pub fn port_open(host: &str, port: u16) -> bool {
    let address = format!("{host}:{port}");
    if let Ok(addresses) = address.to_socket_addrs() {
        for address in addresses {
            if TcpStream::connect_timeout(&address, Duration::from_millis(450)).is_ok() {
                return true;
            }
        }
    }
    false
}

fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut short: String = text.chars().take(limit.saturating_sub(3)).collect();
    short.push_str("...");
    short
}
