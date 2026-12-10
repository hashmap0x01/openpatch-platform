//! Live data layer.
//!
//! The console used to read only `model::demo()`. This module is the single
//! place that talks to the Go control plane, so every screen can keep its
//! existing render code while the source switches between demo and API data.

#![allow(dead_code)]

use crate::model::{self, Demo, Severity};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct ApiClient {
    pub base_url: String,
    pub admin_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiErrorKind {
    Network,
    Timeout,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    Server,
    InvalidResponse,
    Local,
}

#[derive(Clone, Debug)]
pub struct ApiError {
    pub kind: ApiErrorKind,
    pub status: Option<u16>,
    pub code: String,
    pub message: String,
    pub endpoint: String,
}

impl ApiError {
    pub fn is_transient(&self) -> bool {
        matches!(
            self.kind,
            ApiErrorKind::Network | ApiErrorKind::Timeout | ApiErrorKind::Server
        )
    }

    pub fn is_auth(&self) -> bool {
        matches!(self.kind, ApiErrorKind::Unauthorized | ApiErrorKind::Forbidden)
    }

    fn from_status(endpoint: &str, status: u16, body: &str) -> Self {
        let (code, message) = error_details(body);
        let kind = match status {
            401 => ApiErrorKind::Unauthorized,
            403 => ApiErrorKind::Forbidden,
            404 => ApiErrorKind::NotFound,
            409 | 412 | 422 => ApiErrorKind::Conflict,
            500..=599 => ApiErrorKind::Server,
            _ => ApiErrorKind::InvalidResponse,
        };
        let message = if message.trim().is_empty() {
            short_body(body)
        } else {
            message
        };
        Self {
            kind,
            status: Some(status),
            code,
            message: if message.trim().is_empty() {
                format!("the server returned HTTP {status} with an empty body")
            } else {
                message
            },
            endpoint: endpoint.to_string(),
        }
    }

    fn network(endpoint: &str, error: ureq::Error) -> Self {
        let text = error.to_string();
        let kind = if text.to_ascii_lowercase().contains("timed out")
            || text.to_ascii_lowercase().contains("timeout")
        {
            ApiErrorKind::Timeout
        } else {
            ApiErrorKind::Network
        };
        Self {
            kind,
            status: None,
            code: "network_error".into(),
            message: friendly_network_message(&text),
            endpoint: endpoint.to_string(),
        }
    }

    fn invalid_response(endpoint: &str, error: impl std::fmt::Display) -> Self {
        Self {
            kind: ApiErrorKind::InvalidResponse,
            status: None,
            code: "invalid_response".into(),
            message: format!("the server response could not be read: {error}"),
            endpoint: endpoint.to_string(),
        }
    }

    pub fn local(message: impl Into<String>) -> Self {
        Self {
            kind: ApiErrorKind::Local,
            status: None,
            code: "local_error".into(),
            message: message.into(),
            endpoint: String::new(),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(status) => write!(f, "HTTP {status} · {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl ApiClient {
    pub fn new(base_url: &str, admin_token: &str) -> Self {
        Self {
            base_url: normalise_url(base_url),
            admin_token: admin_token.trim().to_string(),
        }
    }

    fn agent(&self) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()
    }

    fn get<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T, ApiError> {
        let url = format!("{}{}", self.base_url, path);
        let mut request = self.agent().get(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.call() {
            Ok(response) => response
                .into_json::<T>()
                .map_err(|err| ApiError::invalid_response(&url, err)),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    pub fn snapshot(&self) -> Result<Snapshot, ApiError> {
        // Nodes are the backbone of every screen. If this call fails the
        // caller keeps the last good snapshot instead of rendering an empty
        // fleet. Optional sections are reported individually and only replace
        // the matching data when their request actually succeeded.
        let nodes: NodesResponse = self.get("/api/v1/nodes?include=details&limit=500")?;
        let mut warnings = Vec::new();
        let mut loaded = vec!["nodes".to_string()];

        let vulnerabilities = match self.get::<VulnerabilitiesResponse>("/api/v1/vulnerabilities?limit=500") {
            Ok(value) => {
                loaded.push("vulnerabilities".into());
                value.vulnerabilities
            }
            Err(err) => {
                warnings.push(format!("Vulnerabilities could not refresh · {err}"));
                Vec::new()
            }
        };
        let patch_cache = match self.get::<PatchCacheResponse>("/api/v1/patch-cache?limit=500") {
            Ok(value) => {
                loaded.push("patch_cache".into());
                value.patch_cache
            }
            Err(err) => {
                warnings.push(format!("Local patch cache could not refresh · {err}"));
                Vec::new()
            }
        };
        let tokens = match self.get::<TokensResponse>("/api/v1/tokens?limit=200") {
            Ok(value) => {
                loaded.push("tokens".into());
                value.tokens
            }
            Err(err) => {
                warnings.push(format!("Enrollment tokens could not refresh · {err}"));
                Vec::new()
            }
        };
        let audit_logs = match self.get::<AuditResponse>("/api/v1/audit-logs?limit=200") {
            Ok(value) => {
                loaded.push("audit".into());
                value.audit_logs
            }
            Err(err) => {
                warnings.push(format!("Audit trail could not refresh · {err}"));
                Vec::new()
            }
        };
        let certificates = match self.get::<CertificatesResponse>("/api/v1/certificates?limit=300") {
            Ok(value) => {
                loaded.push("certificates".into());
                value.certificates
            }
            Err(err) => {
                warnings.push(format!("Certificates could not refresh · {err}"));
                Vec::new()
            }
        };
        let mut roles = Vec::new();
        let mut users = Vec::new();
        match self.get::<UsersResponse>("/api/v1/users") {
            Ok(value) => {
                loaded.push("operators".into());
                roles = value.roles;
                users = value.users;
            }
            Err(err) => warnings.push(format!("Operators could not refresh · {err}")),
        }
        let directory = match self.get::<DirectoryResponse>("/api/v1/integrations/directory") {
            Ok(value) => {
                loaded.push("directory".into());
                value.integration
            }
            Err(err) => {
                warnings.push(format!("Directory settings could not refresh · {err}"));
                None
            }
        };
        let pki = match self.get::<PkiStatusResponse>("/api/v1/pki/status") {
            Ok(value) => {
                loaded.push("pki".into());
                Some(value)
            }
            Err(err) => {
                warnings.push(format!("PKI status could not refresh · {err}"));
                None
            }
        };
        let rings = match self.get::<RingsResponse>("/api/v1/rings") {
            Ok(value) => {
                loaded.push("rings".into());
                value.rings
            }
            Err(err) => {
                warnings.push(format!("Patch rings could not refresh · {err}"));
                Vec::new()
            }
        };
        let feeds = match self.get::<FeedsResponse>("/api/v1/feeds") {
            Ok(value) => {
                loaded.push("feeds".into());
                value.feeds
            }
            Err(err) => {
                warnings.push(format!("Upstream feeds could not refresh · {err}"));
                Vec::new()
            }
        };
        let bundles = match self.get::<BundlesResponse>("/api/v1/airgap/bundles?limit=50") {
            Ok(value) => {
                loaded.push("bundles".into());
                value.bundles
            }
            Err(err) => {
                warnings.push(format!("Air-gap bundle history could not refresh · {err}"));
                Vec::new()
            }
        };
        let deployments = match self.get::<DeploymentsResponse>("/api/v1/deployments?limit=100") {
            Ok(value) => {
                loaded.push("deployments".into());
                value.deployments
            }
            Err(err) => {
                warnings.push(format!("Deployment history could not refresh · {err}"));
                Vec::new()
            }
        };

        Ok(Snapshot {
            nodes: nodes.nodes,
            vulnerabilities,
            patch_cache,
            tokens,
            audit_logs,
            certificates,
            roles,
            users,
            directory,
            pki,
            rings,
            feeds,
            bundles,
            deployments,
            warnings,
            loaded,
        })
    }

    /// Approve, cache, push or roll back the patches on one endpoint.
    pub fn patch_action(
        &self,
        node_id: &str,
        action: &str,
    ) -> Result<PatchActionOutcome, ApiError> {
        let url = format!("{}/api/v1/patches/{}/actions", self.base_url, action);
        let body = serde_json::json!({ "action": action, "node_id": node_id });
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.send_json(body) {
            Ok(response) => response
                .into_json::<PatchActionOutcome>()
                .map_err(|err| ApiError::invalid_response(&url, err)),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    /// Start, pause, resume, retry or roll back a patch ring.
    pub fn ring_action(&self, ring_id: &str, action: &str) -> Result<RingActionOutcome, ApiError> {
        let url = format!(
            "{}/api/v1/rings/{}/actions",
            self.base_url,
            urlencode(ring_id)
        );
        let body = serde_json::json!({ "action": action });
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        Self::finish(&url, request.send_json(body))
    }

    /// Ask the optional local LLM for a prioritisation brief. The server keeps
    /// the endpoint offline-safe: a missing Ollama/vLLM service returns a
    /// normal error and the console falls back to the deterministic brief.
    pub fn ask_ai(&self, prompt: &str) -> Result<String, ApiError> {
        let url = format!("{}/api/v1/integrations/ollama", self.base_url);
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        let value: OllamaResponse =
            Self::finish(&url, request.send_json(serde_json::json!({ "prompt": prompt })))?;
        if value.response.trim().is_empty() {
            return Err(ApiError::local("the local model returned an empty brief"));
        }
        Ok(value.response)
    }

    /// Test any OpenAI-compatible endpoint (Ollama, vLLM, LM Studio, a hosted
    /// gateway). Returns the model ids the endpoint advertises so the operator
    /// can see they reached the right service before sending fleet context.
    pub fn ai_models(endpoint: &str, api_key: &str) -> Result<String, ApiError> {
        let base = openai_base(endpoint);
        let url = format!("{base}/models");
        let mut request = ai_agent().get(&url);
        if !api_key.trim().is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", api_key.trim()));
        }
        match request.call() {
            Ok(response) => {
                let value: serde_json::Value = response
                    .into_json()
                    .map_err(|err| ApiError::invalid_response(&url, err))?;
                let mut names: Vec<String> = value
                    .get("data")
                    .and_then(|data| data.as_array())
                    .map(|rows| {
                        rows.iter()
                            .filter_map(|row| row.get("id").and_then(|id| id.as_str()))
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                names.sort();
                names.dedup();
                if names.is_empty() {
                    Ok("Endpoint answered · it did not publish a model list".into())
                } else {
                    Ok(format!(
                        "Endpoint answered · {} model(s): {}",
                        names.len(),
                        names.join(", ")
                    ))
                }
            }
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    /// Call an OpenAI-compatible chat endpoint directly from the console.
    ///
    /// The API key lives only in this window's memory: it is never written to
    /// disk, never sent to the OpenPatch server and never put in the audit log.
    /// For fleet-wide production use, the control plane's own model endpoint is
    /// the better route because it keeps the key on the server and audits the
    /// prompt centrally.
    pub fn ai_chat(
        endpoint: &str,
        model: &str,
        api_key: &str,
        system: &str,
        prompt: &str,
    ) -> Result<String, ApiError> {
        let base = openai_base(endpoint);
        let url = format!("{base}/chat/completions");
        let body = serde_json::json!({
            "model": model,
            "temperature": 0.2,
            "max_tokens": 900,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": prompt }
            ]
        });
        let mut request = ai_agent()
            .post(&url)
            .set("Content-Type", "application/json");
        if !api_key.trim().is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", api_key.trim()));
        }
        match request.send_json(body) {
            Ok(response) => {
                let value: ChatResponse = response
                    .into_json()
                    .map_err(|err| ApiError::invalid_response(&url, err))?;
                let text = value
                    .choices
                    .into_iter()
                    .next()
                    .and_then(|choice| choice.message.content)
                    .unwrap_or_default();
                if text.trim().is_empty() {
                    Err(ApiError::local("the model returned an empty answer"))
                } else {
                    Ok(text)
                }
            }
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    /// Ask the server to refresh the vulnerability feed catalog now.
    pub fn sync_feeds(&self) -> Result<Vec<FeedResult>, ApiError> {
        let url = format!("{}/api/v1/feeds/sync", self.base_url);
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        let value: FeedsSyncResponse = Self::finish(&url, request.send_json(serde_json::json!({})))?;
        Ok(value.results)
    }

    /// Download one operator file. The response body is returned with the
    /// server's suggested filename when it sent one.
    fn download(&self, path: &str) -> Result<(Vec<u8>, Option<String>), ApiError> {
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else {
            format!("{}{}", self.base_url, path)
        };
        let mut request = self.agent().get(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.call() {
            Ok(response) => {
                let name = response
                    .header("Content-Disposition")
                    .and_then(disposition_filename);
                let mut body = Vec::new();
                response
                    .into_reader()
                    .take(4 << 30)
                    .read_to_end(&mut body)
                    .map_err(|err| ApiError::invalid_response(&url, err))?;
                Ok((body, name))
            }
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    fn save(&self, bytes: &[u8], suggested: Option<String>, fallback: String) -> Result<SavedFile, ApiError> {
        let name = suggested.unwrap_or(fallback);
        let path = save_download(&name, bytes)?;
        Ok(SavedFile {
            label: name,
            path: path.display().to_string(),
        })
    }

    /// Ask the server to build a signed air-gap archive, then fetch it to the
    /// local Downloads folder.
    pub fn export_bundle(&self, include_artifacts: bool) -> Result<SavedFile, ApiError> {
        let url = format!("{}/api/v1/airgap/bundles", self.base_url);
        let body = serde_json::json!({
            "include_artifacts": include_artifacts,
            "note": "exported from the OpenPatch desktop console",
        });
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        let value: BundleExportResponse = Self::finish(&url, request.send_json(body))?;
        let (bytes, _) = self.download(&value.download_url)?;
        let fallback = if value.bundle.filename.is_empty() {
            "openpatch-airgap.tar.zst".to_string()
        } else {
            value.bundle.filename.clone()
        };
        self.save(&bytes, None, fallback)
    }

    /// Upload a local archive, let the server verify the signature and every
    /// checksum, and merge the verified catalog and binaries.
    pub fn import_bundle(
        &self,
        archive: &Path,
        allow_untrusted: bool,
    ) -> Result<BundleImportOutcome, ApiError> {
        let metadata = std::fs::metadata(archive)
            .map_err(|err| ApiError::local(format!("{}: {err}", archive.display())))?;
        if metadata.len() == 0 {
            return Err(ApiError::local("the selected bundle is empty"));
        }
        let filename = archive
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "upload.tar.zst".to_string());
        let mut url = format!("{}/api/v1/airgap/bundles/import", self.base_url);
        if allow_untrusted {
            url.push_str("?allow_untrusted=1");
        }
        let file = std::fs::File::open(archive)
            .map_err(|err| ApiError::local(format!("{}: {err}", archive.display())))?;
        let mut request = self
            .agent()
            .post(&url)
            .set("Content-Type", "application/octet-stream")
            .set("X-Bundle-Filename", &filename)
            .set("Content-Length", &metadata.len().to_string());
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.send(file) {
            Ok(response) => response
                .into_json::<BundleImportOutcome>()
                .map_err(|err| ApiError::invalid_response(&url, err)),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    /// Download one of the CSV exports the server builds on demand.
    pub fn export_report(&self, kind: &str) -> Result<SavedFile, ApiError> {
        let url = format!("{}/api/v1/reports/export?kind={}", self.base_url, urlencode(kind));
        let (bytes, name) = self.download(&url)?;
        self.save(&bytes, name, format!("openpatch-{kind}.csv"))
    }

    /// Download the Windows Group Policy package, including a fresh one-use
    /// enrollment token and the internal root CA.
    pub fn export_gpo(&self, ring: &str) -> Result<SavedFile, ApiError> {
        let url = format!("{}/api/v1/reports/gpo?ring={}", self.base_url, urlencode(ring));
        let (bytes, name) = self.download(&url)?;
        self.save(&bytes, name, "openpatch-gpo.zip".to_string())
    }

    /// Save the current certificate revocation list locally.
    pub fn download_crl(&self) -> Result<SavedFile, ApiError> {
        let url = format!("{}/api/v1/pki/crl.pem", self.base_url);
        let (bytes, name) = self.download(&url)?;
        self.save(&bytes, name, "openpatch-crl.pem".to_string())
    }

    /// Save the generated enrolment script this server is serving. The script
    /// reads the one-use token from the environment, so nothing secret is
    /// baked into the downloaded file.
    pub fn download_installer(&self, windows: bool) -> Result<SavedFile, ApiError> {
        let file = if windows { "install.ps1" } else { "install.sh" };
        let url = format!("{}/api/v1/agents/{file}", self.base_url);
        let (bytes, name) = self.download(&url)?;
        self.save(&bytes, name, format!("openpatch-{file}"))
    }

    pub fn create_deployment(
        &self,
        method: &str,
        ring: &str,
        targets: &[DeploymentRequestTarget],
    ) -> Result<DeploymentCreateResponse, ApiError> {
        let url = format!("{}/api/v1/deployments", self.base_url);
        let payload = serde_json::json!({
            "method": method,
            "ring": ring,
            "targets": targets,
        });
        let mut request = self
            .agent()
            .post(&url)
            .set("Content-Type", "application/json");
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.send_string(&payload.to_string()) {
            Ok(response) => response
                .into_json::<DeploymentCreateResponse>()
                .map_err(|err| ApiError::invalid_response(&url, err)),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    pub fn update_deployment_status(
        &self,
        id: &str,
        status: &str,
    ) -> Result<ApiDeployment, ApiError> {
        let url = format!("{}/api/v1/deployments/{}/status", self.base_url, id);
        let payload = serde_json::json!({ "status": status });
        let mut request = self
            .agent()
            .post(&url)
            .set("Content-Type", "application/json");
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.send_string(&payload.to_string()) {
            Ok(response) => {
                let value = response
                    .into_json::<serde_json::Value>()
                    .map_err(|err| ApiError::invalid_response(&url, err))?;
                serde_json::from_value(value.get("deployment").cloned().unwrap_or_default())
                    .map_err(|err| ApiError::invalid_response(&url, err))
            }
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    pub fn download_deployment(&self, id: &str) -> Result<SavedFile, ApiError> {
        let (bytes, name) = self.download(&format!("/api/v1/deployments/{id}/artifact"))?;
        self.save(&bytes, name, "openpatch-deployment.zip".to_string())
    }

    pub fn create_token(&self, note: &str) -> Result<TokenIssued, ApiError> {
        let url = format!("{}/api/v1/tokens", self.base_url);
        let body = serde_json::json!({
            "note": note,
            "expires_in_hours": 24,
            "max_uses": 1,
        });
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.send_json(body) {
            Ok(response) => response
                .into_json::<TokenIssued>()
                .map_err(|err| ApiError::invalid_response(&url, err)),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    pub fn revoke_token(&self, id: &str) -> Result<(), ApiError> {
        let url = format!("{}/api/v1/tokens/{}", self.base_url, id);
        let mut request = self.agent().delete(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        match request.call() {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }

    /// Exchange an operator email/password for a short-lived session token.
    /// Local accounts are checked first; the server then falls back to the
    /// optional directory when it is enabled.
    pub fn login(&self, email: &str, password: &str) -> Result<LoginSession, ApiError> {
        let url = format!("{}/api/v1/auth/login", self.base_url);
        let body = serde_json::json!({ "email": email, "password": password });
        let request = self.agent().post(&url);
        Self::finish(&url, request.send_json(body))
    }

    pub fn revoke_certificate(&self, serial: &str, reason: &str) -> Result<(), ApiError> {
        let url = format!(
            "{}/api/v1/certificates/{}/revoke",
            self.base_url,
            urlencode(serial)
        );
        let body = serde_json::json!({ "reason": reason });
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        let _: serde_json::Value = Self::finish(&url, request.send_json(body))?;
        Ok(())
    }

    /// Test an unsaved directory configuration. The server reuses the sealed
    /// password when the password field is empty.
    pub fn test_directory(
        &self,
        directory: &model::DirectoryState,
        password: &str,
    ) -> Result<DirectoryTestReport, ApiError> {
        let url = format!("{}/api/v1/integrations/directory/test", self.base_url);
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        let body = directory_probe(directory, password);
        Self::finish(&url, request.send_json(body))
    }

    /// Discover AD computer objects for the computer/OU browser.
    pub fn discover_directory(
        &self,
        directory: &model::DirectoryState,
        password: &str,
    ) -> Result<DirectoryDiscovery, ApiError> {
        let url = format!("{}/api/v1/integrations/directory/discover", self.base_url);
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        let body = directory_probe(directory, password);
        Self::finish(&url, request.send_json(body))
    }

    pub fn sync_directory(&self) -> Result<DirectorySyncReport, ApiError> {
        let url = format!("{}/api/v1/integrations/directory/sync", self.base_url);
        let mut request = self.agent().post(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        Self::finish(&url, request.send_json(serde_json::json!({})))
    }

    /// Save the directory integration, including the enabled toggle. The bind
    /// password is only sent when the operator supplies a new one; an empty
    /// value keeps the sealed password already stored on the server.
    pub fn save_directory(
        &self,
        directory: &model::DirectoryState,
        enabled: bool,
        password: &str,
    ) -> Result<(), ApiError> {
        let url = format!("{}/api/v1/integrations/directory", self.base_url);
        let mappings: Vec<serde_json::Value> = directory
            .mappings
            .iter()
            .map(|(kind, matcher, ring, tag)| {
                serde_json::json!({
                    "kind": kind,
                    "match": matcher,
                    "ring": ring,
                    "tag": tag,
                })
            })
            .collect();
        let group_roles: Vec<serde_json::Value> = directory
            .group_roles
            .split([',', ';', '\n'])
            .filter_map(|pair| {
                let (group, role) = pair.split_once('=')?;
                let group = group.trim();
                let role = role.trim();
                if group.is_empty() || role.is_empty() {
                    None
                } else {
                    Some(serde_json::json!({ "group": group, "role": role }))
                }
            })
            .collect();
        let mut body = directory_probe(directory, password);
        if let Some(object) = body.as_object_mut() {
            object.insert("ou_ring_mappings".into(), serde_json::json!(mappings));
            object.insert("group_role_mappings".into(), serde_json::json!(group_roles));
            object.insert(
                "sync_interval_seconds".into(),
                serde_json::json!(directory.sync_minutes.saturating_mul(60)),
            );
            object.insert("enabled".into(), serde_json::json!(enabled));
        }
        let mut request = self.agent().put(&url);
        if !self.admin_token.is_empty() {
            request = request.set("Authorization", &format!("Bearer {}", self.admin_token));
        }
        let _: serde_json::Value = Self::finish(&url, request.send_json(body))?;
        Ok(())
    }

    fn finish<T: for<'de> Deserialize<'de>>(
        url: &str,
        result: Result<ureq::Response, ureq::Error>,
    ) -> Result<T, ApiError> {
        match result {
            Ok(response) => response
                .into_json::<T>()
                .map_err(|err| ApiError::invalid_response(&url, err)),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(ApiError::from_status(&url, code, &body))
            }
            Err(err) => Err(ApiError::network(&url, err)),
        }
    }
}

fn urlencode(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace(':', "%3A")
        .replace('/', "%2F")
        .replace(' ', "%20")
}

/// Build the probe body for test/discover. Empty text fields are omitted on
/// purpose: the server treats a present-but-empty value as "clear this
/// setting", which would drop the saved bind DN or base DN and silently turn
/// discovery into an anonymous search. Omitted fields reuse the saved
/// integration instead.
fn directory_probe(directory: &model::DirectoryState, password: &str) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert("host".into(), serde_json::json!(directory.host.trim()));
    body.insert("port".into(), serde_json::json!(directory.port));
    body.insert("use_tls".into(), serde_json::json!(directory.use_tls));
    if !directory.bind_dn.trim().is_empty() {
        body.insert("bind_dn".into(), serde_json::json!(directory.bind_dn.trim()));
    }
    if !password.is_empty() {
        body.insert("bind_password".into(), serde_json::json!(password));
    }
    if !directory.base_dn.trim().is_empty() {
        body.insert("base_dn".into(), serde_json::json!(directory.base_dn.trim()));
    }
    if !directory.computer_filter.trim().is_empty() {
        body.insert(
            "computer_filter".into(),
            serde_json::json!(directory.computer_filter.trim()),
        );
    }
    if !directory.tls_ca_pem.trim().is_empty() {
        body.insert("tls_ca_pem".into(), serde_json::json!(directory.tls_ca_pem.trim()));
    }
    body.insert(
        "username_attribute".into(),
        serde_json::json!("sAMAccountName"),
    );
    serde_json::Value::Object(body)
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct LoginSession {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub expires_at: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct OllamaResponse {
    #[serde(default)]
    pub response: String,
    #[serde(default)]
    pub model: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ChatResponse {
    #[serde(default)]
    choices: Vec<ChatChoice>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ChatChoice {
    #[serde(default)]
    message: ChatMessage,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ChatMessage {
    #[serde(default)]
    content: Option<String>,
}

fn ai_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(90))
        .build()
}

/// Accept a base URL with or without `/v1`, or a full OpenAI-compatible
/// endpoint. This keeps "http://localhost:11434", ".../v1" and
/// ".../v1/chat/completions" all working from one settings field.
fn openai_base(endpoint: &str) -> String {
    let mut trimmed = endpoint.trim().trim_end_matches('/').to_string();
    for suffix in ["/chat/completions", "/models"] {
        if trimmed.ends_with(suffix) {
            trimmed.truncate(trimmed.len() - suffix.len());
        }
    }
    if trimmed.is_empty() {
        return "http://localhost:11434/v1".into();
    }
    if trimmed.ends_with("/v1") {
        trimmed
    } else {
        format!("{trimmed}/v1")
    }
}


#[derive(Clone, Debug, Default, Deserialize)]
pub struct DirectorySyncReport {
    #[serde(default)]
    pub computers_seen: i64,
    #[serde(default)]
    pub computers_mapped: i64,
    #[serde(default)]
    pub users_seen: i64,
    #[serde(default)]
    pub users_mapped: i64,
    #[serde(default)]
    pub groups_seen: i64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Pull the machine code and human message out of the server's structured
/// error body, so a paused rollout reads as "ring rollout is paused" and the
/// UI still keeps the real HTTP status alongside it.
fn error_details(body: &str) -> (String, String) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return (String::new(), short_body(body));
    };
    let code = value
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(|code| code.as_str())
        .unwrap_or_default()
        .to_string();
    let message = value
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(|message| message.as_str())
        .map(str::to_string)
        .or_else(|| {
            value
                .get("outcome")
                .and_then(|outcome| outcome.get("reason"))
                .and_then(|reason| reason.as_str())
                .map(str::to_string)
        })
        .or_else(|| {
            value
                .get("message")
                .and_then(|message| message.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    (code, message)
}

fn short_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let first = trimmed.lines().next().unwrap_or(trimmed);
    if first.len() > 180 {
        format!("{}…", &first[..180])
    } else {
        first.to_string()
    }
}

/// Turn the transport error into a sentence a non-coder can act on. The most
/// common case in this project is that `docker compose up -d` was never run.
fn friendly_network_message(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("os error 111")
    {
        "No server is listening at this address. The control-plane API is not running, or the URL or port is wrong.".into()
    } else if lower.contains("failed to lookup")
        || lower.contains("dns")
        || lower.contains("name or service not known")
    {
        "This server address could not be found. Check the host name or IP address.".into()
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "The server did not answer in time. Check that it is running and reachable on this network.".into()
    } else {
        text.to_string()
    }
}

/// True when a connection error means "nothing is running there", which the
/// console can explain without treating the sample screens as broken.
pub fn looks_offline(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("no server is listening")
        || lower.contains("connection refused")
        || lower.contains("os error 111")
        || lower.contains("did not answer in time")
}

pub fn normalise_url(input: &str) -> String {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "http://localhost:8080".to_string();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

// ---------------------------------------------------------------------------
// Wire types (mirrors the Go JSON in /server/internal/model)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
pub struct NodesResponse {
    #[serde(default)]
    pub nodes: Vec<ApiNode>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiNode {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub fqdn: String,
    #[serde(default)]
    pub ad_ou: String,
    #[serde(default)]
    pub os_type: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub os_build: String,
    #[serde(default)]
    pub kernel_version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub ip_address: String,
    #[serde(default)]
    pub mac_address: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub enrolled: bool,
    #[serde(default)]
    pub network_mode: String,
    #[serde(default)]
    pub ring_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub pending_reboot: bool,
    #[serde(default)]
    pub last_seen_seconds_ago: Option<i64>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub pending_patches_count: i64,
    #[serde(default)]
    pub open_vulnerabilities_count: i64,
    #[serde(default)]
    pub critical_vulnerabilities_count: i64,
    #[serde(default)]
    pub installed_apps: Vec<ApiApp>,
    #[serde(default)]
    pub patches: Vec<ApiPatch>,
    #[serde(default)]
    pub vulnerabilities: Vec<ApiNodeVuln>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiApp {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub publisher: String,
    #[serde(default)]
    pub cpe_string: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiPatch {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub package_name: String,
    #[serde(default)]
    pub current_version: String,
    #[serde(default)]
    pub target_version: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub advisory_id: String,
    #[serde(default)]
    pub is_security: bool,
    #[serde(default)]
    pub status: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiNodeVuln {
    #[serde(default)]
    pub cve_id: String,
    #[serde(default)]
    pub cvss_v3_score: f64,
    #[serde(default)]
    pub epss_score: f64,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_cisa_kev: bool,
    #[serde(default)]
    pub status: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VulnerabilitiesResponse {
    #[serde(default)]
    pub vulnerabilities: Vec<ApiVulnerability>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiVulnerability {
    #[serde(default)]
    pub cve_id: String,
    #[serde(default)]
    pub cvss_v3_score: f64,
    #[serde(default)]
    pub epss_score: f64,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub affected_cpe: String,
    #[serde(default)]
    pub fixed_version: String,
    #[serde(default)]
    pub is_cisa_kev: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PatchCacheResponse {
    #[serde(default)]
    pub patch_cache: Vec<ApiCache>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiCache {
    #[serde(default)]
    pub package_name: String,
    #[serde(default)]
    pub os_type: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub advisory_or_kb_id: String,
    #[serde(default)]
    pub minio_object_key: String,
    #[serde(default)]
    pub sha256_hash: String,
    #[serde(default)]
    pub file_size_bytes: i64,
    #[serde(default)]
    pub download_status: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TokensResponse {
    #[serde(default)]
    pub tokens: Vec<ApiToken>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiToken {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub token_prefix: String,
    #[serde(default)]
    pub max_uses: i64,
    #[serde(default)]
    pub uses: i64,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenIssued {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub token_prefix: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub max_uses: i64,
    #[serde(default)]
    pub uses: i64,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AuditResponse {
    #[serde(default)]
    pub audit_logs: Vec<ApiAudit>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiAudit {
    #[serde(default)]
    pub actor_id: String,
    #[serde(default)]
    pub actor_type: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target_type: String,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub ip_address: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CertificatesResponse {
    #[serde(default)]
    pub certificates: Vec<ApiCertificate>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiCertificate {
    #[serde(default)]
    pub serial: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub state: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UsersResponse {
    #[serde(default)]
    pub users: Vec<ApiUser>,
    #[serde(default)]
    pub roles: Vec<ApiRole>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiUser {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub last_login_at: Option<String>,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiRole {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub user_count: u32,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DirectoryResponse {
    #[serde(default)]
    pub integration: Option<ApiDirectory>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct PkiStatusResponse {
    #[serde(default)]
    pub mtls_enabled: bool,
    #[serde(default)]
    pub root_fingerprint: String,
    #[serde(default)]
    pub root_expires_at: Option<String>,
    #[serde(default)]
    pub active_certificates: u32,
    #[serde(default)]
    pub revoked_certificates: u32,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiDirectory {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub use_tls: bool,
    #[serde(default)]
    pub base_dn: String,
    #[serde(default)]
    pub bind_dn: String,
    #[serde(default)]
    pub secret_set: bool,
    #[serde(default)]
    pub sync_interval_seconds: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub last_sync_at: Option<String>,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub computer_filter: String,
    #[serde(default)]
    pub user_filter: String,
    #[serde(default)]
    pub username_attribute: String,
    #[serde(default)]
    pub tls_ca_pem: String,
    #[serde(default)]
    pub ou_ring_mappings: Vec<ApiDirectoryMapping>,
    #[serde(default)]
    pub group_role_mappings: Vec<ApiGroupRoleMapping>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiGroupRoleMapping {
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub role: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DirectoryTestReport {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub details: std::collections::BTreeMap<String, String>,
}

impl DirectoryTestReport {
    pub fn summary(&self) -> String {
        let address = self
            .details
            .get("address")
            .cloned()
            .unwrap_or_else(|| format!("{}:{}", self.host, self.port));
        let transport = self
            .details
            .get("transport")
            .map(String::as_str)
            .unwrap_or("ldap");
        let vendor = self.details.get("vendor").map(String::as_str).unwrap_or("");
        let version = self.details.get("version").map(String::as_str).unwrap_or("");
        let base = self
            .details
            .get("base_dn")
            .map(String::as_str)
            .unwrap_or("");
        let mut parts = vec![format!("{address} · {transport}")];
        if !vendor.is_empty() || !version.is_empty() {
            parts.push(format!("{} {}", vendor, version).trim().to_string());
        }
        if !base.is_empty() {
            parts.push(format!("naming context {base}"));
        }
        if self.details.get("anonymous").map(String::as_str) == Some("true") {
            parts.push("anonymous bind".to_string());
        }
        parts.join(" · ")
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DirectoryDiscovery {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub base_dn: String,
    #[serde(default)]
    pub filter: String,
    #[serde(default)]
    pub count: i64,
    #[serde(default)]
    pub enrolled_count: i64,
    #[serde(default)]
    pub online_count: i64,
    #[serde(default)]
    pub pending_count: i64,
    #[serde(default)]
    pub computers: Vec<ApiDirectoryComputer>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub details: std::collections::BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiDirectoryComputer {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub fqdn: String,
    #[serde(default)]
    pub dn: String,
    #[serde(default)]
    pub ou: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub os_service_pack: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub last_logon: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub ring: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub enrolled: bool,
    #[serde(default)]
    pub node_status: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub last_seen_seconds_ago: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiDirectoryMapping {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub r#match: String,
    #[serde(default)]
    pub ring: String,
    #[serde(default)]
    pub tag: String,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub nodes: Vec<ApiNode>,
    pub vulnerabilities: Vec<ApiVulnerability>,
    pub patch_cache: Vec<ApiCache>,
    pub tokens: Vec<ApiToken>,
    pub audit_logs: Vec<ApiAudit>,
    pub certificates: Vec<ApiCertificate>,
    pub roles: Vec<ApiRole>,
    pub users: Vec<ApiUser>,
    pub directory: Option<ApiDirectory>,
    pub pki: Option<PkiStatusResponse>,
    pub rings: Vec<ApiRing>,
    pub feeds: Vec<ApiFeed>,
    pub bundles: Vec<ApiBundleTransfer>,
    pub deployments: Vec<ApiDeployment>,
    pub warnings: Vec<String>,
    /// Sections whose request succeeded in this poll. Optional sections that
    /// failed keep their previous data instead of being cleared.
    pub loaded: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BundlesResponse {
    #[serde(default)]
    pub bundles: Vec<ApiBundleTransfer>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiBundleTransfer {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub size_bytes: i64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub file_count: i64,
    #[serde(default)]
    pub artifact_count: i64,
    #[serde(default)]
    pub signer_fingerprint: String,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DeploymentsResponse {
    #[serde(default)]
    pub deployments: Vec<ApiDeployment>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiDeployment {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub ring_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub token_prefix: String,
    #[serde(default)]
    pub artifact_name: String,
    #[serde(default)]
    pub targets: Vec<ApiDeploymentTarget>,
    #[serde(default)]
    pub target_count: i64,
    #[serde(default)]
    pub enrolled_count: i64,
    #[serde(default)]
    pub online_count: i64,
    #[serde(default)]
    pub pending_count: i64,
    #[serde(default)]
    pub progress_percent: i64,
    #[serde(default)]
    pub dispatched_at: Option<String>,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiDeploymentTarget {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub fqdn: String,
    #[serde(default)]
    pub ou: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub ring: String,
    #[serde(default)]
    pub enrolled: bool,
    #[serde(default)]
    pub agent_state: String,
    #[serde(default)]
    pub last_seen_seconds_ago: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiDeployCommand {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DeploymentCreateResponse {
    #[serde(default)]
    pub job: Option<ApiDeployment>,
    #[serde(default)]
    pub commands: Vec<ApiDeployCommand>,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub artifact_name: String,
    #[serde(default)]
    pub artifact_url: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct DeploymentRequestTarget {
    pub hostname: String,
    pub fqdn: String,
    pub ou: String,
    pub os: String,
    pub ring: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RingsResponse {
    #[serde(default)]
    pub rings: Vec<ApiRing>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiRing {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub priority_order: i64,
    #[serde(default)]
    pub auto_approve_severity: String,
    #[serde(default)]
    pub maintenance_window_cron: String,
    #[serde(default)]
    pub max_failure_percent_threshold: f64,
    #[serde(default)]
    pub reboot_policy: String,
    #[serde(default)]
    pub node_count: i64,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub pause_reason: String,
    #[serde(default)]
    pub total_patches: i64,
    #[serde(default)]
    pub completed_patches: i64,
    #[serde(default)]
    pub failures: i64,
    #[serde(default)]
    pub progress: f64,
    #[serde(default)]
    pub within_window: bool,
    #[serde(default)]
    pub next_window: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FeedsResponse {
    #[serde(default)]
    pub feeds: Vec<ApiFeed>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ApiFeed {
    #[serde(default)]
    pub feed: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub records: i64,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub last_attempt_at: Option<String>,
    #[serde(default)]
    pub last_success_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FeedsSyncResponse {
    #[serde(default)]
    pub results: Vec<FeedResult>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct FeedResult {
    #[serde(default)]
    pub feed: String,
    #[serde(default)]
    pub records: i64,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub error: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct PatchActionOutcome {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub updated: i64,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub queued: bool,
    #[serde(default)]
    pub within_window: bool,
    #[serde(default)]
    pub next_window: Option<String>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RingActionOutcome {
    #[serde(default)]
    pub ring_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub updated: i64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct SavedFile {
    pub label: String,
    pub path: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct BundleExportResponse {
    #[serde(default)]
    pub bundle: ApiBundleTransfer,
    #[serde(default)]
    pub download_url: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct BundleImportOutcome {
    #[serde(default)]
    pub bundle: ApiBundleTransfer,
    #[serde(default)]
    pub report: ImportReport,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ImportReport {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub signer_fingerprint: String,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub files: i64,
    #[serde(default)]
    pub artifacts: i64,
    #[serde(default)]
    pub artifact_bytes: i64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

fn downloads_dir() -> PathBuf {
    if let Ok(value) = std::env::var("OPENPATCH_DOWNLOAD_DIR") {
        if !value.trim().is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home).join("Downloads");
        if candidate.is_dir() {
            return candidate;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn safe_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .trim()
        .trim_matches('.');
    let cleaned: String = base
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "openpatch-download".to_string()
    } else {
        cleaned
    }
}

/// Write a downloaded file into the user's Downloads folder without
/// overwriting an earlier export. Returns the path actually written.
pub fn save_download(name: &str, bytes: &[u8]) -> Result<PathBuf, ApiError> {
    let dir = downloads_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|err| ApiError::local(format!("{}: {err}", dir.display())))?;
    let name = safe_filename(name);
    let mut path = dir.join(&name);
    if path.exists() {
        let stem = path
            .file_stem()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_else(|| "download".to_string());
        let extension = path
            .extension()
            .map(|value| format!(".{}", value.to_string_lossy()))
            .unwrap_or_default();
        for index in 2..1000 {
            let candidate = dir.join(format!("{stem}-{index}{extension}"));
            if !candidate.exists() {
                path = candidate;
                break;
            }
        }
    }
    std::fs::write(&path, bytes)
        .map_err(|err| ApiError::local(format!("{}: {err}", path.display())))?;
    Ok(path)
}

fn disposition_filename(value: &str) -> Option<String> {
    for part in value.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("filename=") {
            return Some(rest.trim_matches('"').to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Mapping into the existing console model
// ---------------------------------------------------------------------------

pub fn apply_snapshot(data: &mut Demo, snapshot: &Snapshot) {
    let loaded = |section: &str| snapshot.loaded.iter().any(|item| item == section);

    // Nodes are always present when a snapshot succeeds. Every other section
    // is only replaced when its own request succeeded; otherwise a temporary
    // 500 would erase the operator's screen until the next poll.
    data.nodes = snapshot.nodes.iter().map(node_to_model).collect();
    if loaded("vulnerabilities") {
        data.vulns = snapshot
            .vulnerabilities
            .iter()
            .map(|v| vulnerability_to_model(v, &snapshot.nodes))
            .collect();
    }
    if loaded("patch_cache") {
        data.cache = snapshot.patch_cache.iter().map(cache_to_model).collect();
    }
    if loaded("tokens") {
        data.tokens = snapshot.tokens.iter().map(token_to_model).collect();
    }
    if loaded("audit") {
        data.audit = snapshot.audit_logs.iter().map(audit_to_model).collect();
    }
    if loaded("certificates") {
        data.certificates = snapshot.certificates.iter().map(certificate_to_model).collect();
    }
    if loaded("operators") {
        data.roles = snapshot.roles.iter().map(role_to_model).collect();
        data.operators = snapshot.users.iter().map(user_to_model).collect();
    }
    if loaded("directory") {
        if let Some(directory) = &snapshot.directory {
            data.directory = directory_to_model(directory);
        } else {
            // A live server with no saved integration must not leave the demo
            // service account in the editable fields. Otherwise the next test
            // or discovery binds as a fictional CN instead of the account the
            // operator types.
            data.directory.bind_dn.clear();
            data.directory.base_dn.clear();
            data.directory.password_set = false;
            data.directory.last_sync = "Not saved on this server".into();
            data.directory.last_error.clear();
        }
    }
    if let (true, Some(pki)) = (loaded("pki"), &snapshot.pki) {
        data.ca = pki_to_model(pki);
    }
    if loaded("rings") {
        data.rings = snapshot.rings.iter().map(ring_to_model).collect();
    }
    if loaded("feeds") {
        data.upstreams = snapshot.feeds.iter().map(feed_to_model).collect();
    }
    if loaded("bundles") {
        data.bundles = snapshot.bundles.iter().map(bundle_to_model).collect();
    }
    if loaded("deployments") {
        data.deployments = snapshot
            .deployments
            .iter()
            .map(deployment_to_model)
            .collect();
    }
}

fn deployment_method(value: &str) -> model::DeployMethod {
    match value {
        "gpo" => model::DeployMethod::Gpo,
        "winrm" => model::DeployMethod::WinRm,
        "ansible" => model::DeployMethod::Ansible,
        _ => model::DeployMethod::Ssh,
    }
}

pub fn deployment_to_model(item: &ApiDeployment) -> model::Deployment {
    let targets = item
        .targets
        .iter()
        .map(|target| {
            let state = if !target.enrolled {
                model::AgentState::PendingEnrollment
            } else {
                match target.agent_state.as_str() {
                    "online" => model::AgentState::Online,
                    _ => model::AgentState::Offline,
                }
            };
            model::DeploymentTarget {
                hostname: target.hostname.clone(),
                fqdn: target.fqdn.clone(),
                ou: target.ou.clone(),
                os: target.os.clone(),
                ring: if target.ring.is_empty() {
                    item.ring_id.clone()
                } else {
                    target.ring.clone()
                },
                enrolled: target.enrolled,
                agent_state: state,
                last_seen: if target.enrolled {
                    humanise_age(target.last_seen_seconds_ago)
                } else {
                    "Never".to_string()
                },
            }
        })
        .collect();
    model::Deployment {
        id: item.id.clone(),
        method: deployment_method(&item.method),
        ring: if item.ring_id.is_empty() {
            "Unassigned".to_string()
        } else {
            item.ring_id.clone()
        },
        status: item.status.clone(),
        created_by: item.created_by.clone(),
        token_prefix: item.token_prefix.clone(),
        artifact_name: item.artifact_name.clone(),
        target_count: item.target_count.max(0) as usize,
        enrolled: item.enrolled_count.max(0) as usize,
        online: item.online_count.max(0) as usize,
        pending: item.pending_count.max(0) as usize,
        progress: item.progress_percent.clamp(0, 100) as u8,
        created: short_time(&item.created_at),
        dispatched: item
            .dispatched_at
            .as_deref()
            .map(short_time)
            .unwrap_or_default(),
        targets,
    }
}

fn bundle_to_model(item: &ApiBundleTransfer) -> model::Bundle {
    let direction = if item.direction == "import" { "Import" } else { "Export" };
    model::Bundle {
        name: if item.filename.is_empty() {
            item.id.clone()
        } else {
            item.filename.clone()
        },
        size: human_bytes(item.size_bytes.max(0) as u64),
        created: short_time(&item.created_at),
        direction: direction.to_string(),
        signed: !item.signer_fingerprint.is_empty() && item.status != "failed",
    }
}

fn ring_to_model(ring: &ApiRing) -> model::Ring {
    let state = match ring.state.as_str() {
        "complete" => model::RingState::Complete,
        "in_progress" => model::RingState::InProgress,
        "paused" => model::RingState::Paused,
        "rolled_back" => model::RingState::RolledBack,
        _ => model::RingState::Scheduled,
    };
    let window = cron_label(&ring.maintenance_window_cron);
    let mut logs = vec![
        format!("definition · priority {} · {} nodes", ring.priority_order, ring.node_count),
        format!("maintenance window · {window}"),
        format!(
            "{} of {} patches installed · {} failed",
            ring.completed_patches, ring.total_patches, ring.failures
        ),
        format!(
            "failure budget {:.1}% · auto-approve {}",
            ring.max_failure_percent_threshold, ring.auto_approve_severity
        ),
        format!("reboot policy · {}", ring.reboot_policy.replace('_', " ")),
    ];
    if ring.state == "paused" && !ring.pause_reason.is_empty() {
        logs.push(format!("PAUSED · {}", ring.pause_reason));
    }
    if let Some(next) = &ring.next_window {
        if !ring.within_window {
            logs.push(format!("next window opens {}", short_time(next)));
        }
    }
    logs.push(format!("rollout state · {}", ring.state.replace('_', " ")));
    model::Ring {
        id: ring.id.clone(),
        name: ring.name.clone(),
        priority: ring.priority_order.clamp(0, 255) as u8,
        auto_approve: title_action(&ring.auto_approve_severity),
        window: window,
        threshold: ring.max_failure_percent_threshold as f32,
        reboot_policy: ring.reboot_policy.replace('_', " "),
        nodes: ring.node_count.max(0) as u32,
        progress: ring.progress.clamp(0.0, 1.0) as f32,
        state,
        failures: ring.failures.max(0) as u32,
        total: ring.total_patches.max(0) as u32,
        logs,
    }
}

fn feed_to_model(feed: &ApiFeed) -> model::Upstream {
    let (name, detail) = match feed.feed.as_str() {
        "osv" => ("OSV.dev", "Open source vulnerability feed"),
        "cisa_kev" => ("CISA KEV", "Known exploited vulnerabilities"),
        "epss" => ("FIRST EPSS", "Exploit prediction scores"),
        other => (other, "Vulnerability catalog"),
    };
    let count = if feed.records >= 1000 {
        format!("{:.1}k records", feed.records as f64 / 1000.0)
    } else {
        format!("{} records", feed.records)
    };
    model::Upstream {
        name: name.to_string(),
        detail: detail.to_string(),
        last_sync: feed
            .last_success_at
            .as_deref()
            .map(short_time)
            .unwrap_or_else(|| "never".to_string()),
        item_count: count,
        ok: feed.status == "ok",
    }
}

fn cron_label(spec: &str) -> String {
    let parts: Vec<&str> = spec.split_whitespace().collect();
    if parts.len() != 5 {
        return if spec.is_empty() {
            "continuous".to_string()
        } else {
            format!("custom · {spec}")
        };
    }
    let time = format!("{:0>2}:{:0>2}", parts[1].trim_start_matches('0'), parts[0].trim_start_matches('0'));
    let days = match parts[4] {
        "*" => "every day".to_string(),
        "1-5" => "Mon–Fri".to_string(),
        "6" => "Saturday".to_string(),
        "0" | "7" => "Sunday".to_string(),
        other => format!("day {other}"),
    };
    format!("{days} · {time} UTC")
}

fn certificate_to_model(cert: &ApiCertificate) -> model::SecurityCert {
    let state = match cert.state.as_str() {
        "revoked" => "Revoked",
        "expired" => "Expired",
        _ => "Active",
    };
    model::SecurityCert {
        serial: cert.serial.clone(),
        host: cert.hostname.clone(),
        fingerprint: cert.fingerprint.clone(),
        expires: short_time(&cert.expires_at),
        state: state.to_string(),
        reason: if cert.reason.is_empty() {
            cert.revoked_at.clone().unwrap_or_default()
        } else {
            cert.reason.clone()
        },
    }
}

fn role_to_model(role: &ApiRole) -> model::RoleMatrix {
    let label = match role.name.as_str() {
        "super_admin" => "Super admin".to_string(),
        "patch_operator" => "Patch operator".to_string(),
        "security_auditor" => "Security auditor".to_string(),
        other => title_action(other),
    };
    model::RoleMatrix {
        name: role.name.clone(),
        label,
        description: role.description.clone(),
        permissions: role.permissions.clone(),
        members: role.user_count,
    }
}

fn user_to_model(user: &ApiUser) -> model::Operator {
    model::Operator {
        name: if user.display_name.is_empty() {
            user.email.clone()
        } else {
            user.display_name.clone()
        },
        email: user.email.clone(),
        role: user.role.clone(),
        source: if user.source == "ldap" {
            "Directory".to_string()
        } else {
            "Local".to_string()
        },
        last_login: user
            .last_login_at
            .as_deref()
            .map(short_time)
            .unwrap_or_else(|| "never".to_string()),
        state: if user.disabled { "Disabled" } else { "Active" }.to_string(),
    }
}

fn directory_to_model(directory: &ApiDirectory) -> model::DirectoryState {
    model::DirectoryState {
        host: directory.host.clone(),
        port: directory.port,
        use_tls: directory.use_tls,
        base_dn: directory.base_dn.clone(),
        bind_dn: directory.bind_dn.clone(),
        password_set: directory.secret_set,
        sync_minutes: (directory.sync_interval_seconds / 60).max(1),
        last_sync: directory
            .last_sync_at
            .as_deref()
            .map(short_time)
            .unwrap_or_else(|| "never".to_string()),
        last_error: directory.last_error.clone(),
        computer_filter: if directory.computer_filter.is_empty() {
            "(objectCategory=computer)".to_string()
        } else {
            directory.computer_filter.clone()
        },
        tls_ca_pem: directory.tls_ca_pem.clone(),
        group_roles: directory
            .group_role_mappings
            .iter()
            .filter(|mapping| !mapping.group.trim().is_empty() && !mapping.role.trim().is_empty())
            .map(|mapping| format!("{}={}", mapping.group.trim(), mapping.role.trim()))
            .collect::<Vec<_>>()
            .join(", "),
        mappings: directory
            .ou_ring_mappings
            .iter()
            .map(|mapping| {
                (
                    mapping.kind.clone(),
                    mapping.r#match.clone(),
                    mapping.ring.clone(),
                    mapping.tag.clone(),
                )
            })
            .collect(),
    }
}

fn pki_to_model(pki: &PkiStatusResponse) -> model::CertificateAuthority {
    model::CertificateAuthority {
        fingerprint: if pki.root_fingerprint.is_empty() {
            "—".to_string()
        } else {
            pki.root_fingerprint.clone()
        },
        valid_until: pki
            .root_expires_at
            .as_deref()
            .map(short_time)
            .unwrap_or_else(|| "—".to_string()),
        active: pki.active_certificates,
        revoked: pki.revoked_certificates,
        enabled: pki.mtls_enabled,
    }
}

fn node_to_model(node: &ApiNode) -> model::Node {
    let os_label = match node.os_type.as_str() {
        "windows" => "Windows",
        "linux" => "Linux",
        "macos" => "macOS",
        _ => "Unknown",
    };
    let status = match node.status.as_str() {
        "offline" => model::NodeStatus::Offline,
        "patching" => model::NodeStatus::Patching,
        _ => model::NodeStatus::Online,
    };
    let patches = node.patches.iter().map(patch_to_model).collect();
    let apps = node
        .installed_apps
        .iter()
        .map(|app| model::InstalledApp {
            name: app.name.clone(),
            version: app.version.clone(),
            publisher: app.publisher.clone(),
            cpe: app.cpe_string.clone(),
        })
        .collect();
    let cves = node
        .vulnerabilities
        .iter()
        .filter(|v| v.status != "remediated")
        .map(|v| v.cve_id.clone())
        .collect();
    let risk = risk_score(&node.vulnerabilities);

    model::Node {
        id: node.id.clone(),
        hostname: node.hostname.clone(),
        fqdn: node.fqdn.clone(),
        ou: node.ad_ou.clone(),
        os: node.os_type.clone(),
        os_label: os_label.to_string(),
        os_version: node.os_version.clone(),
        build: node.os_build.clone(),
        kernel: node.kernel_version.clone(),
        arch: node.arch.clone(),
        ip: node.ip_address.clone(),
        mac: node.mac_address.clone(),
        agent_version: node.agent_version.clone(),
        enrolled: node.enrolled,
        mode: if node.network_mode == "offline_lan" {
            "Offline LAN".to_string()
        } else {
            "Online".to_string()
        },
        ring: if node.ring_id.is_empty() {
            "Unassigned".to_string()
        } else {
            node.ring_id.clone()
        },
        status,
        reboot: node.pending_reboot,
        last_seen: humanise_age(node.last_seen_seconds_ago),
        tags: node.tags.clone(),
        patches,
        apps,
        cves,
        checks: Vec::new(),
        risk,
        cpu: 0.0,
        memory: 0.0,
        disk: 0.0,
        uptime: String::new(),
    }
}

fn patch_to_model(patch: &ApiPatch) -> model::Patch {
    let status = match patch.status.as_str() {
        "approved" => model::PatchStatus::Approved,
        "caching" => model::PatchStatus::Caching,
        "cached_ready" | "scheduled" => model::PatchStatus::Ready,
        "installing" => model::PatchStatus::Installing,
        "installed" => model::PatchStatus::Installed,
        "failed" => model::PatchStatus::Failed,
        "rolled_back" => model::PatchStatus::RolledBack,
        _ => model::PatchStatus::Pending,
    };
    let kb = if !patch.advisory_id.is_empty() {
        patch.advisory_id.clone()
    } else {
        patch.package_name.clone()
    };
    let title = if patch.current_version.is_empty() {
        format!("{} → {}", patch.package_name, patch.target_version)
    } else {
        format!(
            "{} {} → {}",
            patch.package_name, patch.current_version, patch.target_version
        )
    };
    model::Patch {
        kb,
        title,
        severity: severity(&patch.severity),
        size_mb: 0.0,
        status,
        security: patch.is_security,
        cve: if patch.advisory_id.starts_with("CVE-") {
            Some(patch.advisory_id.clone())
        } else {
            None
        },
    }
}

fn vulnerability_to_model(v: &ApiVulnerability, nodes: &[ApiNode]) -> model::Vuln {
    let affected = nodes
        .iter()
        .filter(|n| n.vulnerabilities.iter().any(|nv| nv.cve_id == v.cve_id))
        .count() as u32;
    model::Vuln {
        cve: v.cve_id.clone(),
        title: first_sentence(&v.description, &v.cve_id),
        cvss: v.cvss_v3_score as f32,
        epss: v.epss_score as f32,
        kev: v.is_cisa_kev,
        severity: severity(&v.severity),
        affected: if v.affected_cpe.is_empty() {
            "Fleet inventory".to_string()
        } else {
            v.affected_cpe.clone()
        },
        fixed: if v.fixed_version.is_empty() {
            "Awaiting vendor fix".to_string()
        } else {
            v.fixed_version.clone()
        },
        status: model::VulnStatus::Open,
        nodes: affected,
    }
}

fn cache_to_model(item: &ApiCache) -> model::CacheItem {
    let status = match item.download_status.as_str() {
        "cached" => "Cached",
        "downloading" => "Downloading",
        "failed" => "Failed",
        _ => "Queued",
    };
    model::CacheItem {
        name: item.package_name.clone(),
        platform: match item.os_type.as_str() {
            "windows" => "Windows",
            "linux" => "Linux",
            "macos" => "macOS",
            _ => "Any",
        }
        .to_string(),
        version: item.version.clone(),
        size: human_bytes(item.file_size_bytes.max(0) as u64),
        object: item.minio_object_key.clone(),
        sha: if item.sha256_hash.len() > 16 {
            format!("{}…", &item.sha256_hash[..16])
        } else {
            item.sha256_hash.clone()
        },
        status: status.to_string(),
        progress: if status == "Cached" { 1.0 } else { 0.0 },
        last_access: if status == "Cached" {
            "cached".to_string()
        } else {
            "queued".to_string()
        },
    }
}

fn token_to_model(token: &ApiToken) -> model::EnrollmentToken {
    let state = match token.state.as_str() {
        "revoked" => "Revoked",
        "used" | "expired" => "Used",
        _ => "Active",
    };
    model::EnrollmentToken {
        id: token.id.clone(),
        token: token.token_prefix.clone(),
        created: short_time(&token.created_at),
        expires: short_time(&token.expires_at),
        uses: format!("{} / {}", token.uses, token.max_uses),
        state: state.to_string(),
    }
}

fn audit_to_model(entry: &ApiAudit) -> model::AuditEntry {
    let target = if entry.target_type.is_empty() && entry.target_id.is_empty() {
        "—".to_string()
    } else if entry.target_id.is_empty() {
        entry.target_type.clone()
    } else {
        format!("{} · {}", entry.target_type, entry.target_id)
    };
    model::AuditEntry {
        time: short_time(&entry.created_at),
        actor: if entry.actor_id.is_empty() {
            "system".to_string()
        } else {
            entry.actor_id.clone()
        },
        actor_type: entry.actor_type.clone(),
        action: title_action(&entry.action),
        target,
        ip: if entry.ip_address.is_empty() {
            "—".to_string()
        } else {
            entry.ip_address.clone()
        },
    }
}

fn severity(raw: &str) -> Severity {
    match raw.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Low,
    }
}

fn risk_score(vulns: &[ApiNodeVuln]) -> u8 {
    let mut score = 0u32;
    for v in vulns.iter().filter(|v| v.status != "remediated") {
        score += match v.severity.as_str() {
            "critical" => 30,
            "high" => 12,
            "medium" => 4,
            _ => 1,
        };
    }
    score.min(100) as u8
}

fn first_sentence(text: &str, fallback: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    let end = trimmed.find(". ").map(|i| i + 1).unwrap_or(trimmed.len());
    let sentence = &trimmed[..end.min(trimmed.len())];
    if sentence.len() > 110 {
        format!("{}…", &sentence[..110])
    } else {
        sentence.to_string()
    }
}

fn humanise_age(seconds: Option<i64>) -> String {
    match seconds {
        None => "never".to_string(),
        Some(value) if value < 60 => format!("{value} sec ago"),
        Some(value) if value < 3600 => format!("{} min ago", value / 60),
        Some(value) if value < 86_400 => format!("{} hr ago", value / 3600),
        Some(value) => format!("{} days ago", value / 86_400),
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// RFC3339 timestamps come from the server; show "YYYY-MM-DD HH:MM" without
/// pulling a date library into the desktop binary.
fn short_time(raw: &str) -> String {
    if raw.len() >= 16 {
        raw[..16].replace('T', " ")
    } else if raw.is_empty() {
        "—".to_string()
    } else {
        raw.to_string()
    }
}

fn title_action(action: &str) -> String {
    let mut chars = action.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str().replace('.', " ")),
        None => action.to_string(),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_error_keeps_status_and_message() {
        let body = r#"{"error":{"code":"rollout_blocked","message":"ring rollout is paused"}}"#;
        let error = ApiError::from_status("http://localhost/api", 409, body);
        assert_eq!(error.status, Some(409));
        assert_eq!(error.code, "rollout_blocked");
        assert_eq!(error.message, "ring rollout is paused");
        assert_eq!(error.kind, ApiErrorKind::Conflict);
        assert!(error.to_string().contains("HTTP 409"));
    }

    #[test]
    fn outcome_reason_is_used_as_fallback() {
        let body = r#"{"outcome":{"reason":"outside the maintenance window"}}"#;
        let error = ApiError::from_status("http://localhost/api", 422, body);
        assert_eq!(error.message, "outside the maintenance window");
        assert!(!error.is_transient());
    }

    #[test]
    fn server_errors_are_transient_and_auth_is_not() {
        assert!(ApiError::from_status("x", 503, "").is_transient());
        assert!(ApiError::from_status("x", 401, "").is_auth());
        assert!(!ApiError::from_status("x", 400, "").is_transient());
    }

    #[test]
    fn directory_probe_omits_blank_fields_so_saved_values_survive() {
        let mut directory = crate::model::demo().directory;
        directory.bind_dn.clear();
        directory.base_dn.clear();
        directory.computer_filter.clear();
        let body = directory_probe(&directory, "");
        assert_eq!(body.get("host").and_then(|v| v.as_str()), Some("192.0.2.10"));
        assert!(body.get("bind_dn").is_none());
        assert!(body.get("base_dn").is_none());
        assert!(body.get("computer_filter").is_none());
        assert!(body.get("bind_password").is_none());
    }

    #[test]
    fn openai_chat_parses_local_model_response() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 8192];
            let _ = stream.read(&mut request);
            let body = r#"{"choices":[{"message":{"content":"local model answer"}}]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        let answer = ApiClient::ai_chat(
            &format!("http://{address}"),
            "test-model",
            "",
            "system",
            "hello",
        )
        .unwrap();
        assert_eq!(answer, "local model answer");
        server.join().unwrap();
    }

    #[test]
    fn openai_endpoint_shapes_normalise() {
        assert_eq!(super::openai_base("http://localhost:11434"), "http://localhost:11434/v1");
        assert_eq!(super::openai_base("http://localhost:11434/"), "http://localhost:11434/v1");
        assert_eq!(super::openai_base("http://localhost:11434/v1"), "http://localhost:11434/v1");
        assert_eq!(
            super::openai_base("https://api.example.test/v1/chat/completions"),
            "https://api.example.test/v1"
        );
        assert_eq!(
            super::openai_base("https://api.example.test/v1/models"),
            "https://api.example.test/v1"
        );
    }

    #[test]
    fn directory_probe_carries_explicit_credentials() {
        let directory = crate::model::demo().directory;
        let body = directory_probe(&directory, "not-a-real-password");
        assert_eq!(
            body.get("bind_dn").and_then(|v| v.as_str()),
            Some(directory.bind_dn.as_str())
        );
        assert_eq!(
            body.get("bind_password").and_then(|v| v.as_str()),
            Some("not-a-real-password")
        );
    }

    #[test]
    fn live_server_without_integration_clears_demo_bind_account() {
        let mut data = crate::model::demo();
        assert!(!data.directory.bind_dn.is_empty());
        let snapshot = Snapshot {
            directory: None,
            loaded: vec!["directory".into()],
            ..Default::default()
        };
        apply_snapshot(&mut data, &snapshot);
        assert!(data.directory.bind_dn.is_empty());
        assert!(data.directory.base_dn.is_empty());
        assert!(!data.directory.password_set);
    }
}
