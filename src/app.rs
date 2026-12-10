use crate::api::{self, ApiClient};
use crate::ldap;
use crate::localenv;
use crate::model::{self, AuditEntry, Demo};
use crate::stack;
use crate::theme;
use crate::views;
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, Color32, Context, CornerRadius, FontFamily, FontId, Frame, Layout, Margin,
    Order, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, TextEdit, Ui, Vec2,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

const DEMO_BIND_DN: &str = "CN=svc-openpatch,OU=Service,DC=example,DC=com";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Endpoints,
    Vulnerabilities,
    Rings,
    Cache,
    Deploy,
    Stack,
    Security,
    Ai,
    Trust,
    Audit,
}

impl Tab {
    pub fn title(self) -> &'static str {
        match self {
            Tab::Overview => "Fleet overview",
            Tab::Endpoints => "Endpoints",
            Tab::Vulnerabilities => "Vulnerabilities",
            Tab::Rings => "Patch rings",
            Tab::Cache => "Patch cache",
            Tab::Deploy => "Deploy & directory",
            Tab::Stack => "Self-host stack",
            Tab::Security => "Security & access",
            Tab::Ai => "AI copilot",
            Tab::Trust => "Trust & roadmap",
            Tab::Audit => "Audit & reports",
        }
    }
    pub fn subtitle(self) -> &'static str {
        match self {
            Tab::Overview => "Patch posture and exposure across the managed fleet",
            Tab::Endpoints => "Live inventory, installed software and pending patches",
            Tab::Vulnerabilities => "Prioritized CVEs with CISA KEV and FIRST EPSS context",
            Tab::Rings => "Staged rollouts, maintenance windows and one-click rollback",
            Tab::Cache => "Self-hosted local patch cache, upstream sync and air-gap bundles",
            Tab::Deploy => "Enrollment, installers, GPO export and AD/LDAP integration",
            Tab::Stack => "Every application and service that makes OpenPatch run, and what is online",
            Tab::Security => "mTLS certificates, operator roles and directory access",
            Tab::Ai => "Local or bring-your-own model for triage, RCA and operator drafts",
            Tab::Trust => "Hardening posture, open-source sustainability and the patch-market landscape",
            Tab::Audit => "Immutable activity trail and compliance report exports",
        }
    }
    fn icon(self) -> Icon {
        match self {
            Tab::Overview => Icon::Grid,
            Tab::Endpoints => Icon::Monitor,
            Tab::Vulnerabilities => Icon::Shield,
            Tab::Rings => Icon::Layers,
            Tab::Cache => Icon::Database,
            Tab::Deploy => Icon::Rocket,
            Tab::Stack => Icon::Server,
            Tab::Security => Icon::Lock,
            Tab::Ai => Icon::Spark,
            Tab::Trust => Icon::Compass,
            Tab::Audit => Icon::Clipboard,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NodeTab {
    Overview,
    Software,
    Patches,
    Vulnerabilities,
    Hardening,
    Ai,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Modal {
    None,
    RollbackRing(usize),
    ExportBundle,
    ImportBundle,
    AiBrief,
    EvictCache,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ConnState {
    Demo,
    /// The person cleared the samples and has not connected yet.
    Empty,
    Connecting,
    Live,
    /// A previous snapshot is still on screen, but the latest poll failed.
    /// Keeping this state separate makes errors persistent and non-flashing.
    Degraded(String),
    Error(String),
}

impl ConnState {
    pub fn is_live(&self) -> bool {
        matches!(self, ConnState::Live | ConnState::Degraded(_))
    }

    pub fn error(&self) -> Option<&str> {
        match self {
            ConnState::Error(message) | ConnState::Degraded(message) => Some(message),
            _ => None,
        }
    }
}

/// Where the rows in the "Discovered computers" tab came from. Keeping this
/// separate from the connection state is what stops demo rows from surviving
/// a live discovery attempt and being mistaken for real AD objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectorySource {
    None,
    Demo,
    Live,
    Failed,
}

impl DirectorySource {
    pub fn label(self) -> &'static str {
        match self {
            DirectorySource::None => "NOT QUERIED",
            DirectorySource::Demo => "SAMPLE",
            DirectorySource::Live => "LIVE AD",
            DirectorySource::Failed => "NO RESULT",
        }
    }
}

pub enum ApiMsg {
    Snapshot(Result<api::Snapshot, String>),
    Token(Result<api::TokenIssued, String>),
    Revoked(Result<String, String>),
    Login(Result<api::LoginSession, String>),
    CertificateRevoked(Result<String, String>),
    DirectoryTested(Result<String, String>),
    /// The bool is true when the rows came from this app's direct LDAP
    /// connection instead of the control plane.
    DirectoryDiscovered(Result<api::DirectoryDiscovery, String>, bool),
    DirectorySynced(Result<api::DirectorySyncReport, String>),
    DirectorySaved(Result<bool, String>),
    PatchActioned(Result<api::PatchActionOutcome, String>),
    RingActioned(Result<api::RingActionOutcome, String>),
    FeedsSynced(Result<Vec<api::FeedResult>, String>),
    BundleExported(Result<api::SavedFile, String>),
    BundleImported(Result<api::BundleImportOutcome, String>),
    ReportExported(Result<api::SavedFile, String>),
    GpoExported(Result<api::SavedFile, String>),
    CrlDownloaded(Result<api::SavedFile, String>),
    InstallerDownloaded(Result<api::SavedFile, String>),
    AiBriefed(Result<String, String>),
    CopilotAnswered(Result<String, String>),
    CopilotTested(Result<String, String>),
    DeploymentCreated(Result<api::DeploymentCreateResponse, String>),
    DeploymentStatus(Result<api::ApiDeployment, String>),
    DeploymentDownloaded(Result<api::SavedFile, String>),
}

pub enum StackMsg {
    Probed(Box<stack::StackStatus>),
    Started(Result<String, String>),
}

struct Shot {
    path: PathBuf,
    frames: u32,
    requested: bool,
    saved: Arc<AtomicBool>,
}

pub struct App {
    pub data: Demo,
    pub tab: Tab,
    pub theme_mode: theme::ThemeMode,
    pub selected_node: Option<usize>,
    pub node_tab: NodeTab,
    pub search: String,
    pub node_search: String,
    pub node_os: String,
    pub node_status: String,
    pub node_ring: String,
    pub vuln_scope: String,
    pub vuln_search: String,
    pub cache_search: String,
    pub audit_search: String,
    pub audit_actor: String,
    pub toast: Option<String>,
    pub toast_at: f64,
    pub toast_is_error: bool,
    pub modal: Modal,
    pub sync_started: Option<f64>,
    pub pending_install: Option<(usize, f64)>,
    pub new_token_seq: u32,
    pub deploy_os: usize,
    pub selected_ring: usize,
    pub ai_brief: bool,
    pub lru_threshold: f32,
    pub ad_enabled: bool,
    pub directory_password: String,
    pub directory_status: String,
    pub directory_busy: bool,
    pub directory_computers: Vec<model::DirectoryComputer>,
    pub directory_source: DirectorySource,
    pub directory_computer_search: String,
    pub deploy_bottom_tab: usize,
    /// Lower-cased hostnames checked in the discovered-computer table.
    pub selected_computers: HashSet<String>,
    pub deploy_method: model::DeployMethod,
    pub deploy_ring: String,
    pub deploy_ou_filter: String,
    pub deploy_busy: bool,
    pub deploy_commands: Vec<model::DeployCommand>,
    pub deploy_plan_job: Option<model::Deployment>,
    pub deploy_artifact_url: String,
    pub deploy_token: String,
    pub deploy_note: String,
    pub deploy_status_text: String,
    pub notifications_open: bool,
    pub api_url: String,
    pub api_token: String,
    pub api_email: String,
    pub api_password: String,
    pub api_panel_open: bool,
    /// "Where do I get this token?" card on the connect panel. Collapsed by
    /// default so the panel stays short for people who already have a token.
    pub api_help_open: bool,
    /// Result of the last Generate / local .env action, shown once in the panel.
    pub api_token_note: Option<String>,
    /// `OPENPATCH_ADMIN_TOKEN` found in a local `.env`, if any. Nothing is
    /// loaded into the field until the operator presses Use this token.
    pub local_token: Option<localenv::LocalToken>,
    /// Last answer from the Stack screen's Docker/API probe.
    pub stack_status: Option<stack::StackStatus>,
    pub stack_busy: bool,
    pub stack_starting: bool,
    pub stack_note: Option<String>,
    stack_tx: Sender<StackMsg>,
    stack_rx: Receiver<StackMsg>,
    pub bundle_include_artifacts: bool,
    pub bundle_import_path: String,
    pub bundle_allow_untrusted: bool,
    pub bundle_busy: bool,
    pub conn: ConnState,
    api_tx: Sender<ApiMsg>,
    api_rx: Receiver<ApiMsg>,
    pub pending_api: bool,
    pub last_pull_at: f64,
    pub api_failures: u32,
    pub live_warnings: Vec<String>,
    pub full_token: Option<String>,
    pub ai_response: Option<String>,
    pub ai_error: Option<String>,
    pub ai_busy: bool,
    /// AI copilot page state. Kept separate from the per-endpoint drawer's
    /// one-shot brief so an open endpoint does not overwrite the page.
    pub copilot_provider: usize,
    pub copilot_endpoint: String,
    pub copilot_model: String,
    pub copilot_key: String,
    pub copilot_prompt: String,
    pub copilot_use_case: usize,
    pub copilot_reply: Option<String>,
    pub copilot_error: Option<String>,
    pub copilot_busy: bool,
    pub copilot_last: String,
    pub copilot_sample: bool,
    pub copilot_test: String,
    pub trust_tab: usize,
    /// Verification hook: start long pages scrolled to the dense table.
    pub start_scrolled: bool,
    /// Set by the AD quick-start card; the next Deploy frame scrolls the
    /// directory form into view so the person can type the password at once.
    pub focus_directory: bool,
    directory_auto_discover: bool,
    directory_auto_attempted: bool,
    shot: Option<Shot>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        screenshot: Option<PathBuf>,
        start_tab: Option<&str>,
        start_node: Option<usize>,
        api_url: Option<String>,
        api_token: Option<String>,
        auto_discover: bool,
        demo_nodes: Option<usize>,
        zoom: Option<f32>,
        scroll_bottom: bool,
        initial_search: Option<String>,
        start_node_tab: Option<String>,
        open_notifications: bool,
        deploy_preview: bool,
        deploy_tab: Option<usize>,
        dark_theme: bool,
    ) -> Self {
        theme::install(&cc.egui_ctx);
        let theme_mode = if dark_theme {
            theme::ThemeMode::Dark
        } else {
            theme::ThemeMode::Light
        };
        theme::apply(&cc.egui_ctx, theme_mode);
        if let Some(zoom) = zoom {
            cc.egui_ctx.set_zoom_factor(zoom);
        }
        let (api_tx, api_rx) = mpsc::channel();
        let (stack_tx, stack_rx) = mpsc::channel();
        let launch_live = api_url.is_some();
        let mut initial = model::demo();
        if let Some(count) = demo_nodes {
            model::scale_demo_nodes(&mut initial, count.max(1));
        }
        let mut app = Self {
            data: initial,
            tab: match start_tab.unwrap_or("overview").to_ascii_lowercase().as_str() {
                "endpoints" | "nodes" => Tab::Endpoints,
                "vulnerabilities" | "vulns" => Tab::Vulnerabilities,
                "rings" => Tab::Rings,
                "cache" => Tab::Cache,
                "deploy" => Tab::Deploy,
                "stack" | "system" | "components" => Tab::Stack,
                "security" | "access" => Tab::Security,
                "ai" | "copilot" => Tab::Ai,
                "trust" | "roadmap" => Tab::Trust,
                "audit" => Tab::Audit,
                _ => Tab::Overview,
            },
            selected_node: start_node,
            node_tab: NodeTab::Overview,
            theme_mode,
            search: String::new(),
            node_search: String::new(),
            node_os: "All".into(),
            node_status: "All".into(),
            node_ring: "All".into(),
            vuln_scope: "Open".into(),
            vuln_search: String::new(),
            cache_search: String::new(),
            audit_search: String::new(),
            audit_actor: "All".into(),
            toast: None,
            toast_at: 0.0,
            toast_is_error: false,
            modal: Modal::None,
            sync_started: None,
            pending_install: None,
            new_token_seq: 0,
            deploy_os: 0,
            selected_ring: 1,
            ai_brief: false,
            lru_threshold: 75.0,
            ad_enabled: true,
            directory_password: String::new(),
            directory_status: String::from("Ready · press Test connection to read the RootDSE"),
            directory_busy: false,
            directory_computers: Vec::new(),
            directory_source: DirectorySource::None,
            directory_computer_search: String::new(),
            deploy_bottom_tab: 0,
            selected_computers: HashSet::new(),
            deploy_method: model::DeployMethod::Gpo,
            deploy_ring: "Production".into(),
            deploy_ou_filter: "All OUs".into(),
            deploy_busy: false,
            deploy_commands: Vec::new(),
            deploy_plan_job: None,
            deploy_artifact_url: String::new(),
            deploy_token: String::new(),
            deploy_note: String::new(),
            deploy_status_text:
                "Select discovered computers, choose a method, then generate a deployment."
                    .into(),
            notifications_open: false,
            api_url: api_url.unwrap_or_else(|| "http://localhost:8080".into()),
            api_token: api_token.unwrap_or_default(),
            api_email: String::new(),
            api_password: String::new(),
            api_panel_open: false,
            api_help_open: false,
            api_token_note: None,
            local_token: localenv::find_admin_token(),
            stack_status: None,
            stack_busy: false,
            stack_starting: false,
            stack_note: None,
            stack_tx,
            stack_rx,
            bundle_include_artifacts: true,
            bundle_import_path: String::new(),
            bundle_allow_untrusted: false,
            bundle_busy: false,
            conn: ConnState::Demo,
            api_tx,
            api_rx,
            pending_api: false,
            last_pull_at: 0.0,
            api_failures: 0,
            live_warnings: Vec::new(),
            full_token: None,
            ai_response: None,
            ai_error: None,
            ai_busy: false,
            copilot_provider: 0,
            copilot_endpoint: "http://localhost:11434".into(),
            copilot_model: "llama3.1:8b".into(),
            copilot_key: String::new(),
            copilot_prompt: "Prioritize this week's patching for the fleet. Start with CISA KEV exposures and reboot-pending endpoints.".into(),
            copilot_use_case: 0,
            copilot_reply: None,
            copilot_error: None,
            copilot_busy: false,
            copilot_last: "Not run yet".into(),
            copilot_sample: false,
            copilot_test: "Not tested · the key stays in memory for this window only".into(),
            trust_tab: 0,
            start_scrolled: scroll_bottom,
            focus_directory: false,
            directory_auto_discover: auto_discover,
            directory_auto_attempted: false,
            shot: screenshot.map(|path| Shot {
                path,
                frames: 0,
                requested: false,
                saved: Arc::new(AtomicBool::new(false)),
            }),
        };
        app.notifications_open = open_notifications;
        if let Some(tab) = deploy_tab {
            app.deploy_bottom_tab = tab.min(2);
        }
        if let Some(tab) = start_node_tab.as_deref() {
            app.node_tab = match tab.to_ascii_lowercase().as_str() {
                "software" => NodeTab::Software,
                "patches" | "missing" => NodeTab::Patches,
                "vulns" | "vulnerabilities" => NodeTab::Vulnerabilities,
                "hardening" => NodeTab::Hardening,
                "ai" => NodeTab::Ai,
                _ => NodeTab::Overview,
            };
        }
        if let Some(query) = initial_search {
            app.node_search = query.clone();
            app.vuln_search = query.clone();
            app.cache_search = query.clone();
            app.audit_search = query.clone();
            app.directory_computer_search = query;
        }
        if launch_live {
            app.connect(&cc.egui_ctx);
        } else if auto_discover {
            app.discover_directory(&cc.egui_ctx);
        }
        if deploy_preview && !launch_live {
            if app.directory_computers.is_empty() {
                app.discover_directory(&cc.egui_ctx);
            }
            app.deploy_method = model::DeployMethod::Ssh;
            app.selected_computers = app
                .directory_computers
                .iter()
                .filter(|computer| {
                    computer.agent_state() == model::AgentState::PendingEnrollment
                })
                .map(|computer| computer.hostname.to_lowercase())
                .collect();
            app.create_remote_deployment(&cc.egui_ctx);
            app.deploy_bottom_tab = 1;
        }
        app
    }

    pub fn notify(&mut self, ctx: &Context, message: impl Into<String>) {
        self.toast_is_error = false;
        self.toast = Some(message.into());
        self.toast_at = ctx.input(|i| i.time);
    }

    /// Recolour the entire console in place. No restart and no page reload.
    pub fn toggle_theme(&mut self, ctx: &Context) {
        self.theme_mode = self.theme_mode.toggled();
        theme::apply(ctx, self.theme_mode);
        self.notify(ctx, format!("{} theme applied", self.theme_mode.label()));
        ctx.request_repaint();
    }

    pub fn notify_error(&mut self, ctx: &Context, message: impl Into<String>) {
        self.toast_is_error = true;
        self.toast = Some(message.into());
        self.toast_at = ctx.input(|i| i.time);
    }

    pub fn is_live(&self) -> bool {
        self.conn.is_live()
    }

    /// True while a server snapshot is the source of the screens. Demo, empty
    /// and a failed first connection are not API mode: in those states the
    /// directory panel can talk to AD directly, so a down control plane does
    /// not stop the person from testing their one real directory.
    pub fn is_api_mode(&self) -> bool {
        matches!(
            self.conn,
            ConnState::Live | ConnState::Degraded(_) | ConnState::Connecting
        )
    }

    pub fn data_badge(&self) -> (&'static str, Color32, Color32) {
        let p = theme::c();
        match &self.conn {
            ConnState::Live => ("LIVE API", p.accent, p.accent_dark),
            ConnState::Connecting => ("CONNECTING", p.blue, p.blue_dark),
            ConnState::Degraded(_) => ("STALE DATA", p.amber, p.amber_dark),
            ConnState::Error(_) => ("SERVER OFFLINE", p.red, p.red_dark),
            ConnState::Demo => ("SAMPLE DATA", p.amber, p.amber_dark),
            ConnState::Empty => ("NO FLEET DATA", p.muted, p.panel_alt),
        }
    }

    pub fn connect(&mut self, ctx: &Context) {
        let was_demo = matches!(self.conn, ConnState::Demo | ConnState::Empty);
        self.api_url = api::normalise_url(&self.api_url);
        self.conn = ConnState::Connecting;
        self.api_failures = 0;
        self.selected_computers.clear();
        self.deploy_commands.clear();
        self.deploy_plan_job = None;
        // Sample directory rows must never cross into a live session.
        if matches!(self.directory_source, DirectorySource::Demo | DirectorySource::Failed) {
            self.directory_computers.clear();
            self.directory_source = DirectorySource::None;
            self.directory_status =
                "Connected to the server · press Discover computers to query AD".into();
        }
        // Drop the demo service account when entering live mode, but keep a
        // bind DN the operator typed themselves.
        if was_demo && self.data.directory.bind_dn == DEMO_BIND_DN {
            self.data.directory.bind_dn.clear();
            self.data.directory.password_set = false;
            self.data.directory.last_sync = "Not queried".into();
        }
        self.start_snapshot(ctx, true);
    }

    fn start_snapshot(&mut self, ctx: &Context, _manual: bool) {
        if self.pending_api {
            return;
        }
        self.pending_api = true;
        self.last_pull_at = ctx.input(|i| i.time);
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client.snapshot().map_err(|err| err.to_string());
            let _ = tx.send(ApiMsg::Snapshot(result));
        });
        ctx.request_repaint();
    }

    pub fn retry_snapshot(&mut self, ctx: &Context) {
        self.api_failures = 0;
        self.start_snapshot(ctx, true);
    }

    pub fn go_demo(&mut self, ctx: &Context) {
        self.data = model::demo();
        self.conn = ConnState::Demo;
        self.live_warnings.clear();
        self.full_token = None;
        self.pending_api = false;
        self.api_failures = 0;
        self.ai_busy = false;
        self.directory_password.clear();
        self.directory_computers.clear();
        self.selected_computers.clear();
        self.deploy_commands.clear();
        self.deploy_plan_job = None;
        self.directory_source = DirectorySource::None;
        self.directory_status =
            "Sample mode · connect to the control plane to query Active Directory".into();
        self.notify(ctx, "Switched back to sample data");
    }

    /// Remove the sample endpoints and keep only configuration. This is the
    /// honest "I do not want invented fleet rows" state, before a server or a
    /// direct AD discovery supplies real names.
    pub fn go_empty(&mut self, ctx: &Context) {
        self.data = model::empty();
        self.conn = ConnState::Empty;
        self.live_warnings.clear();
        self.full_token = None;
        self.pending_api = false;
        self.api_failures = 0;
        self.ai_busy = false;
        self.directory_password.clear();
        self.directory_computers.clear();
        self.selected_computers.clear();
        self.deploy_commands.clear();
        self.deploy_plan_job = None;
        self.directory_source = DirectorySource::None;
        self.directory_status =
            "No sample rows · connect to the server or press Discover computers to query AD directly"
                .into();
        self.notify(ctx, "Sample data cleared · no invented endpoints remain");
    }

    pub fn poll_api(&mut self, ctx: &Context) {
        loop {
            match self.api_rx.try_recv() {
                Ok(message) => self.handle_api_message(ctx, message),
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    pub fn poll_stack(&mut self, ctx: &Context) {
        loop {
            match self.stack_rx.try_recv() {
                Ok(StackMsg::Probed(status)) => {
                    let api_up = status.api.state == stack::State::Up;
                    self.stack_status = Some(*status);
                    self.stack_busy = false;
                    if self.stack_note.as_deref().is_some_and(|note| {
                        note.starts_with("Starting") || note.starts_with("Docker accepted")
                    }) {
                        self.stack_note = Some(if api_up {
                            "The API is answering. Press Connect to load live fleet data.".into()
                        } else {
                            "Docker finished, but the API is not answering yet. Press Check again in a few seconds, or open the server logs."
                                .into()
                        });
                    }
                }
                Ok(StackMsg::Started(result)) => {
                    self.stack_starting = false;
                    self.stack_busy = true;
                    self.stack_note = Some(match result {
                        Ok(_) => "Docker accepted the start request. Building and starting PostgreSQL, Redis and the API; this can take a minute on the first run.".into(),
                        Err(error) => format!("The stack did not start · {error}"),
                    });
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
        if self.stack_busy || self.stack_starting {
            ctx.request_repaint_after(Duration::from_millis(700));
        }
    }

    /// Read-only probe: HTTP health plus `docker compose ps`. Never starts
    /// anything and never sends the admin token.
    pub fn probe_stack(&mut self, ctx: &Context) {
        if self.stack_busy {
            return;
        }
        let api_url = self.api_url.clone();
        let compose = stack::find_compose_file();
        let tx = self.stack_tx.clone();
        self.stack_busy = true;
        std::thread::spawn(move || {
            let status = stack::probe(&api_url, compose);
            let _ = tx.send(StackMsg::Probed(Box::new(status)));
        });
        ctx.request_repaint();
    }

    /// Explicit operator action from the Stack screen. Runs the same command
    /// the README documents, in the folder that owns the Compose file, then
    /// probes once Docker returns.
    pub fn start_stack(&mut self, ctx: &Context) {
        if self.stack_starting {
            return;
        }
        let Some(compose) = stack::find_compose_file() else {
            self.stack_note = Some(
                "Could not find docker-compose.yml. Start the console from the project folder or run docker compose up -d --build in the app folder."
                    .into(),
            );
            return;
        };
        let api_url = self.api_url.clone();
        let tx = self.stack_tx.clone();
        self.stack_starting = true;
        self.stack_note = Some(format!(
            "Starting {} · building and starting the API stack…",
            compose.display()
        ));
        std::thread::spawn(move || {
            let result = stack::start_compose(&compose);
            let _ = tx.send(StackMsg::Started(result));
            std::thread::sleep(Duration::from_secs(2));
            let status = stack::probe(&api_url, Some(compose));
            let _ = tx.send(StackMsg::Probed(Box::new(status)));
        });
        ctx.request_repaint();
    }

    fn handle_api_message(&mut self, ctx: &Context, message: ApiMsg) {
        match message {
            ApiMsg::Snapshot(Ok(snapshot)) => {
                self.pending_api = false;
                let warnings = snapshot.warnings.clone();
                let count = snapshot.nodes.len();
                let enrolled_count = snapshot.nodes.iter().filter(|node| node.enrolled).count();
                let was_degraded = matches!(self.conn, ConnState::Degraded(_) | ConnState::Error(_));
                let was_connecting = matches!(self.conn, ConnState::Connecting);
                if let Some(enabled) = snapshot.directory.as_ref().map(|d| d.enabled) {
                    self.ad_enabled = enabled;
                }
                api::apply_snapshot(&mut self.data, &snapshot);
                if self.directory_source == DirectorySource::Demo {
                    // A live snapshot arrived while sample rows were on screen.
                    // Clear them so the tab cannot present a sample host as a
                    // discovered client.
                    self.directory_computers.clear();
                    self.directory_source = DirectorySource::None;
                    self.directory_status =
                        "Connected · press Discover computers to query AD".into();
                }
                if self.directory_auto_discover && !self.directory_auto_attempted {
                    self.directory_auto_attempted = true;
                    self.discover_directory(ctx);
                }
                self.live_warnings = warnings;
                self.conn = ConnState::Live;
                self.api_failures = 0;
                if was_degraded {
                    self.notify(ctx, "Connection restored · live data refreshed");
                } else if was_connecting {
                    self.notify(
                        ctx,
                        format!("Live API connected · {count} nodes · {enrolled_count} agents enrolled"),
                    );
                }
            }
            ApiMsg::Snapshot(Err(error)) => {
                self.pending_api = false;
                self.api_failures = self.api_failures.saturating_add(1);
                let had_data = self.conn.is_live()
                    || self
                        .data
                        .nodes
                        .iter()
                        .any(|node| !node.id.starts_with("demo-"));
                if had_data {
                    // Keep every existing row on screen and show a persistent
                    // amber banner. This is what prevents the old flashing
                    // empty dashboard when one poll fails.
                    self.conn = ConnState::Degraded(error);
                } else {
                    self.conn = ConnState::Error(error);
                }
            }
            ApiMsg::Token(Ok(issued)) => {
                self.full_token = Some(issued.token.clone());
                let state = if issued.state == "revoked" { "Revoked" } else { "Active" };
                self.data.tokens.insert(
                    0,
                    model::EnrollmentToken {
                        id: issued.id.clone(),
                        token: issued.token_prefix.clone(),
                        created: "just now".into(),
                        expires: short_stamp(&issued.expires_at),
                        uses: format!("{} / {}", issued.uses, issued.max_uses),
                        state: state.into(),
                    },
                );
                self.notify(ctx, "Enrollment token created on the server");
                self.start_snapshot(ctx, false);
            }
            ApiMsg::Token(Err(error)) => {
                self.notify_error(ctx, format!("Could not create token · {error}"));
            }
            ApiMsg::Revoked(Ok(id)) => {
                if let Some(token) = self.data.tokens.iter_mut().find(|t| t.id == id) {
                    token.state = "Revoked".into();
                }
                self.notify(ctx, "Enrollment token revoked on the server");
            }
            ApiMsg::Revoked(Err(error)) => {
                self.notify_error(ctx, format!("Could not revoke token · {error}"));
            }
            ApiMsg::Login(Ok(session)) => {
                self.api_token = session.token.clone();
                self.api_password.clear();
                let via = if session.via == "ldap" { "directory" } else { "local" };
                self.notify(
                    ctx,
                    format!("Signed in as {} via {via}", session.role),
                );
                self.connect(ctx);
            }
            ApiMsg::Login(Err(error)) => {
                self.api_password.clear();
                self.notify_error(ctx, format!("Sign-in failed · {error}"));
            }
            ApiMsg::CertificateRevoked(Ok(serial)) => {
                if let Some(cert) = self
                    .data
                    .certificates
                    .iter_mut()
                    .find(|cert| cert.serial == serial)
                {
                    cert.state = "Revoked".into();
                    cert.reason = "manual".into();
                }
                self.notify(ctx, "Certificate revoked · CRL re-signed");
                self.start_snapshot(ctx, false);
            }
            ApiMsg::CertificateRevoked(Err(error)) => {
                self.notify_error(ctx, format!("Could not revoke certificate · {error}"));
            }
            ApiMsg::DirectoryTested(Ok(details)) => {
                self.directory_busy = false;
                self.data.directory.last_error.clear();
                self.directory_status = format!("Connection OK · {details}");
                self.notify(ctx, format!("Directory answered · {details}"));
            }
            ApiMsg::DirectoryTested(Err(error)) => {
                self.directory_busy = false;
                if self.directory_source != DirectorySource::Live {
                    self.directory_computers.clear();
                    self.directory_source = DirectorySource::None;
                }
                self.data.directory.last_error = error.clone();
                self.directory_status = format!("Connection failed · {error}");
                self.notify_error(ctx, format!("Directory test failed · {error}"));
            }
            ApiMsg::DirectoryDiscovered(Ok(report), direct) => {
                self.directory_busy = false;
                self.deploy_bottom_tab = 1;
                // This assignment is the only place live rows enter the tab.
                // It replaces both sample rows and an older live list, so a
                // successful zero-result search becomes an honest empty table.
                self.directory_computers = report
                    .computers
                    .iter()
                    .map(directory_computer_to_model)
                    .collect();
                let loaded_hosts: HashSet<String> = self
                    .directory_computers
                    .iter()
                    .map(|computer| computer.hostname.to_lowercase())
                    .collect();
                self.selected_computers.retain(|host| loaded_hosts.contains(host));
                self.directory_source = DirectorySource::Live;
                if !report.base_dn.is_empty() {
                    self.data.directory.base_dn = report.base_dn.clone();
                }
                if !report.filter.is_empty() {
                    self.data.directory.computer_filter = report.filter.clone();
                }
                self.data.directory.last_sync = "Just now".into();
                self.data.directory.last_error = report.warnings.join("; ");
                let source = if direct { "DIRECT AD" } else { "LIVE" };
                self.directory_status = if report.count > 0 {
                    if direct {
                        format!(
                            "{source} · {} computer objects under {} · queried by this app, not the server",
                            report.count, report.base_dn
                        )
                    } else {
                        format!(
                            "{source} · {} discovered · {} enrolled · {} online · {} pending agent · {}",
                            report.count,
                            report.enrolled_count,
                            report.online_count,
                            report.pending_count,
                            report.base_dn
                        )
                    }
                } else {
                    format!(
                        "{source} · 0 computers matched {} under {}",
                        report.filter, report.base_dn
                    )
                };
                self.notify(
                    ctx,
                    if report.count > 0 {
                        if direct {
                            format!(
                                "Found {} AD computers directly · these rows came from the directory, not the server",
                                report.count
                            )
                        } else {
                            format!("Live AD discovery found {} computers", report.count)
                        }
                    } else if direct {
                        "Direct AD lookup returned 0 computers · check the filter, base DN and account read rights"
                            .to_string()
                    } else {
                        "Live AD discovery returned 0 computers · check the filter, base DN and account read rights"
                            .to_string()
                    },
                );
            }
            ApiMsg::DirectoryDiscovered(Err(error), direct) => {
                self.directory_busy = false;
                let prefix = if direct { "Direct AD lookup failed" } else { "Discovery failed" };
                // An error must never leave sample rows on screen looking like
                // discovered clients. A previous live list may stay visible,
                // but it is clearly labelled stale.
                if self.directory_source != DirectorySource::Live {
                    self.directory_computers.clear();
                    self.directory_source = DirectorySource::Failed;
                }
                self.data.directory.last_error = error.clone();
                self.directory_status = if self.directory_source == DirectorySource::Live
                    && !self.directory_computers.is_empty()
                {
                    format!("{prefix} · {error} · keeping the last live result")
                } else {
                    format!("{prefix} · {error}")
                };
                self.notify_error(ctx, format!("{prefix} · {error}"));
            }
            ApiMsg::DirectorySynced(Ok(report)) => {
                self.directory_busy = false;
                self.data.directory.last_sync = "Just now".into();
                self.data.directory.last_error = report.warnings.join("; ");
                self.directory_status = format!(
                    "Sync complete · {} computers · {} users",
                    report.computers_seen, report.users_seen
                );
                self.notify(
                    ctx,
                    format!(
                        "Directory sync complete · {} computers, {} users",
                        report.computers_seen, report.users_seen
                    ),
                );
                self.start_snapshot(ctx, false);
            }
            ApiMsg::DirectorySynced(Err(error)) => {
                self.directory_busy = false;
                self.data.directory.last_error = error.clone();
                self.directory_status = format!("Sync failed · {error}");
                self.notify_error(ctx, format!("Directory sync failed · {error}"));
            }
            ApiMsg::DirectorySaved(Ok(enabled)) => {
                self.ad_enabled = enabled;
                self.directory_password.clear();
                self.directory_status = if enabled {
                    "Saved and enabled on the server".to_string()
                } else {
                    "Saved on the server · integration disabled".to_string()
                };
                self.notify(
                    ctx,
                    if enabled {
                        "Directory integration enabled on the server"
                    } else {
                        "Directory integration disabled on the server"
                    },
                );
            }
            ApiMsg::DirectorySaved(Err(error)) => {
                self.directory_busy = false;
                self.directory_status = format!("Save failed · {error}");
                self.notify_error(ctx, format!("Could not save directory config · {error}"));
            }
            ApiMsg::PatchActioned(Ok(outcome)) => {
                let host = self
                    .data
                    .nodes
                    .iter()
                    .find(|node| node.id == outcome.node_id)
                    .map(|node| node.hostname.clone())
                    .unwrap_or_else(|| "endpoint".to_string());
                if outcome.updated == 0 {
                    let reason = if outcome.reason.trim().is_empty() {
                        format!("Nothing to {} on {host}", outcome.action)
                    } else {
                        outcome.reason.clone()
                    };
                    if outcome.reason.contains("already cached") {
                        self.notify(ctx, format!("{host} · {reason}"));
                    } else {
                        self.notify_error(ctx, format!("{host} · {reason}"));
                    }
                } else if outcome.queued {
                    let when = outcome
                        .next_window
                        .as_deref()
                        .map(short_stamp)
                        .unwrap_or_else(|| "the next maintenance window".to_string());
                    self.notify(
                        ctx,
                        format!(
                            "{} patches queued on {host} · dispatches {when}",
                            outcome.updated
                        ),
                    );
                } else {
                    self.notify(
                        ctx,
                        format!(
                            "{} patches {} on {host}",
                            outcome.updated,
                            past_tense(&outcome.action)
                        ),
                    );
                }
                self.start_snapshot(ctx, false);
            }
            ApiMsg::PatchActioned(Err(error)) => {
                self.notify_error(ctx, format!("Rollout action failed · {error}"));
            }
            ApiMsg::RingActioned(Ok(outcome)) => {
                if let Some(ring) = self.data.rings.iter_mut().find(|ring| ring.id == outcome.ring_id) {
                    ring.state = match outcome.state.as_str() {
                        "complete" => model::RingState::Complete,
                        "in_progress" => model::RingState::InProgress,
                        "paused" => model::RingState::Paused,
                        "rolled_back" => model::RingState::RolledBack,
                        _ => model::RingState::Scheduled,
                    };
                    ring.logs.push(format!(
                        "server · {} accepted · state {}",
                        outcome.action, outcome.state.replace('_', " ")
                    ));
                }
                let detail = if outcome.updated > 0 {
                    format!(" · {} patches reversed", outcome.updated)
                } else {
                    String::new()
                };
                self.notify(
                    ctx,
                    format!("{} rollout {}{detail}", outcome.name, past_tense(&outcome.action)),
                );
                self.start_snapshot(ctx, false);
            }
            ApiMsg::RingActioned(Err(error)) => {
                self.notify_error(ctx, format!("Ring action failed · {error}"));
            }
            ApiMsg::FeedsSynced(Ok(results)) => {
                let total: i64 = results.iter().map(|result| result.records).sum();
                let failed = results.iter().filter(|result| !result.ok).count();
                self.data.upstreams = results
                    .iter()
                    .map(|result| {
                        let (name, detail) = match result.feed.as_str() {
                            "osv" => ("OSV.dev", "Open source vulnerability feed"),
                            "cisa_kev" => ("CISA KEV", "Known exploited vulnerabilities"),
                            "epss" => ("FIRST EPSS", "Exploit prediction scores"),
                            other => (other, "Vulnerability catalog"),
                        };
                        model::Upstream {
                            name: name.to_string(),
                            detail: detail.to_string(),
                            last_sync: "just now".to_string(),
                            item_count: format!("{} records", result.records),
                            ok: result.ok,
                        }
                    })
                    .collect();
                if failed == 0 {
                    self.notify(ctx, format!("Feed sync complete · {total} records refreshed"));
                } else {
                    self.notify(
                        ctx,
                        format!("Feed sync finished · {failed} of 3 sources unavailable"),
                    );
                }
                self.start_snapshot(ctx, false);
            }
            ApiMsg::FeedsSynced(Err(error)) => {
                self.notify_error(ctx, format!("Feed sync failed · {error}"));
            }
            ApiMsg::BundleExported(Ok(file)) => {
                self.bundle_busy = false;
                self.notify(ctx, format!("Air-gap bundle saved to {}", file.path));
                self.start_snapshot(ctx, false);
            }
            ApiMsg::BundleExported(Err(error)) => {
                self.bundle_busy = false;
                self.notify_error(ctx, format!("Bundle export failed · {error}"));
            }
            ApiMsg::BundleImported(Ok(outcome)) => {
                self.bundle_busy = false;
                let report = outcome.report;
                let trust = if report.trusted {
                    "signature trusted"
                } else {
                    "signer accepted explicitly"
                };
                self.notify(
                    ctx,
                    format!(
                        "Bundle imported · {} files, {} artifacts · {trust}",
                        report.files, report.artifacts
                    ),
                );
                self.start_snapshot(ctx, false);
            }
            ApiMsg::BundleImported(Err(error)) => {
                self.bundle_busy = false;
                self.notify_error(ctx, format!("Bundle import failed · {error}"));
            }
            ApiMsg::ReportExported(Ok(file)) => {
                self.notify(ctx, format!("Report saved to {}", file.path));
            }
            ApiMsg::ReportExported(Err(error)) => {
                self.notify_error(ctx, format!("Report export failed · {error}"));
            }
            ApiMsg::GpoExported(Ok(file)) => {
                self.notify(ctx, format!("GPO package saved to {}", file.path));
            }
            ApiMsg::GpoExported(Err(error)) => {
                self.notify_error(ctx, format!("GPO export failed · {error}"));
            }
            ApiMsg::CrlDownloaded(Ok(file)) => {
                self.notify(ctx, format!("Revocation list saved to {}", file.path));
            }
            ApiMsg::CrlDownloaded(Err(error)) => {
                self.notify_error(ctx, format!("CRL download failed · {error}"));
            }
            ApiMsg::InstallerDownloaded(Ok(file)) => {
                self.notify(ctx, format!("Installer script saved to {}", file.path));
            }
            ApiMsg::InstallerDownloaded(Err(error)) => {
                self.notify_error(ctx, format!("Installer download failed: {error}"));
            }
            ApiMsg::AiBriefed(Ok(text)) => {
                self.ai_busy = false;
                self.ai_error = None;
                self.ai_response = Some(text);
                self.ai_brief = true;
                self.add_audit("Generated AI risk brief", "Ollama · local model");
                self.notify(ctx, "Local AI brief generated · no data left the server");
            }
            ApiMsg::AiBriefed(Err(error)) => {
                self.ai_busy = false;
                self.ai_brief = false;
                self.ai_error = Some(error.clone());
                self.notify_error(
                    ctx,
                    format!("Local AI unavailable · {error}. Patching and reports continue without it."),
                );
            }
            ApiMsg::CopilotAnswered(Ok(text)) => {
                self.copilot_busy = false;
                self.copilot_error = None;
                self.copilot_sample = false;
                self.copilot_reply = Some(text);
                self.copilot_last = "Just now · model answered".into();
                self.add_audit("Asked AI copilot for an advisory brief", "no patch action dispatched");
                self.notify(ctx, "Copilot answer ready · review before acting");
            }
            ApiMsg::CopilotAnswered(Err(error)) => {
                self.copilot_busy = false;
                self.copilot_last = "Failed".into();
                self.copilot_error = Some(error.clone());
                self.notify_error(ctx, format!("Copilot request failed · {error}"));
            }
            ApiMsg::CopilotTested(Ok(text)) => {
                self.copilot_test = format!("{text} · key not stored");
                self.notify(ctx, "Model endpoint answered");
            }
            ApiMsg::CopilotTested(Err(error)) => {
                self.copilot_test = format!("Test failed · {error}");
                self.notify_error(ctx, format!("Model test failed · {error}"));
            }
            ApiMsg::DeploymentCreated(Ok(response)) => {
                self.deploy_busy = false;
                self.deploy_commands = response
                    .commands
                    .iter()
                    .map(|command| model::DeployCommand {
                        label: command.label.clone(),
                        language: command.language.clone(),
                        body: command.body.clone(),
                        note: command.note.clone(),
                    })
                    .collect();
                self.deploy_token = response.token.clone();
                self.deploy_artifact_url = response.artifact_url.clone();
                self.deploy_note = if response.note.is_empty() {
                    "The token is shown once; the archive also contains it.".into()
                } else {
                    response.note.clone()
                };
                if let Some(job) = response.job.as_ref() {
                    let model_job = api::deployment_to_model(job);
                    self.deploy_status_text = format!(
                        "Ready · {} · {} target(s) · ring {} · artifact {}",
                        model_job.method.label(),
                        model_job.target_count,
                        model_job.ring,
                        response.artifact_name
                    );
                    self.deploy_plan_job = Some(model_job.clone());
                    self.data.deployments.retain(|item| item.id != model_job.id);
                    self.data.deployments.insert(0, model_job);
                } else {
                    self.deploy_status_text = "Deployment plan generated".into();
                }
                if !response.warnings.is_empty() {
                    self.deploy_note = format!("{} · {}", self.deploy_note, response.warnings.join(" · "));
                }
                self.notify(ctx, "Deployment plan ready · token and archive generated");
                self.start_snapshot(ctx, false);
            }
            ApiMsg::DeploymentCreated(Err(error)) => {
                self.deploy_busy = false;
                self.deploy_status_text = format!("Deployment plan failed · {error}");
                self.notify_error(ctx, format!("Could not create deployment · {error}"));
            }
            ApiMsg::DeploymentStatus(Ok(job)) => {
                let model_job = api::deployment_to_model(&job);
                self.data.deployments.retain(|item| item.id != model_job.id);
                self.data.deployments.insert(0, model_job.clone());
                if self
                    .deploy_plan_job
                    .as_ref()
                    .map(|plan| plan.id == model_job.id)
                    .unwrap_or(false)
                {
                    self.deploy_plan_job = Some(model_job.clone());
                }
                self.notify(ctx, format!("Deployment marked {}", model_job.status_label()));
            }
            ApiMsg::DeploymentStatus(Err(error)) => {
                self.notify_error(ctx, format!("Could not update deployment · {error}"));
            }
            ApiMsg::DeploymentDownloaded(Ok(saved)) => {
                self.notify(ctx, format!("Deployment archive saved · {}", saved.label));
            }
            ApiMsg::DeploymentDownloaded(Err(error)) => {
                self.notify_error(ctx, format!("Could not download deployment · {error}"));
            }
        }
    }

    pub fn add_audit(&mut self, action: &str, target: &str) {
        self.data.audit.insert(
            0,
            AuditEntry {
                time: "now".into(),
                actor: "a.mercer".into(),
                actor_type: "user".into(),
                action: action.into(),
                target: target.into(),
                ip: "10.24.0.44".into(),
            },
        );
    }

    /// Send one rollout action to the control plane. The local model is not
    /// mutated here: the refreshed snapshot is the source of truth, so a
    /// blocked or queued action cannot leave the screen lying.
    fn dispatch_patch_action(&mut self, ctx: &Context, idx: usize, action: &str) {
        let Some(node) = self.data.nodes.get(idx) else {
            return;
        };
        let node_id = node.id.clone();
        let host = node.hostname.clone();
        if node_id.is_empty() || node_id.starts_with("demo-") {
            self.notify(ctx, format!("{host} is not a server-enrolled endpoint"));
            return;
        }
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        let label = action.to_string();
        let action = action.to_string();
        std::thread::spawn(move || {
            let result = client
                .patch_action(&node_id, &action)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::PatchActioned(result));
        });
        self.notify(ctx, format!("Sending {label} to the server…"));
        ctx.request_repaint();
    }

    fn dispatch_ring_action(&mut self, ctx: &Context, idx: usize, action: &str) {
        let Some(ring) = self.data.rings.get(idx) else {
            return;
        };
        let ring_id = ring.id.clone();
        let name = ring.name.clone();
        if ring_id.is_empty() {
            self.notify(ctx, format!("{name} has no server ring id"));
            return;
        }
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        let label = action.to_string();
        let action = action.to_string();
        std::thread::spawn(move || {
            let result = client
                .ring_action(&ring_id, &action)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::RingActioned(result));
        });
        self.notify(ctx, format!("{name}: {label} requested…"));
        ctx.request_repaint();
    }

    pub fn approve_node(&mut self, ctx: &Context, idx: usize) {
        if self.is_live() {
            self.dispatch_patch_action(ctx, idx, "approve");
            return;
        }
        let mut count = 0;
        if let Some(node) = self.data.nodes.get_mut(idx) {
            for p in &mut node.patches {
                if p.status == model::PatchStatus::Pending {
                    p.status = model::PatchStatus::Approved;
                    count += 1;
                }
            }
        }
        if count > 0 {
            let host = self.data.nodes[idx].hostname.clone();
            self.add_audit("Approved pending patches", &format!("{host} · {count} packages"));
            self.notify(ctx, format!("Approved {count} patches on {host}"));
        } else {
            self.notify(ctx, "No pending patches to approve");
        }
    }

    pub fn cache_node(&mut self, ctx: &Context, idx: usize) {
        if self.is_live() {
            self.dispatch_patch_action(ctx, idx, "cache");
            return;
        }
        let mut count = 0;
        if let Some(node) = self.data.nodes.get_mut(idx) {
            for p in &mut node.patches {
                if matches!(
                    p.status,
                    model::PatchStatus::Pending | model::PatchStatus::Approved
                ) {
                    p.status = model::PatchStatus::Caching;
                    count += 1;
                }
            }
        }
        if count > 0 {
            let host = self.data.nodes[idx].hostname.clone();
            self.add_audit("Queued cache download", &format!("{host} · {count} artifacts"));
            self.notify(ctx, format!("Caching {count} artifacts for {host}"));
        } else {
            self.notify(ctx, "Nothing to cache on this endpoint");
        }
    }

    pub fn push_node(&mut self, ctx: &Context, idx: usize) {
        if self.is_live() {
            self.dispatch_patch_action(ctx, idx, "push");
            return;
        }
        let mut count = 0;
        if let Some(node) = self.data.nodes.get_mut(idx) {
            for p in &mut node.patches {
                if matches!(
                    p.status,
                    model::PatchStatus::Pending
                        | model::PatchStatus::Approved
                        | model::PatchStatus::Caching
                        | model::PatchStatus::Ready
                ) {
                    p.status = model::PatchStatus::Installing;
                    count += 1;
                }
            }
        }
        if count > 0 {
            let now = ctx.input(|i| i.time);
            self.pending_install = Some((idx, now + 3.0));
            let host = self.data.nodes[idx].hostname.clone();
            self.add_audit("Dispatched INSTALL_PATCH task", &format!("{host} · {count} patches"));
            self.notify(ctx, format!("Installing {count} patches on {host}…"));
        } else {
            self.notify(ctx, "Nothing to install on this endpoint");
        }
    }

    pub fn rollback_node(&mut self, ctx: &Context, idx: usize) {
        if self.is_live() {
            self.dispatch_patch_action(ctx, idx, "rollback");
            return;
        }
        let mut count = 0;
        if let Some(node) = self.data.nodes.get_mut(idx) {
            for p in &mut node.patches {
                if p.status == model::PatchStatus::Installed {
                    p.status = model::PatchStatus::RolledBack;
                    count += 1;
                }
            }
        }
        if count > 0 {
            let host = self.data.nodes[idx].hostname.clone();
            self.add_audit("Rolled back installed patches", &format!("{host} · {count} packages"));
            self.notify(ctx, format!("Rolled back {count} patches on {host}"));
        } else {
            self.notify(ctx, "No installed patches to roll back");
        }
    }

    pub fn sync_upstream(&mut self, ctx: &Context) {
        if self.sync_started.is_some() {
            return;
        }
        if self.is_live() {
            self.sync_started = Some(ctx.input(|i| i.time));
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = client.sync_feeds().map_err(|error| error.to_string());
                let _ = tx.send(ApiMsg::FeedsSynced(result));
            });
            self.notify(ctx, "Refreshing OSV, CISA KEV and FIRST EPSS feeds…");
            ctx.request_repaint();
            return;
        }
        let now = ctx.input(|i| i.time);
        self.sync_started = Some(now);
        self.notify(ctx, "Syncing upstream sources into the local mirror…");
    }

    pub fn toggle_ring(&mut self, ctx: &Context, idx: usize) {
        if self.is_live() {
            let action = match self.data.rings.get(idx).map(|ring| ring.state) {
                Some(model::RingState::InProgress) => "pause",
                _ => "resume",
            };
            self.dispatch_ring_action(ctx, idx, action);
            return;
        }
        let mut message = String::new();
        if let Some(ring) = self.data.rings.get_mut(idx) {
            match ring.state {
                model::RingState::Paused => {
                    ring.state = model::RingState::InProgress;
                    ring.logs.push(format!(
                        "{:02}:{:02}:{:02}  rollout resumed by a.mercer",
                        (ctx.input(|i| i.time) as u32 / 3600) % 24,
                        (ctx.input(|i| i.time) as u32 / 60) % 60,
                        ctx.input(|i| i.time) as u32 % 60
                    ));
                    message = format!("{} rollout resumed", ring.name);
                }
                model::RingState::InProgress => {
                    ring.state = model::RingState::Paused;
                    ring.logs.push("Rollout paused by operator · in-flight tasks allowed to finish".into());
                    message = format!("{} rollout paused", ring.name);
                }
                _ => {
                    ring.state = model::RingState::InProgress;
                    ring.logs.push("Rollout started by a.mercer · maintenance window checked".into());
                    message = format!("{} rollout started", ring.name);
                }
            }
        }
        if !message.is_empty() {
            self.add_audit("Changed ring rollout state", &message);
            self.notify(ctx, message);
        }
    }

    pub fn confirm_rollback(&mut self, ctx: &Context, idx: usize) {
        if self.is_live() {
            self.modal = Modal::None;
            self.dispatch_ring_action(ctx, idx, "rollback");
            return;
        }
        let mut message = String::new();
        if let Some(ring) = self.data.rings.get_mut(idx) {
            ring.state = model::RingState::RolledBack;
            ring.progress = 0.0;
            ring.logs.push("ROLLBACK initiated · reversing last patch batch".into());
            ring.logs.push("wusa /uninstall /kb:5034441 /quiet · apt history undo".into());
            message = format!("{} rolled back to previous baseline", ring.name);
        }
        self.modal = Modal::None;
        if !message.is_empty() {
            self.notify(ctx, message.clone());
            self.add_audit("Rolled back patch ring", &message);
        }
    }

    pub fn export_bundle(&mut self, ctx: &Context) {
        if !self.is_live() {
            self.modal = Modal::None;
            self.data.bundles.insert(
                0,
                model::Bundle {
                    name: "airgap-2026-12-02T0624.tar.zst".into(),
                    size: "1.38 TB".into(),
                    created: "Just now".into(),
                    direction: "Export".into(),
                    signed: true,
                },
            );
            self.add_audit("Exported air-gap bundle", "airgap-2026-12-02T0624 · signed");
            self.notify(ctx, "Demo bundle prepared · connect to the server for a real archive");
            return;
        }
        if self.bundle_busy {
            return;
        }
        self.modal = Modal::None;
        self.bundle_busy = true;
        let include = self.bundle_include_artifacts;
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .export_bundle(include)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::BundleExported(result));
        });
        self.notify(ctx, "Building a signed air-gap archive on the server…");
        ctx.request_repaint();
    }

    pub fn import_bundle(&mut self, ctx: &Context) {
        if !self.is_live() {
            self.modal = Modal::None;
            self.data.bundles.insert(
                0,
                model::Bundle {
                    name: "staging-2026-12-02T0618.tar.zst".into(),
                    size: "912.4 GB".into(),
                    created: "Just now".into(),
                    direction: "Import".into(),
                    signed: true,
                },
            );
            self.add_audit("Imported air-gap bundle", "staging-2026-12-02 · signature verified");
            self.notify(ctx, "Demo import recorded · connect to verify a real archive");
            return;
        }
        let path = self.bundle_import_path.trim().to_string();
        if path.is_empty() {
            self.notify(ctx, "Enter the path of the .tar.zst archive to import");
            return;
        }
        if self.bundle_busy {
            return;
        }
        self.modal = Modal::None;
        self.bundle_busy = true;
        let allow = self.bundle_allow_untrusted;
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .import_bundle(std::path::Path::new(&path), allow)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::BundleImported(result));
        });
        self.notify(ctx, "Uploading the bundle · verifying its signature and checksums…");
        ctx.request_repaint();
    }

    /// Export a CSV of the current fleet, patch, vulnerability, cache or audit
    /// data. Live mode uses the server's report endpoint; demo mode writes the
    /// same columns from the local model so the download is still real.
    pub fn export_report(&mut self, ctx: &Context, kind: &str) {
        if !self.is_live() {
            match demo_csv(&self.data, kind) {
                Ok((name, body)) => match api::save_download(&name, body.as_bytes()) {
                    Ok(path) => {
                        self.add_audit("Exported report", &name);
                        self.notify(ctx, format!("Report saved to {}", path.display()));
                    }
                    Err(error) => self.notify_error(ctx, format!("Could not save report · {error}")),
                },
                Err(error) => self.notify_error(ctx, error),
            }
            return;
        }
        let kind = kind.to_string();
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        let label = kind.clone();
        std::thread::spawn(move || {
            let result = client
                .export_report(&kind)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::ReportExported(result));
        });
        self.add_audit("Requested report export", &label);
        self.notify(ctx, format!("Generating the {label} export on the server…"));
        ctx.request_repaint();
    }

    pub fn export_gpo(&mut self, ctx: &Context) {
        if !self.is_live() {
            self.notify(ctx, "Connect to the server to build a signed GPO package");
            return;
        }
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .export_gpo("canary")
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::GpoExported(result));
        });
        self.notify(ctx, "Building the GPO package with a one-use enrollment token…");
        ctx.request_repaint();
    }

    pub fn download_crl(&mut self, ctx: &Context) {
        if !self.is_live() {
            self.notify(ctx, "Connect to the server to download the signed CRL");
            return;
        }
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .download_crl()
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::CrlDownloaded(result));
        });
        self.notify(ctx, "Fetching the signed revocation list…");
        ctx.request_repaint();
    }

    /// Save the enrolment script the server generates for this install. The
    /// token stays in the environment, so the file itself is not a secret.
    pub fn download_installer(&mut self, ctx: &Context, windows: bool) {
        if !self.is_live() {
            self.notify(ctx, "Connect to the server to download the signed installer");
            return;
        }
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .download_installer(windows)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::InstallerDownloaded(result));
        });
        self.notify(ctx, "Fetching the enrolment script…");
        ctx.request_repaint();
    }

    /// Build a ready-to-run deployment for the checked discovered computers.
    /// The server owns token creation and artifact generation in live mode;
    /// demo mode produces an equivalent preview and never pretends it ran.
    pub fn create_remote_deployment(&mut self, ctx: &Context) {
        let selected: Vec<model::DirectoryComputer> = self
            .directory_computers
            .iter()
            .filter(|computer| {
                self.selected_computers
                    .contains(&computer.hostname.to_lowercase())
            })
            .cloned()
            .collect();
        if selected.is_empty() {
            self.notify_error(
                ctx,
                "Select at least one discovered computer, or use \"Select pending\"",
            );
            return;
        }
        if selected.len() > 500 {
            self.notify_error(ctx, "A deployment can target at most 500 computers");
            return;
        }
        let method = self.deploy_method;
        let ring = self.deploy_ring.trim().to_string();
        if ring.is_empty() {
            self.notify_error(ctx, "Choose a target ring for the deployment");
            return;
        }
        self.deploy_busy = true;
        self.deploy_status_text = format!(
            "Generating {} plan for {} selected host(s) · ring {}…",
            method.label(),
            selected.len(),
            ring
        );
        if self.is_api_mode() {
            let targets: Vec<api::DeploymentRequestTarget> = selected
                .iter()
                .map(|computer| api::DeploymentRequestTarget {
                    hostname: computer.hostname.clone(),
                    fqdn: computer.fqdn.clone(),
                    ou: computer.ou.clone(),
                    os: format!("{} {}", computer.os, computer.os_version)
                        .trim()
                        .to_string(),
                    ring: ring.clone(),
                })
                .collect();
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = client
                    .create_deployment(method.id(), &ring, &targets)
                    .map_err(|error| error.to_string());
                let _ = tx.send(ApiMsg::DeploymentCreated(result));
            });
            self.notify(ctx, "Generating deployment plan on the server…");
            ctx.request_repaint();
            return;
        }

        let token = format!("op_enroll_demo_{:04x}", 0x7f3c + selected.len() as u32);
        let server = "https://patch.internal.lan";
        let commands = demo_deploy_commands(method, &ring, &selected, &token, server);
        let targets: Vec<model::DeploymentTarget> = selected
            .iter()
            .map(|computer| model::DeploymentTarget {
                hostname: computer.hostname.clone(),
                fqdn: computer.fqdn.clone(),
                ou: computer.ou.clone(),
                os: format!("{} {}", computer.os, computer.os_version)
                    .trim()
                    .to_string(),
                ring: ring.clone(),
                enrolled: computer.enrolled,
                agent_state: computer.agent_state(),
                last_seen: computer.heartbeat_label().to_string(),
            })
            .collect();
        self.new_token_seq += 1;
        let job = model::Deployment {
            id: format!("demo-deploy-{:02}", self.new_token_seq),
            method,
            ring: ring.clone(),
            status: "ready".into(),
            created_by: "you".into(),
            token_prefix: format!("{}…", &token[..token.len().min(18)]),
            artifact_name: format!("openpatch-{}-demo.zip", method.id()),
            target_count: targets.len(),
            enrolled: targets.iter().filter(|target| target.enrolled).count(),
            online: targets
                .iter()
                .filter(|target| target.agent_state == model::AgentState::Online)
                .count(),
            pending: targets.iter().filter(|target| !target.enrolled).count(),
            progress: 0,
            created: "Just now".into(),
            dispatched: String::new(),
            targets,
        };
        self.deploy_plan_job = Some(job.clone());
        self.data.deployments.insert(0, job);
        self.deploy_commands = commands;
        self.deploy_token = token;
        self.deploy_artifact_url.clear();
        self.deploy_note = "Demo plan · connect to the server to issue a real token and downloadable archive.".into();
        self.deploy_busy = false;
        self.deploy_status_text = format!(
            "Ready · {} · {} target(s) · ring {}",
            method.label(),
            selected.len(),
            ring
        );
        self.add_audit(
            "Generated demo deployment plan",
            &format!("{} · {} hosts · {}", method.label(), selected.len(), ring),
        );
        self.notify(ctx, "Deployment preview generated · sample mode does not push agents");
    }

    pub fn download_deployment_artifact(&mut self, ctx: &Context, id: &str) {
        if !self.is_live() {
            self.notify_error(
                ctx,
                "Connect to the server to download the deployment archive",
            );
            return;
        }
        let id = id.to_string();
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .download_deployment(&id)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::DeploymentDownloaded(result));
        });
        self.notify(ctx, "Downloading the deployment archive…");
        ctx.request_repaint();
    }

    pub fn mark_deployment(&mut self, ctx: &Context, id: &str, status: &str) {
        if self.is_live() {
            let id = id.to_string();
            let status = status.to_string();
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = client
                    .update_deployment_status(&id, &status)
                    .map_err(|error| error.to_string());
                let _ = tx.send(ApiMsg::DeploymentStatus(result));
            });
            self.notify(ctx, "Updating the deployment job…");
            ctx.request_repaint();
            return;
        }
        let mut updated = None;
        if let Some(job) = self
            .data
            .deployments
            .iter_mut()
            .find(|job| job.id == id)
        {
            job.status = status.to_string();
            if status == "dispatched" {
                job.dispatched = "Just now".into();
            }
            updated = Some((job.status_label().to_string(), job.method.label()));
        }
        if let Some((label, method)) = updated {
            self.add_audit("Updated deployment job", &format!("{method} · {label}"));
            self.notify(ctx, format!("Deployment marked {label}"));
        }
    }

    pub fn evict_cache(&mut self, ctx: &Context) {
        self.modal = Modal::None;
        self.add_audit("Ran LRU cache eviction", "18 artifacts · 104.6 GB freed");
        self.notify(ctx, "LRU eviction complete · 104.6 GB freed");
        for item in &mut self.data.cache {
            if item.last_access == "3 hr ago" {
                item.last_access = "evicted".into();
            }
        }
    }

    pub fn new_token(&mut self, ctx: &Context) {
        if self.is_live() {
            self.request_token(ctx);
            return;
        }
        // A fake enrollment token would look real and could be pasted into an
        // installer. Opening the connection panel is the honest next step; the
        // sample token already on screen stays clearly marked SAMPLE.
        self.api_panel_open = true;
        self.api_token_note = Some(
            "Enrollment tokens are issued by the server, not by this window. Connect first. The Generate button in this panel creates the separate admin token that lets this console talk to the server."
                .into(),
        );
        self.notify_error(
            ctx,
            "Connect the control plane before issuing a real enrollment token",
        );
    }

    fn request_token(&mut self, ctx: &Context) {
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .create_token("created from the OpenPatch desktop console")
                .map_err(|err| err.to_string());
            let _ = tx.send(ApiMsg::Token(result));
        });
        self.notify(ctx, "Requesting a one-use enrollment token from the server…");
    }

    pub fn revoke_token(&mut self, ctx: &Context, idx: usize) {
        let Some(token) = self.data.tokens.get(idx) else {
            return;
        };
        if self.is_live() {
            let id = token.id.clone();
            if id.is_empty() {
                self.notify(ctx, "This token has no server id yet");
                return;
            }
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = match client.revoke_token(&id) {
                    Ok(()) => Ok(id),
                    Err(err) => Err(err.to_string()),
                };
                let _ = tx.send(ApiMsg::Revoked(result));
            });
            self.notify(ctx, "Revoking token on the server…");
            return;
        }

        let token = token.token.clone();
        self.data.tokens[idx].state = "Revoked".into();
        self.add_audit("Revoked enrollment token", &token);
        self.notify(ctx, "Enrollment token revoked");
    }

    pub fn sign_in(&mut self, ctx: &Context) {
        let email = self.api_email.trim().to_string();
        if email.is_empty() || self.api_password.is_empty() {
            self.notify_error(ctx, "Enter an operator email or DOMAIN\\user and password to sign in");
            return;
        }
        self.api_url = api::normalise_url(&self.api_url);
        let client = ApiClient::new(&self.api_url, "");
        let password = self.api_password.clone();
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client
                .login(&email, &password)
                .map_err(|err| err.to_string());
            let _ = tx.send(ApiMsg::Login(result));
        });
        self.notify(ctx, "Checking operator credentials…");
    }

    pub fn revoke_certificate(&mut self, ctx: &Context, idx: usize) {
        let Some(cert) = self.data.certificates.get(idx) else {
            return;
        };
        let serial = cert.serial.clone();
        let host = cert.host.clone();
        if self.is_live() {
            if serial.is_empty() {
                self.notify(ctx, "This certificate has no server serial yet");
                return;
            }
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = match client.revoke_certificate(&serial, "cessation_of_operation") {
                    Ok(()) => Ok(serial),
                    Err(err) => Err(err.to_string()),
                };
                let _ = tx.send(ApiMsg::CertificateRevoked(result));
            });
            self.notify(ctx, format!("Revoking certificate for {host}…"));
            return;
        }
        if let Some(cert) = self.data.certificates.get_mut(idx) {
            cert.state = "Revoked".into();
            cert.reason = "manual".into();
        }
        self.add_audit("Revoked agent certificate", &host);
        self.notify(ctx, "Certificate revoked · CRL re-signed");
    }

    pub fn test_directory(&mut self, ctx: &Context) {
        let host = self.data.directory.host.clone();
        if host.trim().is_empty() {
            self.directory_status = "Enter the directory host first".into();
            self.notify_error(ctx, "Enter the AD/LDAP host before testing");
            return;
        }
        if self.is_api_mode() {
            self.directory_busy = true;
            self.directory_status = "Testing bind and RootDSE through the server…".into();
            let directory = self.data.directory.clone();
            let password = self.directory_password.clone();
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = client
                    .test_directory(&directory, &password)
                    .map(|report| report.summary())
                    .map_err(|err| err.to_string());
                let _ = tx.send(ApiMsg::DirectoryTested(result));
            });
            self.notify(ctx, "Testing directory bind through the server…");
            return;
        }
        // No control plane is required for a read-only bind. This is the path
        // that lets the person test the one AD on their own network while the
        // API is down.
        self.directory_busy = true;
        self.directory_status = format!("Testing {host} directly from this console…");
        let config = ldap::LdapConfig::from_state(&self.data.directory, &self.directory_password);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = ldap::probe(&config);
            let _ = tx.send(ApiMsg::DirectoryTested(result));
        });
        self.notify(
            ctx,
            "Testing AD directly · this app is contacting the directory, not the server",
        );
    }

    pub fn discover_directory(&mut self, ctx: &Context) {
        let host = self.data.directory.host.clone();
        if host.trim().is_empty() {
            self.directory_status = "Enter the directory host first".into();
            self.notify_error(ctx, "Enter the AD/LDAP host before discovering computers");
            return;
        }
        if self.is_api_mode() {
            self.directory_busy = true;
            self.directory_status = "Searching (objectCategory=computer) through the server…".into();
            let directory = self.data.directory.clone();
            let password = self.directory_password.clone();
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = client
                    .discover_directory(&directory, &password)
                    .map_err(|err| err.to_string());
                let _ = tx.send(ApiMsg::DirectoryDiscovered(result, false));
            });
            self.notify(ctx, "Discovering AD computer objects through the server…");
            return;
        }
        self.directory_busy = true;
        self.directory_status = format!("Searching {host} directly for computer objects…");
        let config = ldap::LdapConfig::from_state(&self.data.directory, &self.directory_password);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = ldap::discover(&config);
            let _ = tx.send(ApiMsg::DirectoryDiscovered(result, true));
        });
        self.notify(
            ctx,
            "Querying AD directly · no control plane needed for discovery",
        );
    }

    pub fn sync_directory(&mut self, ctx: &Context) {
        let host = self.data.directory.host.clone();
        if self.is_api_mode() {
            self.directory_busy = true;
            self.directory_status = "Synchronising users and computers…".into();
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = client.sync_directory().map_err(|err| err.to_string());
                let _ = tx.send(ApiMsg::DirectorySynced(result));
            });
            self.notify(ctx, "Syncing users and computers from the directory…");
            return;
        }
        self.directory_status = format!(
            "Not synced · mapping {host} into the fleet needs the control plane · Discover computers still works directly"
        );
        self.notify_error(
            ctx,
            "Saving a directory sync needs the server · direct discovery is available without it",
        );
    }

    pub fn set_directory_enabled(&mut self, ctx: &Context, enabled: bool) {
        self.ad_enabled = enabled;
        if self.is_api_mode() {
            self.directory_busy = true;
            self.directory_status = "Saving directory integration…".into();
            let directory = self.data.directory.clone();
            let password = self.directory_password.clone();
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = match client.save_directory(&directory, enabled, &password) {
                    Ok(()) => Ok(enabled),
                    Err(err) => Err(err.to_string()),
                };
                let _ = tx.send(ApiMsg::DirectorySaved(result));
            });
            self.notify(ctx, "Saving directory integration…");
            return;
        }
        self.directory_status = if enabled {
            "Shown in this app only · connect to the server to persist the integration".into()
        } else {
            "Disabled in this app only · nothing was sent to a server".into()
        };
        self.notify(
            ctx,
            if enabled {
                "Directory toggle enabled · connect to save it on the server"
            } else {
                "Directory toggle disabled · nothing was saved on a server"
            },
        );
    }

    pub fn save_directory_settings(&mut self, ctx: &Context) {
        let enabled = self.ad_enabled;
        self.set_directory_enabled(ctx, enabled);
    }

    pub fn generate_ai(&mut self, ctx: &Context) {
        self.ai_error = None;
        if !self.is_live() {
            self.ai_brief = true;
            self.add_audit("Generated demo risk brief", "built-in sample");
            self.notify(ctx, "Demo risk brief generated · connect to use the local model");
            return;
        }
        self.ai_busy = true;
        self.ai_brief = true;
        let prompt = self.ai_prompt();
        let client = ApiClient::new(&self.api_url, &self.api_token);
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = client.ask_ai(&prompt).map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::AiBriefed(result));
        });
        self.notify(ctx, "Local AI brief requested · Ollama stays on your server");
    }


    pub fn load_sample_copilot(&mut self, ctx: &Context) {
        self.copilot_sample = true;
        self.copilot_error = None;
        self.copilot_busy = false;
        self.copilot_reply = Some(sample_copilot_reply(&self.data, self.copilot_use_case));
        self.copilot_last = "Just now · sample".into();
        self.notify(ctx, "Sample brief loaded · clearly labelled, no model called");
    }

    fn ai_prompt(&self) -> String {
        let critical: Vec<String> = self
            .data
            .vulns
            .iter()
            .filter(|vuln| vuln.status == crate::model::VulnStatus::Open)
            .take(8)
            .map(|vuln| {
                format!(
                    "{} severity={} cvss={:.1} epss={:.3} kev={} endpoints={}",
                    vuln.cve,
                    vuln.severity.label(),
                    vuln.cvss,
                    vuln.epss,
                    vuln.kev,
                    vuln.nodes
                )
            })
            .collect();
        let rings: Vec<String> = self
            .data
            .rings
            .iter()
            .map(|ring| {
                format!(
                    "{} state={} nodes={} progress={:.0}% failures={}",
                    ring.name,
                    ring.state.label(),
                    ring.nodes,
                    ring.progress * 100.0,
                    ring.failures
                )
            })
            .collect();
        format!(
            "Create a concise patch and vulnerability prioritisation brief for this fleet. \
             Use only the supplied facts; do not invent CVEs or hosts. Return 3 priorities and one first action.\n\
             Fleet: {} endpoints, {} open findings.\nTop findings:\n{}\nRings:\n{}",
            self.data.nodes.len(),
            self.data
                .vulns
                .iter()
                .filter(|vuln| vuln.status == crate::model::VulnStatus::Open)
                .count(),
            critical.join("\n"),
            rings.join("\n")
        )
    }

    pub fn ai_text(&self) -> String {
        if let Some(response) = &self.ai_response {
            return response.clone();
        }
        "The fleet risk is concentrated in three exploit paths.\n\
         \n\
         1. CVE-2026-21445 on Windows TCP/IP is the highest priority: CVSS 9.8, EPSS 0.84, CISA KEV listed and 42 endpoints exposed. The canary ring already validates KB5034441; release to Pilot now and Production on Saturday.\n\
         \n\
         2. CVE-2026-33017 affects 87 browsers across all three operating systems. The signed Chrome 131 package is 58% cached; finish the download before dispatching the Pilot batch.\n\
         \n\
         3. CVE-2026-18802 is confined to 61 Linux endpoints but has a reliable local exploit. Approve the OpenSSL package for the Canary ring first, then widen after the 02:00 maintenance window.\n\
         \n\
         Recommended first action: approve KB5034441 for Production and complete the Chrome cache fill. Expected residual critical exposure: 2 endpoints with accepted risk."
            .to_string()
    }

    pub fn set_copilot_use_case(&mut self, use_case: usize) {
        self.copilot_use_case = use_case.min(5);
        self.copilot_prompt = match self.copilot_use_case {
            0 => "Write a concise fleet risk brief. Rank the top three exposures, explain why each matters, and give one first action for today.",
            1 => "Prioritise this week's patching across the canary, pilot and production rings. Respect maintenance windows, CISA KEV status, EPSS and reboot pending state.",
            2 => "Diagnose this failed patch installation. Explain the likely cause, what evidence to collect, and a safe retry or rollback sequence. Do not invent hostnames.",
            3 => "Draft a short maintenance-window notice for end users. Include what changes, expected impact, reboot guidance and who to contact.",
            4 => "Draft a silent install and uninstall recipe for a Windows MSI custom app. Include detection logic, exit-code handling and a test plan. Mark anything that needs operator review.",
            _ => "Write a weekly patch and vulnerability summary for a non-technical manager. Lead with risk reduced, remaining exposure, and decisions needed next week.",
        }
        .into();
    }

    /// Assemble a factual, bounded context block. The model receives counts and
    /// identifiers only; it never receives agent secrets, API keys, passwords
    /// or directory credentials.
    fn copilot_context(&self) -> String {
        let nodes = self.data.nodes.len();
        let online = self
            .data
            .nodes
            .iter()
            .filter(|node| node.agent_state() == model::AgentState::Online)
            .count();
        let pending = self
            .data
            .nodes
            .iter()
            .filter(|node| !node.enrolled)
            .count();
        let reboot = self.data.nodes.iter().filter(|node| node.reboot).count();
        let mut vulns: Vec<&model::Vuln> = self
            .data
            .vulns
            .iter()
            .filter(|vuln| vuln.status == model::VulnStatus::Open)
            .collect();
        vulns.sort_by(|a, b| {
            b.kev
                .cmp(&a.kev)
                .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
                .then_with(|| b.epss.partial_cmp(&a.epss).unwrap_or(std::cmp::Ordering::Equal))
        });
        let top_vulns = vulns
            .iter()
            .take(6)
            .map(|vuln| {
                format!(
                    "- {} | {} | CVSS {:.1} | EPSS {:.3} | KEV {} | {} endpoints | fixed in {}",
                    vuln.cve,
                    vuln.severity.label(),
                    vuln.cvss,
                    vuln.epss,
                    if vuln.kev { "yes" } else { "no" },
                    vuln.nodes,
                    if vuln.fixed.is_empty() { "no fix listed" } else { &vuln.fixed }
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let rings = self
            .data
            .rings
            .iter()
            .map(|ring| {
                format!(
                    "- {} | {} | {} endpoints | {:.0}% complete | {} failures | {}",
                    ring.name,
                    ring.state.label(),
                    ring.nodes,
                    ring.progress * 100.0,
                    ring.failures,
                    ring.window
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut failed = Vec::new();
        for node in &self.data.nodes {
            for patch in &node.patches {
                if patch.status == model::PatchStatus::Failed {
                    failed.push(format!("- {} | {} | {}", node.hostname, patch.kb, patch.title));
                    if failed.len() >= 4 {
                        break;
                    }
                }
            }
            if failed.len() >= 4 {
                break;
            }
        }
        format!(
            "Fleet: {nodes} endpoints, {online} online, {pending} pending agent, {reboot} reboot required.\n\
             Rings:\n{rings}\n\
             Top open findings:\n{top_vulns}\n\
             Recent failed patches:\n{}",
            if failed.is_empty() {
                "- none in the current snapshot".to_string()
            } else {
                failed.join("\n")
            }
        )
    }

    pub fn test_copilot(&mut self, ctx: &Context) {
        if self.copilot_provider == 0 {
            self.copilot_test = if self.is_live() {
                "Control plane route · the server calls the endpoint configured by its administrator".into()
            } else {
                "Connect to the control plane, or choose a local endpoint below".into()
            };
            return;
        }
        let endpoint = self.copilot_endpoint.trim().to_string();
        if endpoint.is_empty() {
            self.copilot_test = "Enter an endpoint first, for example http://localhost:11434".into();
            return;
        }
        let key = self.copilot_key.clone();
        self.copilot_test = "Testing endpoint and model list…".into();
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = ApiClient::ai_models(&endpoint, &key).map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::CopilotTested(result));
        });
        self.notify(ctx, "Testing the model endpoint…");
        ctx.request_repaint();
    }

    pub fn run_copilot(&mut self, ctx: &Context, sample: bool) {
        if sample {
            self.copilot_busy = false;
            self.copilot_error = None;
            self.copilot_sample = true;
            self.copilot_reply = Some(self.sample_copilot_reply());
            self.copilot_last = "Sample brief · no model was called".into();
            self.add_audit("Viewed AI copilot sample", "deterministic sample · no model call");
            self.notify(ctx, "Sample brief generated · configure a model for a live answer");
            return;
        }
        if self.copilot_provider == 3 {
            self.copilot_error = Some("The copilot is disabled in this session".into());
            return;
        }
        if self.copilot_prompt.trim().is_empty() {
            self.copilot_error = Some("Write a question or choose a use case first".into());
            return;
        }
        let system = "You are OpenPatch Copilot, an advisory assistant inside a self-hosted patch and vulnerability console. \
            Use only the supplied fleet facts; never invent hosts, CVEs or command output. \
            Prioritise CISA KEV, EPSS and business ring placement. \
            You may propose commands, but never claim to have executed them. \
            Never request or repeat passwords, tokens, private keys or agent certificates. \
            Clearly mark assumptions and items that require human approval.";
        let prompt = format!(
            "{}\n\nOperator question:\n{}\n\nFleet context:\n{}",
            "Answer in short sections with plain language. End with a 'Human approval needed' line.",
            self.copilot_prompt.trim(),
            self.copilot_context()
        );
        self.copilot_busy = true;
        self.copilot_error = None;
        self.copilot_sample = false;
        self.copilot_last = "Running…".into();

        if self.copilot_provider == 0 {
            if !self.is_live() {
                self.copilot_busy = false;
                self.copilot_error = Some(
                    "Control-plane AI needs a live connection. Choose a local endpoint, or use the sample brief."
                        .into(),
                );
                return;
            }
            let client = ApiClient::new(&self.api_url, &self.api_token);
            let tx = self.api_tx.clone();
            std::thread::spawn(move || {
                let result = client.ask_ai(&prompt).map_err(|error| error.to_string());
                let _ = tx.send(ApiMsg::CopilotAnswered(result));
            });
            self.notify(ctx, "Asking the control plane's configured model…");
            ctx.request_repaint();
            return;
        }

        let endpoint = self.copilot_endpoint.trim().to_string();
        if endpoint.is_empty() {
            self.copilot_busy = false;
            self.copilot_error = Some("Enter the OpenAI-compatible endpoint first".into());
            return;
        }
        let model = if self.copilot_model.trim().is_empty() {
            "llama3.1:8b".to_string()
        } else {
            self.copilot_model.trim().to_string()
        };
        let key = self.copilot_key.clone();
        let model_label = model.clone();
        let tx = self.api_tx.clone();
        std::thread::spawn(move || {
            let result = ApiClient::ai_chat(&endpoint, &model, &key, system, &prompt)
                .map_err(|error| error.to_string());
            let _ = tx.send(ApiMsg::CopilotAnswered(result));
        });
        self.copilot_last = format!("Running · {model_label} · key stays in memory");
        self.notify(ctx, "Asking the configured model…");
        ctx.request_repaint();
    }

    fn sample_copilot_reply(&self) -> String {
        let critical = self
            .data
            .vulns
            .iter()
            .filter(|vuln| vuln.status == model::VulnStatus::Open && vuln.kev)
            .count();
        let pending: usize = self
            .data
            .nodes
            .iter()
            .map(|node| {
                node.patches
                    .iter()
                    .filter(|patch| {
                        matches!(
                            patch.status,
                            model::PatchStatus::Pending | model::PatchStatus::Approved
                        )
                    })
                    .count()
            })
            .sum();
        let reboot = self.data.nodes.iter().filter(|node| node.reboot).count();
        match self.copilot_use_case {
            2 => "LIKELY CAUSE\n\
                  Error 0x800f0922 usually means the update could not write its recovery partition or a system component was locked by another installer. It is a Windows servicing error, not a network timeout.\n\
                  \nEVIDENCE TO COLLECT\n\
                  - C:\\Windows\\Logs\\CBS\\CBS.log around the failure timestamp.\n\
                  - The last 200 lines of C:\\Windows\\Logs\\DISM\\dism.log.\n\
                  - Free space on the EFI system partition and C: (at least 2 GB).\n\
                  - Pending reboot state and whether another MSI/EXE install was running.\n\
                  \nSAFE SEQUENCE\n\
                  1. Pause the ring so the same package is not retried fleet-wide.\n\
                  2. Confirm the MSU hash matches the cached artifact.\n\
                  3. Reboot the endpoint, clear the Windows Update cache, retry once.\n\
                  4. If it fails again, roll back that endpoint and keep the rest of the ring moving.\n\
                  \nHUMAN APPROVAL NEEDED\n\
                  A reboot and a cache reset are required. This sample did not touch any endpoint."
                .to_string(),
            3 => "Subject: Patch maintenance window — Saturday 02:00–04:00 UTC\n\
                  \nThis Saturday the endpoint team will install approved security updates on the Production ring. Devices may restart automatically if a restart is required; save your work before leaving on Friday.\n\
                  \nWhat changes: operating-system security updates and the approved browser package. No new software will be installed.\n\
                  Impact: up to two restarts per device, normally under 15 minutes. Laptops that are offline will patch at the next check-in.\n\
                  Questions: contact the service desk and quote “OpenPatch maintenance”.\n\
                  \nHUMAN APPROVAL NEEDED\n\
                  Confirm the window and the reboot policy before this notice is sent."
                .to_string(),
            4 => "RECIPE — VendorApp 4.2.1 (Windows MSI)\n\
                  Install: msiexec /i \"VendorApp-4.2.1.msi\" /qn /norestart ALLUSERS=1\n\
                  Uninstall: msiexec /x \"{PRODUCT-GUID}\" /qn /norestart\n\
                  Detect: check HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall for display version 4.2.1, or run the vendor's detection utility.\n\
                  Exit codes: 0 success · 3010 success, reboot required · 1603 fatal · 1618 another install in progress.\n\
                  \nTEST PLAN\n\
                  1. Run on a canary endpoint with the installer hash pinned.\n\
                  2. Verify the version and that the service starts.\n\
                  3. Test uninstall and reinstall before publishing to the ring.\n\
                  \nHUMAN APPROVAL NEEDED\n\
                  Replace the placeholder GUID with the value from the signed MSI. Validate the silent arguments with the vendor. This sample did not run anything."
                .to_string(),
            5 => format!(
                "WEEKLY SUMMARY — PATCH & VULNERABILITY\n\
                 \nRisk reduced: staged rollout is active across {} rings and {} pending package updates are queued.\n\
                 Exposure: {} CISA KEV finding(s) remain open; {reboot} endpoint(s) still need a reboot.\n\
                 Blocked: none of the current actions depend on a model; approval, cache and rollback remain human-controlled.\n\
                 Decisions needed: approve the next production batch, confirm the maintenance window, and review any accepted-risk exceptions.\n\
                 \nHUMAN APPROVAL NEEDED\n\
                 This sample is built from the current demo snapshot, not a live scan.",
                self.data.rings.len(),
                pending,
                critical
            ),
            _ => format!(
                "FLEET RISK BRIEF\n\
                 \n1. Exploit-first, not count-first. {} CISA KEV finding(s) are open. Start with the KEV package that is already cached and validated in Canary; widening a proven package is safer than approving a new one under time pressure.\n\
                 \n2. Reboot debt is hiding patched endpoints. {reboot} endpoint(s) report a pending reboot. Their installed version may already be current, but the running kernel or service is not. Schedule a controlled reboot before the next scan to avoid a false “still exposed” reading.\n\
                 \n3. Queue depth is not failure. {pending} package update(s) are waiting for approval or cache. Separate “not approved” from “approved but not cached” in the next operator review so the team does not re-approve work that is already in flight.\n\
                 \nFIRST ACTION TODAY\n\
                 Open the Vulnerability view, sort by KEV, and confirm the cached artifact for the top KEV package. If the hash is present, push it to the Pilot ring now; hold Production for the scheduled window.\n\
                 \nHUMAN APPROVAL NEEDED\n\
                 Review the ring and maintenance window before dispatching. This sample is advisory and did not change any endpoint.",
                critical, reboot = reboot, pending = pending
            ),
        }
    }

    fn update_timers(&mut self, ctx: &Context) {
        let now = ctx.input(|i| i.time);
        if let Some(start) = self.sync_started {
            if now - start >= 2.8 {
                self.sync_started = None;
                for up in &mut self.data.upstreams {
                    up.last_sync = "just now".into();
                    up.ok = true;
                }
                for item in &mut self.data.cache {
                    if item.status == "Downloading" {
                        item.status = "Cached".into();
                        item.progress = 1.0;
                    }
                }
                self.add_audit("Synced all upstream sources", "wsusscn2.cab · winget · OSV · KEV · EPSS");
                self.notify(ctx, "Upstream sync complete · mirror is up to date");
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(50));
            }
        }
        if let Some((idx, finish)) = self.pending_install {
            if now >= finish {
                self.pending_install = None;
                if let Some(node) = self.data.nodes.get_mut(idx) {
                    let mut count = 0;
                    for p in &mut node.patches {
                        if p.status == model::PatchStatus::Installing {
                            p.status = model::PatchStatus::Installed;
                            count += 1;
                        }
                    }
                    node.reboot = node.reboot || count > 0;
                    let host = node.hostname.clone();
                    self.add_audit("Patch installation completed", &format!("{host} · {count} patches · exit 0"));
                    self.notify(ctx, format!("{count} patches installed on {host}"));
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
        if self.conn.is_live() {
            // A quiet fleet should still notice a new enrollment within half a
            // minute. Failed polls back off instead of hammering the server
            // and flashing a new banner every ten seconds.
            let interval = match self.conn {
                ConnState::Degraded(_) => (10.0 * f64::from(self.api_failures.max(1))).min(60.0),
                _ => 30.0,
            };
            if !self.pending_api && now - self.last_pull_at > interval {
                self.start_snapshot(ctx, false);
            }
            ctx.request_repaint_after(std::time::Duration::from_secs(5));
        }
        // A failed first connection is intentionally not retried on a timer.
        // Reconnecting by itself every 30 seconds made the banner flash; the
        // person now presses Retry now or fixes the token/server once.
    }

    fn handle_screenshot(&mut self, ctx: &Context) {
        let Some(shot) = &mut self.shot else {
            return;
        };
        shot.frames += 1;
        ctx.request_repaint();
        let saved = shot.saved.load(Ordering::Relaxed);
        if shot.frames >= 118 && !shot.requested && !saved {
            shot.requested = true;
            let path = shot.path.clone();
            let flag = shot.saved.clone();
            ctx.request_screenshot(move |image| {
                let width = image.size[0] as u32;
                let height = image.size[1] as u32;
                let mut bytes = Vec::with_capacity(image.pixels.len() * 4);
                for px in &image.pixels {
                    bytes.extend_from_slice(&px.to_array());
                }
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match image::save_buffer(
                    &path,
                    &bytes,
                    width,
                    height,
                    image::ColorType::Rgba8,
                ) {
                    Ok(()) => {
                        flag.store(true, Ordering::Relaxed);
                        eprintln!("openpatch: saved screenshot to {}", path.display());
                    }
                    Err(err) => eprintln!("openpatch: screenshot failed: {err}"),
                }
            });
        }
        if shot.frames >= 150 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        let screen_w = ui.ctx().content_rect().width();
        let width = if screen_w < 1220.0 { 208.0 } else { 228.0 };
        egui::Panel::left("sidebar")
            .exact_size(width)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(theme::c().sidebar)
                    .inner_margin(Margin {
                        left: 12,
                        right: 12,
                        top: 20,
                        bottom: 16,
                    }),
            )
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing = Vec2::new(0.0, 2.0);
                self.brand(ui);
                ui.add_space(20.0);
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(theme::bold("WORKSPACE", 9.0, theme::c().dim));
                });
                ui.add_space(8.0);
                // On a short window the navigation scrolls on its own, so
                // every destination stays reachable even with the control
                // plane and account cards pinned to the bottom.
                let reserve = 186.0;
                let nav_h = (ui.available_height() - reserve).max(112.0);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar-nav")
                    .auto_shrink([false, false])
                    .max_height(nav_h)
                    .show(ui, |ui| {
                        self.nav(ui);
                    });
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    self.user_card(ui);
                    ui.add_space(12.0);
                    self.server_card(ui);
                });
            });
    }

    fn brand(&self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
            ui.painter()
                .rect_filled(rect, CornerRadius::same(10), theme::c().accent_dark);
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(10),
                Stroke::new(1.0, theme::c().accent_soft),
                StrokeKind::Inside,
            );
            let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(22.0));
            widgets::paint_icon(ui.painter(), icon_rect, Icon::Shield, theme::c().accent);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.label(theme::bold("OpenPatch", 17.0, theme::c().text));
                ui.add_space(-2.0);
                ui.label(theme::bold("PATCH & VULN", 7.5, theme::c().dim));
            });
        });
    }

    fn nav(&mut self, ui: &mut Ui) {
        let show_counts = !matches!(self.conn, ConnState::Empty);
        let items = [
            (Tab::Overview, None),
            (Tab::Endpoints, None),
            (
                Tab::Vulnerabilities,
                if show_counts { Some("9") } else { None },
            ),
            (Tab::Rings, if show_counts { Some("1") } else { None }),
            (Tab::Cache, None),
            (Tab::Deploy, None),
            (Tab::Stack, None),
            (
                Tab::Security,
                if show_counts { Some("4") } else { None },
            ),
            (Tab::Ai, None),
            (Tab::Trust, None),
            (Tab::Audit, None),
        ];
        for (tab, badge) in items {
            let (rect, resp) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), 40.0),
                Sense::click(),
            );
            let selected = self.tab == tab;
            if selected {
                ui.painter()
                    .rect_filled(rect, CornerRadius::same(8), theme::c().selected);
                ui.painter().rect_filled(
                    Rect::from_min_size(
                        Pos2::new(rect.left(), rect.center().y - 9.0),
                        Vec2::new(3.0, 18.0),
                    ),
                    CornerRadius::same(2),
                    theme::c().accent,
                );
            } else if resp.hovered() {
                ui.painter()
                    .rect_filled(rect, CornerRadius::same(8), theme::c().hover);
            }
            let color = if selected { theme::c().text } else { theme::c().muted };
            let icon_rect = Rect::from_center_size(
                Pos2::new(rect.left() + 22.0, rect.center().y),
                Vec2::splat(17.0),
            );
            widgets::paint_icon(
                ui.painter(),
                icon_rect,
                tab.icon(),
                if selected { theme::c().accent } else { theme::c().dim },
            );
            ui.painter().text(
                Pos2::new(rect.left() + 40.0, rect.center().y),
                Align2::LEFT_CENTER,
                tab.title(),
                theme::regular_font(12.5),
                color,
            );
            if let Some(count) = badge {
                let badge_rect = Rect::from_center_size(
                    Pos2::new(rect.right() - 18.0, rect.center().y),
                    Vec2::new(22.0, 18.0),
                );
                let fill = if tab == Tab::Vulnerabilities {
                    theme::c().red_dark
                } else {
                    theme::c().accent_dark
                };
                let fg = if tab == Tab::Vulnerabilities {
                    theme::c().red
                } else {
                    theme::c().accent
                };
                ui.painter()
                    .rect_filled(badge_rect, CornerRadius::same(8), fill);
                ui.painter().text(
                    badge_rect.center(),
                    Align2::CENTER_CENTER,
                    count,
                    theme::bold_font(10.0),
                    fg,
                );
            }
            if resp.clicked() {
                self.tab = tab;
                if tab == Tab::Endpoints {
                    self.selected_node = None;
                }
            }
        }
    }

    fn server_card(&self, ui: &mut Ui) {
        let width = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 116.0), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(10), theme::c().panel);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0, theme::c().border),
            StrokeKind::Inside,
        );
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect.shrink(14.0))
                .layout(Layout::top_down(Align::Min)),
        );
        child.horizontal(|ui| {
            ui.label(theme::bold("CONTROL PLANE", 8.0, theme::c().dim));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::dot(ui, theme::c().accent, 12.0);
            });
        });
        let total = self.data.nodes.len();
        let enrolled = self.data.nodes.iter().filter(|node| node.enrolled).count();
        let online = self
            .data
            .nodes
            .iter()
            .filter(|node| node.agent_state() == model::AgentState::Online)
            .count();
        let (summary, summary_color) = match &self.conn {
            ConnState::Demo => ("Sample fleet · no traffic".to_string(), theme::c().amber),
            ConnState::Empty => ("Not connected · no fleet".to_string(), theme::c().muted),
            ConnState::Connecting => ("Connecting to the server…".to_string(), theme::c().blue),
            ConnState::Error(_) => (
                "Control plane unreachable".to_string(),
                theme::c().red,
            ),
            _ if enrolled == 0 => (
                format!("{total} discovered · no agents yet"),
                theme::c().amber,
            ),
            _ if enrolled < total => (
                format!("{online} online · {} pending agent", total - enrolled),
                theme::c().accent,
            ),
            _ => (format!("{online} of {enrolled} agents online"), theme::c().text),
        };
        child.add_space(4.0);
        child.label(theme::text(summary, 11.2, summary_color));
        child.add_space(2.0);
        let host = self
            .api_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        let host_line = match &self.conn {
            ConnState::Demo => "no server or AD contacted".to_string(),
            ConnState::Empty => host,
            _ => host,
        };
        child.label(theme::text(host_line, 10.0, theme::c().muted));
        child.add_space(7.0);
        child.horizontal(|ui| {
            match &self.conn {
                ConnState::Demo => {
                    widgets::badge(ui, "SAMPLE", theme::c().amber, theme::c().amber_dark);
                    ui.add_space(4.0);
                    widgets::badge(ui, "no live data", theme::c().muted, theme::c().panel_alt);
                }
                ConnState::Empty => {
                    widgets::badge(ui, "READY", theme::c().muted, theme::c().panel_alt);
                    ui.add_space(4.0);
                    widgets::badge(ui, "0 agents", theme::c().muted, theme::c().panel_alt);
                }
                ConnState::Error(_) => {
                    widgets::badge(ui, "API DOWN", theme::c().red, theme::c().red_dark);
                    ui.add_space(4.0);
                    widgets::badge(ui, "retry manually", theme::c().muted, theme::c().panel_alt);
                }
                _ => {
                    widgets::badge(ui, "mTLS", theme::c().accent, theme::c().accent_dark);
                    ui.add_space(4.0);
                    widgets::badge(
                        ui,
                        &format!("{enrolled}/{total} agents"),
                        if enrolled == 0 && self.is_live() {
                            theme::c().amber
                        } else {
                            theme::c().text_soft
                        },
                        theme::c().panel_alt,
                    );
                }
            }
        });
    }

    fn user_card(&self, ui: &mut Ui) {
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 44.0),
            Sense::click(),
        );
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(8), theme::c().hover);
        }
        let avatar = Rect::from_center_size(
            Pos2::new(rect.left() + 18.0, rect.center().y),
            Vec2::splat(30.0),
        );
        ui.painter()
            .circle_filled(avatar.center(), 15.0, theme::c().blue_dark);
        ui.painter().text(
            avatar.center(),
            Align2::CENTER_CENTER,
            "AM",
            theme::bold_font(10.5),
            theme::c().blue,
        );
        ui.painter().text(
            Pos2::new(rect.left() + 42.0, rect.center().y - 7.0),
            Align2::LEFT_CENTER,
            "Alex Mercer",
            theme::regular_font(12.0),
            theme::c().text,
        );
        ui.painter().text(
            Pos2::new(rect.left() + 42.0, rect.center().y + 8.0),
            Align2::LEFT_CENTER,
            "Patch operator",
            theme::regular_font(10.0),
            theme::c().dim,
        );
    }

    fn header(&mut self, ui: &mut Ui) {
        let compact = ui.available_width() < 860.0;
        let title = |app: &mut Self, ui: &mut Ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::Label::new(theme::bold(app.tab.title(), 25.0, theme::c().text)).truncate(),
                );
                ui.add_space(2.0);
                let (label, fg, bg) = app.data_badge();
                widgets::badge(ui, label, fg, bg);
            });
            ui.add_space(1.0);
            ui.add(egui::Label::new(theme::text(app.tab.subtitle(), 11.5, theme::c().muted)).truncate());
        };
        if compact {
            // Two rows: title first, then a full-width search plus the small
            // action buttons. Nothing can be pushed off the right edge.
            ui.vertical(|ui| {
                title(self, ui);
                ui.add_space(5.0);
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 132.0).clamp(120.0, 280.0);
                    self.search_box(ui, width);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        self.header_controls(ui, width);
                    });
                });
            });
        } else {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    title(self, ui);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let search_w = (ui.available_width() - 168.0).clamp(180.0, 248.0);
                    self.header_controls(ui, search_w);
                });
            });
        }
    }

    /// Right-aligned cluster: bell, server, sync pill and search. Call from a
    /// right-to-left layout so the search stays leftmost in the cluster.
    fn header_controls(&mut self, ui: &mut Ui, search_w: f32) {
        let (theme_icon, theme_tip) = match self.theme_mode {
            theme::ThemeMode::Dark => (Icon::Sun, "Switch to light theme"),
            theme::ThemeMode::Light => (Icon::Moon, "Switch to dark theme"),
        };
        if widgets::icon_button(ui, theme_icon, 32.0)
            .on_hover_text(theme_tip)
            .clicked()
        {
            self.toggle_theme(ui.ctx());
        }
        ui.add_space(6.0);
        let bell = widgets::icon_button(ui, Icon::Bell, 32.0);
        if bell.clicked() {
            self.notifications_open = !self.notifications_open;
            self.notify(ui.ctx(), "3 alerts: 2 critical CVEs and 1 pending reboot");
        }
        if bell.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        ui.add_space(6.0);
        let server = widgets::icon_button(ui, Icon::Server, 32.0)
            .on_hover_text("Connect to the control plane · admin token help inside");
        if server.clicked() {
            self.api_panel_open = true;
        }
        if server.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        ui.add_space(6.0);
        self.sync_pill(ui);
        ui.add_space(8.0);
        self.search_box(ui, search_w);
    }

    fn sync_pill(&self, ui: &mut Ui) {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(96.0, 32.0), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), theme::c().panel);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0, theme::c().border),
            StrokeKind::Inside,
        );
        let (sync_label, sync_color) = match &self.conn {
            ConnState::Live => ("LIVE SYNC", theme::c().accent),
            ConnState::Connecting => ("CONNECTING", theme::c().blue),
            ConnState::Degraded(_) => ("RETRYING", theme::c().amber),
            ConnState::Error(_) => ("API DOWN", theme::c().red),
            ConnState::Demo => ("SAMPLE", theme::c().amber),
            ConnState::Empty => ("READY", theme::c().muted),
        };
        let dot_pos = Pos2::new(rect.left() + 13.0, rect.center().y);
        ui.painter().circle_filled(dot_pos, 3.0, sync_color);
        ui.painter().text(
            Pos2::new(rect.left() + 23.0, rect.center().y),
            Align2::LEFT_CENTER,
            sync_label,
            theme::bold_font(9.0),
            theme::c().text_soft,
        );
    }

    fn connection_notice(&mut self, ui: &mut Ui) {
        let error = self.conn.error().map(str::to_string);
        let warning = self.live_warnings.first().cloned();
        if error.is_none() && warning.is_none() {
            return;
        }
        let hard_error = matches!(self.conn, ConnState::Error(_));
        let offline = error.as_deref().is_some_and(api::looks_offline);
        let fg = if hard_error { theme::c().red } else { theme::c().amber };
        let bg = if hard_error { theme::c().red_dark } else { theme::c().amber_dark };
        let demo_on_screen = matches!(self.conn, ConnState::Error(_))
            && self
                .data
                .nodes
                .iter()
                .all(|node| node.id.starts_with("demo-"));
        let text = match (&error, &warning) {
            (Some(_), _) if hard_error && offline && demo_on_screen => format!(
                "The API is not running at {}. PostgreSQL and Redis can be up while this stays down — the API is its own server container. Sample screens stay usable; Deploy can test your AD directly.",
                self.api_url
            ),
            (Some(_), _) if hard_error && offline => format!(
                "The API is not running at {}. PostgreSQL and Redis can be up while this stays down — the API is its own server container. Live fleet data stays paused until it starts.",
                self.api_url
            ),
            (Some(error), _) if hard_error && demo_on_screen => format!(
                "Live connection failed · {error} · the screens below are sample data until a snapshot succeeds"
            ),
            (Some(error), _) => format!("Live refresh failed · {error}"),
            (None, Some(warning)) => format!(
                "Some live sections did not refresh; the screen is showing the last good data · {warning}"
            ),
            _ => String::new(),
        };
        let hover_text = text.clone();
        let mut retry = false;
        let mut details = false;
        let mut test_ad = false;
        Frame::new()
            .fill(bg)
            .stroke(Stroke::new(1.0, fg))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                let compact = ui.available_width() < 680.0;
                let buttons = |ui: &mut Ui,
                               retry: &mut bool,
                               details: &mut bool,
                               test_ad: &mut bool| {
                    if offline && widgets::button(ui, "Test AD directly", widgets::BtnKind::Secondary).clicked() {
                        *test_ad = true;
                    }
                    if widgets::button(ui, "Retry now", widgets::BtnKind::Secondary).clicked() {
                        *retry = true;
                    }
                    if widgets::button(ui, "Details", widgets::BtnKind::Ghost).clicked() {
                        *details = true;
                    }
                    if self.live_warnings.len() > 1 {
                        ui.label(theme::text(
                            format!("+{} more", self.live_warnings.len() - 1),
                            8.2,
                            theme::c().dim,
                        ));
                    }
                };
                if compact {
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        widgets::paint_icon(ui.painter(), r, Icon::Warning, fg);
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(theme::text(text, 9.2, theme::c().text))
                                .wrap()
                                .truncate(),
                        );
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            buttons(ui, &mut retry, &mut details, &mut test_ad);
                        });
                    });
                } else {
                    ui.horizontal(|ui| {
                        // Reserve the button area first; drawing the long API
                        // message at full width made it run under the buttons.
                        let text_w = (ui.available_width() - 360.0).max(100.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(text_w, 18.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                let (r, _) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                widgets::paint_icon(ui.painter(), r, Icon::Warning, fg);
                                ui.add_space(2.0);
                                ui.add(
                                    egui::Label::new(theme::text(text, 9.2, theme::c().text))
                                        .truncate(),
                                )
                                .on_hover_text(hover_text);
                            },
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            buttons(ui, &mut retry, &mut details, &mut test_ad);
                        });
                    });
                }
            });
        if retry {
            self.retry_snapshot(ui.ctx());
        }
        if details {
            self.api_panel_open = true;
        }
        if test_ad {
            self.tab = Tab::Deploy;
            self.test_directory(ui.ctx());
        }
    }

    /// A single quiet line explaining why invented endpoints are on screen.
    /// It disappears when the person connects or clears the samples.
    fn sample_banner(&mut self, ui: &mut Ui) {
        if !matches!(self.conn, ConnState::Demo) {
            return;
        }
        let count = self.data.nodes.len();
        let text = format!(
            "Sample data is on · {count} invented endpoints make every screen look populated. Your AD and server are not contacted in this view."
        );
        let mut connect = false;
        let mut clear = false;
        Frame::new()
            .fill(theme::c().panel)
            .stroke(Stroke::new(1.0, theme::c().border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                    widgets::paint_icon(ui.painter(), r, Icon::Warning, theme::c().amber);
                    ui.add_space(2.0);
                    let width = (ui.available_width() - 300.0).max(120.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(width, 18.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.add(
                                egui::Label::new(theme::text(text, 9.0, theme::c().text_soft))
                                    .truncate(),
                            );
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::button(ui, "Clear sample data", widgets::BtnKind::Secondary)
                            .clicked()
                        {
                            clear = true;
                        }
                        if widgets::button(ui, "Connect my server", widgets::BtnKind::Secondary)
                            .clicked()
                        {
                            connect = true;
                        }
                    });
                });
            });
        ui.add_space(8.0);
        if connect {
            self.api_panel_open = true;
        }
        if clear {
            self.go_empty(ui.ctx());
        }
    }

    /// After the person clears the samples, do not keep drawing fake charts,
    /// cache totals or rollout percentages from the demo model. This card is
    /// the honest starting point until a server or direct AD lookup responds.
    fn empty_state(&mut self, ui: &mut Ui) {
        let mut connect = false;
        let mut deploy = false;
        let mut restore = false;
        ui.add_space(20.0);
        Frame::new()
            .fill(theme::c().panel)
            .stroke(Stroke::new(1.0, theme::c().border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(22))
            .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 40.0).min(720.0));
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(42.0), Sense::hover());
                ui.painter()
                    .rect_filled(rect, CornerRadius::same(10), theme::c().accent_dark);
                widgets::paint_icon(
                    ui.painter(),
                    rect.shrink(10.0),
                    Icon::Monitor,
                    theme::c().accent,
                );
                ui.add_space(10.0);
                ui.label(theme::bold("No fleet data yet", 20.0, theme::c().text));
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(theme::text(
                        "The sample endpoints are cleared, so there is nothing to invent. Connect to your control plane for the live fleet, or test the one AD on this network directly from the Deploy screen.",
                        10.5,
                        theme::c().muted,
                    ))
                    .wrap(),
                );
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    if widgets::button(ui, "Connect my server", widgets::BtnKind::Primary).clicked() {
                        connect = true;
                    }
                    if widgets::button(ui, "Test my AD directly", widgets::BtnKind::Secondary)
                        .clicked()
                    {
                        deploy = true;
                    }
                    if widgets::button(ui, "Restore sample data", widgets::BtnKind::Ghost).clicked() {
                        restore = true;
                    }
                });
                ui.add_space(8.0);
                ui.label(theme::text(
                    "Direct AD test needs only the host, an optional bind account and the password. It never needs the control plane.",
                    8.8,
                    theme::c().dim,
                ));
            });
        if connect {
            self.api_panel_open = true;
        }
        if deploy {
            self.tab = Tab::Deploy;
        }
        if restore {
            self.go_demo(ui.ctx());
        }
    }

    fn search_box(&mut self, ui: &mut Ui, width: f32) {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 32.0), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), theme::c().panel);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0, theme::c().border),
            StrokeKind::Inside,
        );
        let icon_rect = Rect::from_center_size(
            Pos2::new(rect.left() + 17.0, rect.center().y),
            Vec2::splat(15.0),
        );
        widgets::paint_icon(ui.painter(), icon_rect, Icon::Search, theme::c().dim);
        let edit_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 31.0, rect.top() + 6.0),
            Pos2::new(rect.right() - 8.0, rect.bottom() - 6.0),
        );
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(edit_rect)
                .layout(Layout::left_to_right(Align::Center)),
        );
        let response = child.add(
            TextEdit::singleline(&mut self.search)
                .frame(egui::Frame::NONE)
                .hint_text(theme::text("Search endpoints, KBs, CVEs", 11.0, theme::c().dim))
                .text_color(theme::c().text)
                .font(theme::regular_font(11.0))
                .desired_width(edit_rect.width()),
        );
        if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            if !self.search.trim().is_empty() {
                self.node_search = self.search.clone();
                self.tab = Tab::Endpoints;
            }
        }
    }

    fn notifications(&mut self, ctx: &Context) {
        if !self.notifications_open {
            return;
        }
        let width = (ctx.content_rect().width() - 40.0).clamp(300.0, 380.0);
        let mut close = false;
        let mut open_vulns = false;
        let mut open_audit = false;
        egui::Area::new(egui::Id::unique("notifications-area"))
            .anchor(Align2::RIGHT_TOP, Vec2::new(-18.0, 62.0))
            .order(Order::Foreground)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(theme::c().panel)
                    .stroke(Stroke::new(1.0, theme::c().border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(width - 28.0);
                        ui.horizontal(|ui| {
                            widgets::badge(ui, "3 ALERTS", theme::c().red, theme::c().red_dark);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::icon_button(ui, Icon::Close, 24.0).clicked() {
                                    close = true;
                                }
                            });
                        });
                        ui.add_space(4.0);
                        for (title, detail, color) in [
                            (
                                "2 critical CVEs are KEV listed",
                                "CVE-2026-21445 · 42 endpoints · CVE-2026-33017 · 87",
                                theme::c().red,
                            ),
                            (
                                "20 endpoints need a reboot",
                                "The last patch batch finished; reboot policy is set per ring.",
                                theme::c().amber,
                            ),
                            (
                                "Homebrew feed retry is scheduled",
                                "The staging server will retry at 05:30 UTC; the mirror is unchanged.",
                                theme::c().blue,
                            ),
                        ] {
                            Frame::new()
                                .fill(theme::c().panel_alt)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(9, 7))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        widgets::dot(ui, color, 9.0);
                                        ui.vertical(|ui| {
                                            ui.add(
                                                egui::Label::new(theme::bold(title, 10.2, theme::c().text))
                                                    .truncate(),
                                            );
                                            ui.add(
                                                egui::Label::new(theme::text(detail, 8.4, theme::c().muted))
                                                    .wrap(),
                                            );
                                        });
                                    });
                                });
                            ui.add_space(4.0);
                        }
                        ui.horizontal(|ui| {
                            if widgets::button(ui, "Open vulnerabilities", widgets::BtnKind::Secondary)
                                .clicked()
                            {
                                open_vulns = true;
                            }
                            if widgets::button(ui, "Audit trail", widgets::BtnKind::Ghost).clicked() {
                                open_audit = true;
                            }
                        });
                        ui.add(
                            egui::Label::new(theme::text(
                                "Alerts stay local to this console; they do not page anyone.",
                                7.8,
                                theme::c().dim,
                            ))
                            .wrap(),
                        );
                    });
            });
        if close {
            self.notifications_open = false;
        }
        if open_vulns {
            self.notifications_open = false;
            self.tab = Tab::Vulnerabilities;
        }
        if open_audit {
            self.notifications_open = false;
            self.tab = Tab::Audit;
        }
    }

    fn toast(&mut self, ctx: &Context) {
        let Some(message) = self.toast.clone() else {
            return;
        };
        let now = ctx.input(|i| i.time);
        if now - self.toast_at > 4.6 {
            self.toast = None;
            return;
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(120));
        egui::Area::new(egui::Id::unique("toast-area"))
            .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-24.0, -24.0))
            .order(Order::Foreground)
            .show(ctx, |ui| {
                let error = self.toast_is_error;
                Frame::new()
                    .fill(if error { theme::c().red_dark } else { theme::c().panel_alt })
                    .stroke(Stroke::new(
                        1.0,
                        if error { theme::c().red } else { theme::c().accent_soft },
                    ))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_max_width((ctx.content_rect().width() - 80.0).min(520.0));
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                            widgets::paint_icon(
                                ui.painter(),
                                r,
                                if error { Icon::Warning } else { Icon::Check },
                                if error { theme::c().red } else { theme::c().accent },
                            );
                            ui.add_space(2.0);
                            ui.add(egui::Label::new(theme::text(message, 11.5, theme::c().text)).wrap());
                        });
                    });
            });
    }

    fn api_panel(&mut self, ctx: &Context) {
        if !self.api_panel_open {
            return;
        }
        let status = match &self.conn {
            ConnState::Demo => "Sample data · nothing is sent to a server".to_string(),
            ConnState::Empty => "No fleet data · connect or query AD directly".to_string(),
            ConnState::Connecting => "Connecting to the control plane…".to_string(),
            ConnState::Live => "Connected · showing records stored in PostgreSQL".to_string(),
            ConnState::Degraded(message) => {
                format!("Live refresh failed; keeping the last good data · {message}")
            }
            ConnState::Error(message) => format!("Connection failed · {message}"),
        };
        let rejected = self
            .conn
            .error()
            .is_some_and(|message| message.contains("HTTP 401"));
        let offline = self.conn.error().is_some_and(api::looks_offline);
        let (label, fg, bg) = self.data_badge();
        let live = self.is_live();
        let warnings = self.live_warnings.clone();
        let help = self.api_help_open;
        let note = self.api_token_note.clone();
        let local = self.local_token.as_ref().map(|token| {
            (
                token.path.clone(),
                token.short_path(),
                token.token.clone(),
                token.placeholder,
            )
        });
        let mut connect = false;
        let mut demo = false;
        let mut refresh = false;
        let mut close = false;
        let mut sign_in = false;
        let mut generate = false;
        let mut use_local = false;
        let mut recheck = false;
        let mut open_stack = false;

        let panel_w = (ctx.content_rect().width() - 32.0).clamp(320.0, 460.0);
        // The help card makes the panel tall. On a 760-pixel-tall window, start
        // nearer the top and drop the least important footer so Connect stays
        // on screen instead of being clipped behind the bottom edge.
        let tight = ctx.content_rect().height() < 800.0;
        let top = if tight { 12.0 } else { 58.0 };
        egui::Window::new("openpatch-api")
            .title_bar(false)
            .resizable(false)
            .collapsible(false)
            .anchor(Align2::CENTER_TOP, Vec2::new(0.0, top))
            .fixed_size(Vec2::new(panel_w, 0.0))
            .frame(theme::card_frame())
            .show(ctx, |ui| {
                ui.set_width(panel_w - 36.0);
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(8), theme::c().accent_dark);
                    widgets::paint_icon(ui.painter(), rect.shrink(7.0), Icon::Server, theme::c().accent);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.label(theme::bold("Connect to the control plane", 15.0, theme::c().text));
                        ui.label(theme::text(
                            "Connect only for live fleet data. Sample rows are not your network; Deploy can test your AD directly.",
                            9.2,
                            theme::c().muted,
                        ));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::icon_button(ui, Icon::Close, 26.0).clicked() {
                            close = true;
                        }
                    });
                });
                ui.add_space(10.0);

                ui.vertical(|ui| {
                        ui.set_width(panel_w - 36.0);
                        ui.label(theme::bold("SERVER URL", 8.0, theme::c().dim));
                        ui.add_space(3.0);
                        ui.add(
                            TextEdit::singleline(&mut self.api_url)
                                .hint_text("http://localhost:8080")
                                .desired_width(f32::INFINITY)
                                .font(theme::regular_font(11.5))
                                .text_color(theme::c().text),
                        );
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            ui.label(theme::bold("ADMIN TOKEN OR SESSION", 8.0, theme::c().dim));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let label = if help { "Hide help" } else { "Where do I get this?" };
                                if widgets::button(ui, label, widgets::BtnKind::Ghost).clicked() {
                                    self.api_help_open = !self.api_help_open;
                                }
                            });
                        });
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            let gen_w = 82.0;
                            let field_w = (ui.available_width() - gen_w - 6.0).max(120.0);
                            ui.add(
                                TextEdit::singleline(&mut self.api_token)
                                    .password(true)
                                    .hint_text("Paste OPENPATCH_ADMIN_TOKEN here")
                                    .desired_width(field_w)
                                    .font(theme::regular_font(11.5))
                                    .text_color(theme::c().text),
                            );
                            if widgets::button(ui, "Generate", widgets::BtnKind::Secondary).clicked() {
                                generate = true;
                            }
                        });

                        if let Some((path, short_path, _token, placeholder)) = &local {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if widgets::button(ui, "Use this token", widgets::BtnKind::Secondary).clicked() {
                                        use_local = true;
                                    }
                                    let found = format!("Found in {short_path}");
                                    ui.add(
                                        egui::Label::new(theme::text(found, 8.6, theme::c().muted))
                                            .truncate(),
                                    )
                                    .on_hover_text(format!("OPENPATCH_ADMIN_TOKEN in {}", path.display()));
                                });
                            });
                            if *placeholder && (!tight || note.is_none()) {
                                ui.label(theme::text(
                                    "That value is still the documented placeholder. Change it in .env before exposing the server.",
                                    8.3,
                                    theme::c().amber,
                                ));
                            }
                        } else if help {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if widgets::button(ui, "Check again", widgets::BtnKind::Ghost).clicked() {
                                        recheck = true;
                                    }
                                    ui.label(theme::text(
                                        "No local .env with an admin token was found on this computer.",
                                        8.4,
                                        theme::c().muted,
                                    ));
                                });
                            });
                        }

                        if let Some(note) = &note {
                            ui.add_space(6.0);
                            Frame::new()
                                .fill(theme::c().accent_dark)
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(9, 7))
                                .show(ui, |ui| {
                                    ui.label(theme::text(note.clone(), 8.8, theme::c().text));
                                });
                        }

                        if help {
                            ui.add_space(8.0);
                            Frame::new()
                                .fill(theme::c().panel_alt)
                                .stroke(Stroke::new(1.0, theme::c().border))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(11, 9))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(theme::bold(
                                        "It is a password you create on the server — OpenPatch never emails it.",
                                        10.4,
                                        theme::c().text,
                                    ));
                                    ui.add_space(2.0);
                                    if !tight {
                                        ui.label(theme::text(
                                            "The token protects the admin API. The console and any admin script send it with each request.",
                                            8.7,
                                            theme::c().muted,
                                        ));
                                    }
                                    ui.add_space(if tight { 5.0 } else { 7.0 });
                                    let steps = [
                                        (
                                            "Open .env on the server",
                                            "It sits beside docker-compose.yml — on this computer when the URL is localhost.",
                                        ),
                                        (
                                            "Press Generate above",
                                            "It creates a 64-character value and writes it into the local .env for you. No manual paste is needed.",
                                        ),
                                        (
                                            "Restart, then Connect",
                                            "Run docker compose up -d so the server reads the value. This field is already filled; press Connect.",
                                        ),
                                    ];
                                    for (index, (title, detail)) in steps.iter().enumerate() {
                                        ui.horizontal(|ui| {
                                            let (rect, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                                            ui.painter().circle_filled(rect.center(), 9.0, theme::c().accent_dark);
                                            ui.painter().text(
                                                rect.center(),
                                                Align2::CENTER_CENTER,
                                                format!("{}", index + 1),
                                                theme::bold_font(9.0),
                                                theme::c().accent,
                                            );
                                            ui.add_space(2.0);
                                            ui.vertical(|ui| {
                                                ui.label(theme::bold(*title, 9.6, theme::c().text));
                                                if !tight {
                                                    ui.label(theme::text(*detail, 8.5, theme::c().muted));
                                                }
                                            });
                                        });
                                        if tight {
                                            ui.add_space(2.0);
                                        } else {
                                            ui.add_space(5.0);
                                        }
                                    }
                                    if tight {
                                        ui.label(theme::text(
                                            "Press Generate above: it writes .env and fills this field. Restart the server, then press Connect.",
                                            8.5,
                                            theme::c().muted,
                                        ));
                                    }
                                    if !tight {
                                        ui.label(theme::text(
                                            "This is not the one-use enrollment token on the Deploy screen. Already have an operator account? Sign in below with its email and password and skip the token entirely.",
                                            8.3,
                                            theme::c().dim,
                                        ));
                                    }
                                });
                        }

                        if rejected {
                            ui.add_space(6.0);
                            Frame::new()
                                .fill(theme::c().red_dark)
                                .stroke(Stroke::new(1.0, theme::c().red))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(9, 7))
                                .show(ui, |ui| {
                                    ui.label(theme::text(
                                        "That token was rejected. Paste the exact OPENPATCH_ADMIN_TOKEN from the server's .env and restart the server after changing it — or sign in with an operator account below.",
                                        8.7,
                                        theme::c().red,
                                    ));
                                });
                        }

                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(theme::text("or sign in with directory / local credentials", 8.6, theme::c().dim));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::button(ui, "Sign in", widgets::BtnKind::Secondary).clicked() {
                                    sign_in = true;
                                }
                            });
                        });
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            let half = (ui.available_width() - 8.0) / 2.0;
                            ui.add(
                                TextEdit::singleline(&mut self.api_email)
                                    .hint_text("operator@corp or DOMAIN\\user")
                                    .desired_width(half)
                                    .font(theme::regular_font(10.5))
                                    .text_color(theme::c().text),
                            );
                            ui.add(
                                TextEdit::singleline(&mut self.api_password)
                                    .password(true)
                                    .hint_text("password")
                                    .desired_width(half)
                                    .font(theme::regular_font(10.5))
                                    .text_color(theme::c().text),
                            );
                        });
                        ui.add_space(10.0);

                        Frame::new()
                            .fill(theme::c().panel_alt)
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    widgets::badge(ui, label, fg, bg);
                                    ui.add_space(4.0);
                                    ui.label(theme::text(status.clone(), 9.2, theme::c().text_soft));
                                });
                                for warning in warnings.iter().take(5) {
                                    ui.add_space(3.0);
                                    ui.label(theme::text(warning.clone(), 8.6, theme::c().amber));
                                }
                                if warnings.len() > 5 {
                                    ui.add_space(3.0);
                                    ui.label(theme::text(
                                        format!("and {} more section warnings", warnings.len() - 5),
                                        8.4,
                                        theme::c().dim,
                                    ));
                                }
                                if offline {
                                    ui.add_space(4.0);
                                    ui.label(theme::text(
                                        "PostgreSQL and Redis are databases. They do not answer on port 8080 — the API is the separate server container. Starting only the databases is not enough.",
                                        8.4,
                                        theme::c().text_soft,
                                    ));
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if widgets::button(
                                            ui,
                                            "Open stack map",
                                            widgets::BtnKind::Secondary,
                                        )
                                        .clicked()
                                        {
                                            open_stack = true;
                                        }
                                        if widgets::button(
                                            ui,
                                            "Copy start command",
                                            widgets::BtnKind::Ghost,
                                        )
                                        .clicked()
                                        {
                                            ctx.copy_text(
                                                "docker compose up -d --build".to_string(),
                                            );
                                            self.api_token_note = Some(
                                                "Copied the server start command. Run it in the folder with docker-compose.yml, wait for the health check, then press Connect."
                                                    .into(),
                                            );
                                        }
                                    });
                                }
                            });
                        ui.add_space(10.0);

                        ui.horizontal(|ui| {
                            if widgets::button(ui, "Connect", widgets::BtnKind::Primary).clicked() {
                                connect = true;
                            }
                            if live
                                && widgets::button(ui, "Refresh now", widgets::BtnKind::Secondary).clicked()
                            {
                                refresh = true;
                            }
                            if widgets::button(ui, "Stack map", widgets::BtnKind::Ghost).clicked() {
                                open_stack = true;
                            }
                            if !matches!(self.conn, ConnState::Demo)
                                && widgets::button(
                                    ui,
                                    "Restore samples",
                                    widgets::BtnKind::Secondary,
                                )
                                .clicked()
                            {
                                demo = true;
                            }
                        });
                        if !tight {
                            ui.add_space(8.0);
                            ui.label(theme::text(
                                "The admin token is for the console and admin scripts. Agents use their own short-lived client certificate and never need it.",
                                8.3,
                                theme::c().dim,
                            ));
                        }
                    });
            });

        if generate {
            let token = localenv::generate_admin_token();
            self.api_token = token.clone();
            ctx.copy_text(token.clone());
            self.api_help_open = true;
            self.api_token_note = Some(match localenv::save_admin_token(&token) {
                Ok(path) => {
                    self.local_token = localenv::find_admin_token();
                    format!(
                        "Saved OPENPATCH_ADMIN_TOKEN to {} and copied it. Restart the server so it reads the new value, then press Connect. The variable is now in the file — no manual paste is needed.",
                        localenv::short_path(&path)
                    )
                }
                Err(error) => format!(
                    "Generated and copied a token, but it could not be saved to .env · {error}. Add OPENPATCH_ADMIN_TOKEN=<the copied value> to the server's .env, restart it, then press Connect."
                ),
            });
        }
        if use_local {
            if let Some((_path, short_path, token, placeholder)) = &local {
                self.api_token = token.clone();
                self.api_token_note = Some(if *placeholder {
                    format!(
                        "Loaded the value from {short_path}. It is still the documented placeholder — replace it in .env and restart the server before exposing it."
                    )
                } else {
                    format!("Loaded OPENPATCH_ADMIN_TOKEN from {short_path}.")
                });
            }
        }
        if recheck {
            self.local_token = localenv::find_admin_token();
            self.api_token_note = Some(if self.local_token.is_some() {
                "Found a local .env token. Press Use this token to fill the field.".into()
            } else {
                "Still no local .env with OPENPATCH_ADMIN_TOKEN. If the server is on another computer, copy the token from that server's .env.".into()
            });
        }
        if sign_in {
            self.sign_in(ctx);
        }
        if connect {
            self.connect(ctx);
        }
        if refresh {
            self.start_snapshot(ctx, false);
            self.notify(ctx, "Refreshing fleet data…");
        }
        if demo {
            self.go_demo(ctx);
        }
        if open_stack {
            self.api_panel_open = false;
            self.tab = Tab::Stack;
            self.probe_stack(ctx);
        }
        if close {
            self.api_panel_open = false;
        }
    }

    fn modal_ui(&mut self, ctx: &Context) {
        let modal = self.modal;
        if modal == Modal::None {
            return;
        }
        let (title, body, confirm, danger) = match modal {
            Modal::RollbackRing(idx) => (
                "Roll back this ring?".to_string(),
                format!(
                    "{} will reverse its last patch batch using wusa /uninstall or the package manager history. Endpoints may reboot if the reboot policy allows it.",
                    self.data.rings[idx].name
                ),
                "Roll back",
                true,
            ),
            Modal::ExportBundle => (
                "Export air-gap bundle".to_string(),
                "A signed delta bundle of the update catalog, CVE feeds and approved binaries will be written to the transfer share. The staging server can import it without internet access."
                    .to_string(),
                "Export bundle",
                false,
            ),
            Modal::ImportBundle => (
                "Import air-gap bundle".to_string(),
                "The bundle signature and every SHA-256 hash will be verified before the catalog and cached binaries are merged into this server."
                    .to_string(),
                "Verify & import",
                false,
            ),
            Modal::AiBrief => (
                "Generate local AI brief".to_string(),
                "The built-in Ollama client will correlate CISA KEV, EPSS, ring placement and patch state. Prompts and results stay on this server."
                    .to_string(),
                "Generate brief",
                false,
            ),
            Modal::EvictCache => (
                "Run LRU eviction now".to_string(),
                format!(
                    "Artifacts not accessed recently will be removed until cache use falls below {:.0}% of the 2.0 TB volume. Approved patches are protected.",
                    self.lru_threshold
                ),
                "Run eviction",
                false,
            ),
            Modal::None => unreachable!(),
        };

        egui::Area::new(egui::Id::unique("modal-dim"))
            .order(Order::Foreground)
            .fixed_pos(Pos2::ZERO)
            .show(ctx, |ui| {
                let screen = ctx.content_rect();
                ui.painter().rect_filled(
                    screen,
                    CornerRadius::ZERO,
                    Color32::from_black_alpha(165),
                );
                let (_, _) = ui.allocate_exact_size(screen.size(), Sense::click());
            });

        let modal_w = (ctx.content_rect().width() - 32.0).clamp(320.0, 440.0);
        egui::Window::new("modal")
            .title_bar(false)
            .resizable(false)
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(modal_w, 0.0))
            .frame(theme::card_frame())
            .show(ctx, |ui| {
                ui.set_width(modal_w - 36.0);
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
                    ui.painter()
                        .rect_filled(r, CornerRadius::same(8), theme::c().accent_dark);
                    widgets::paint_icon(ui.painter(), r.shrink(7.0), Icon::Warning, theme::c().accent);
                    ui.add_space(2.0);
                    ui.label(theme::bold(title, 16.0, theme::c().text));
                });
                ui.add_space(12.0);
                ui.label(theme::text(body, 12.0, theme::c().text_soft));
                match modal {
                    Modal::ExportBundle => {
                        ui.add_space(12.0);
                        ui.checkbox(
                            &mut self.bundle_include_artifacts,
                            "Include approved cached binaries",
                        );
                        ui.label(theme::text(
                            "Without binaries the archive carries only catalog data and is much smaller.",
                            9.2,
                            theme::c().dim,
                        ));
                    }
                    Modal::ImportBundle => {
                        ui.add_space(12.0);
                        ui.label(theme::text("Archive path on this computer", 9.6, theme::c().muted));
                        ui.add_space(3.0);
                        ui.add(
                            TextEdit::singleline(&mut self.bundle_import_path)
                                .hint_text("/home/operator/Downloads/openpatch-airgap.tar.zst")
                                .text_color(theme::c().text)
                                .font(theme::regular_font(11.0))
                                .desired_width(ui.available_width()),
                        );
                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut self.bundle_allow_untrusted,
                            "Accept a signer that is not in this server's trust store",
                        );
                        ui.label(theme::text(
                            "Leave this off when the staging root CA is installed on the isolated server.",
                            9.2,
                            theme::c().dim,
                        ));
                    }
                    _ => {}
                }
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::button(
                            ui,
                            confirm,
                            if danger {
                                widgets::BtnKind::Danger
                            } else {
                                widgets::BtnKind::Primary
                            },
                        )
                        .clicked()
                        {
                            match modal {
                                Modal::RollbackRing(idx) => self.confirm_rollback(ctx, idx),
                                Modal::ExportBundle => self.export_bundle(ctx),
                                Modal::ImportBundle => self.import_bundle(ctx),
                                Modal::EvictCache => self.evict_cache(ctx),
                                Modal::AiBrief => {
                                    self.modal = Modal::None;
                                    self.generate_ai(ctx);
                                }
                                Modal::None => {}
                            }
                        }
                        ui.add_space(8.0);
                        if widgets::button(ui, "Cancel", widgets::BtnKind::Secondary).clicked() {
                            self.modal = Modal::None;
                        }
                    });
                });
            });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_screenshot(&ctx);
        self.poll_api(&ctx);
        self.poll_stack(&ctx);
        self.update_timers(&ctx);
        if self.tab == Tab::Stack && self.stack_status.is_none() && !self.stack_busy {
            self.probe_stack(&ctx);
        }

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.modal != Modal::None {
                self.modal = Modal::None;
            } else if self.notifications_open {
                self.notifications_open = false;
            } else if self.api_panel_open {
                self.api_panel_open = false;
            } else if self.selected_node.is_some() {
                self.selected_node = None;
            }
        }

        self.sidebar(ui);

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(theme::c().bg)
                    .inner_margin(Margin::symmetric(22, 18)),
            )
            .show(ui, |ui| {
                self.header(ui);
                ui.add_space(8.0);
                self.connection_notice(ui);
                self.sample_banner(ui);
                ui.add_space(8.0);
                // Scope every page below the fixed header. Without an explicit
                // clip rect a page scrolled to the bottom could paint its last
                // card over the title bar.
                let content_rect = ui.available_rect_before_wrap();
                let mut content = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(content_rect)
                        .layout(Layout::top_down(Align::Min)),
                );
                content.set_clip_rect(content_rect);
                if matches!(self.conn, ConnState::Empty)
                    && self.tab != Tab::Deploy
                    && self.tab != Tab::Stack
                {
                    self.empty_state(&mut content);
                } else {
                    match self.tab {
                        Tab::Overview => views::overview::show(self, &mut content),
                        Tab::Endpoints => views::nodes::show(self, &mut content),
                        Tab::Vulnerabilities => views::vulns::show(self, &mut content),
                        Tab::Rings => views::rings::show(self, &mut content),
                        Tab::Cache => views::cache::show(self, &mut content),
                        Tab::Deploy => views::deploy::show(self, &mut content),
                        Tab::Stack => views::stack::show(self, &mut content),
                        Tab::Security => views::security::show(self, &mut content),
                        Tab::Ai => views::ai::show(self, &mut content),
                        Tab::Trust => views::trust::show(self, &mut content),
                        Tab::Audit => views::audit::show(self, &mut content),
                    }
                }
            });

        views::nodes::drawer(self, &ctx);
        self.api_panel(&ctx);
        self.modal_ui(&ctx);
        self.notifications(&ctx);
        self.toast(&ctx);
    }
}

pub fn muted(text: impl Into<String>, size: f32) -> RichText {
    theme::text(text, size, theme::c().muted)
}

fn directory_computer_to_model(item: &api::ApiDirectoryComputer) -> model::DirectoryComputer {
    model::DirectoryComputer {
        hostname: item.hostname.clone(),
        fqdn: item.fqdn.clone(),
        dn: item.dn.clone(),
        ou: item.ou.clone(),
        os: item.os.clone(),
        os_version: item.os_version.clone(),
        os_service_pack: item.os_service_pack.clone(),
        description: item.description.clone(),
        enabled: item.enabled,
        last_logon: item.last_logon.clone(),
        ring: item.ring.clone(),
        tags: item.tags.clone(),
        node_id: item.node_id.clone(),
        enrolled: item.enrolled,
        node_status: item.node_status.clone(),
        agent_version: item.agent_version.clone(),
        last_seen: if !item.enrolled {
            "Never".to_string()
        } else {
            match item.last_seen_seconds_ago {
                Some(seconds) => age_label(seconds),
                None => item.last_seen.clone().unwrap_or_else(|| "—".to_string()),
            }
        },
    }
}

fn age_label(seconds: i64) -> String {
    if seconds < 60 {
        format!("{seconds} sec ago")
    } else if seconds < 3600 {
        format!("{} min ago", seconds / 60)
    } else if seconds < 86_400 {
        format!("{} hr ago", seconds / 3600)
    } else {
        format!("{} days ago", seconds / 86_400)
    }
}

fn demo_directory_computers() -> Vec<model::DirectoryComputer> {
    let rows: [(&str, &str, &str, &str, &str, bool, &str, bool, &str, &str); 8] = [
        (
            "FIN-WS-014",
            "fin-ws-014.example.com",
            "OU=Finance,OU=Workstations,DC=example,DC=com",
            "Windows 11 Enterprise",
            "10.0 (22631)",
            true,
            "Production",
            true,
            "1.8.2",
            "18 sec ago",
        ),
        (
            "CORP-LT-207",
            "corp-lt-207.example.com",
            "OU=Laptops,OU=Staff,DC=example,DC=com",
            "Windows 11 Pro",
            "10.0 (22631)",
            true,
            "Pilot",
            true,
            "1.8.2",
            "1 min ago",
        ),
        (
            "SRV-APP-07",
            "srv-app-07.example.com",
            "OU=Application Servers,DC=example,DC=com",
            "Ubuntu 24.04 LTS",
            "24.04",
            true,
            "Production",
            true,
            "1.8.2",
            "7 sec ago",
        ),
        (
            "LEGAL-WIN-03",
            "legal-win-03.example.com",
            "OU=Legal,OU=Workstations,DC=example,DC=com",
            "Windows Server 2019",
            "10.0 (17763)",
            true,
            "Production",
            true,
            "1.8.2",
            "54 sec ago",
        ),
        (
            "WS-014",
            "ws-014.example.com",
            "OU=Workstations,OU=Pilot,DC=example,DC=com",
            "Windows 11 Enterprise",
            "10.0 (22631)",
            true,
            "Pilot",
            false,
            "",
            "Never",
        ),
        (
            "QA-UBUNTU-02",
            "qa-ubuntu-02.example.com",
            "OU=Linux,OU=Quality,DC=example,DC=com",
            "Ubuntu 24.04 LTS",
            "24.04",
            true,
            "",
            false,
            "",
            "Never",
        ),
        (
            "MKT-WIN-12",
            "mkt-win-12.example.com",
            "OU=Marketing,OU=Workstations,DC=example,DC=com",
            "Windows 10 Pro",
            "10.0 (19045)",
            false,
            "",
            false,
            "",
            "Never",
        ),
        (
            "LAB-MAC-02",
            "lab-mac-02.example.com",
            "OU=Lab,OU=Mac,DC=example,DC=com",
            "macOS Sonoma",
            "14.6",
            true,
            "Canary",
            true,
            "", // enrolled but the demo has no fresh heartbeat
            "5 hr ago",
        ),
    ];
    rows.iter()
        .map(
            |(hostname, fqdn, ou, os, version, enabled, ring, enrolled, agent, seen)| {
                model::DirectoryComputer {
                    hostname: (*hostname).into(),
                    fqdn: (*fqdn).into(),
                    dn: format!("CN={hostname},{ou}"),
                    ou: (*ou).into(),
                    os: (*os).into(),
                    os_version: (*version).into(),
                    os_service_pack: String::new(),
                    description: String::new(),
                    enabled: *enabled,
                    last_logon: "2026-12-05T08:14:00Z".into(),
                    ring: (*ring).into(),
                    tags: Vec::new(),
                    node_id: if *enrolled {
                        format!("demo-node-{}", hostname.to_lowercase())
                    } else {
                        String::new()
                    },
                    enrolled: *enrolled,
                    node_status: if *enrolled { "online".into() } else { "pending_enrollment".into() },
                    agent_version: (*agent).into(),
                    last_seen: (*seen).into(),
                }
            },
        )
        .collect()
}

fn demo_deploy_commands(
    method: model::DeployMethod,
    ring: &str,
    targets: &[model::DirectoryComputer],
    token: &str,
    server: &str,
) -> Vec<model::DeployCommand> {
    let hosts: Vec<&str> = targets.iter().map(|target| target.hostname.as_str()).collect();
    let host_list = hosts.join(", ");
    match method {
        model::DeployMethod::Gpo => vec![model::DeployCommand {
            label: "Publish the GPO package".into(),
            language: "powershell".into(),
            body: format!(
                "# OpenPatch GPO export — {} computer(s), ring \"{ring}\"\n# 1. Extract openpatch-gpo.zip from the deployment archive.\n# 2. Copy OpenPatch.admx into the Group Policy Central Store.\n# 3. Copy en-US\\OpenPatch.adml beside it.\n# 4. Link install-openpatch.ps1 as a Computer Configuration startup script.\n# 5. Link the policy to the OU that maps to ring \"{ring}\".\n#\n# Server: {server}\n# Token prefix: {}\n# Targets: {host_list}",
                targets.len(),
                &token[..token.len().min(18)]
            ),
            note: "The archive includes the GPO package, startup wrapper, target CSV and the existing installer.".into(),
        }],
        model::DeployMethod::WinRm => vec![model::DeployCommand {
            label: "Run from an elevated domain workstation".into(),
            language: "powershell".into(),
            body: format!(
                "$ErrorActionPreference = 'Stop'\n$ServerUrl = '{server}'\n$Token = '{token}'\n$Ring = '{ring}'\n$Targets = @({})\n$Credential = Get-Credential -Message 'Local administrator on the selected computers'\nforeach ($Computer in $Targets) {{\n  $session = New-PSSession -ComputerName $Computer -Credential $Credential -Authentication Negotiate\n  Copy-Item .\\install.ps1 -Destination 'C:\\Windows\\Temp\\openpatch-install.ps1' -ToSession $session\n  Invoke-Command -Session $session -ScriptBlock {{ param($t,$s,$r) & 'C:\\Windows\\Temp\\openpatch-install.ps1' -Token $t -ServerUrl $s -Ring $r }} -ArgumentList $Token,$ServerUrl,$Ring\n  Remove-PSSession $session\n}}",
                hosts.iter().map(|host| format!("'{host}'")).collect::<Vec<_>>().join(", ")
            ),
            note: "Uses the operator's own Windows credentials. OpenPatch never stores WinRM passwords.".into(),
        }],
        model::DeployMethod::Ssh => vec![model::DeployCommand {
            label: "Run from a control host with SSH keys".into(),
            language: "bash".into(),
            body: format!(
                "#!/usr/bin/env bash\nset -uo pipefail\nSERVER_URL='{server}'\nTOKEN='{token}'\nRING='{ring}'\nHOSTS=({})\nfor host in \"${{HOSTS[@]}}\"; do\n  echo \"==> $host\"\n  ssh -o BatchMode=yes \"$host\" \"curl -fsSL '$SERVER_URL/api/v1/agents/install.sh' -o /tmp/openpatch-install.sh && sudo OPENPATCH_TOKEN='$TOKEN' OPENPATCH_RING='$RING' bash /tmp/openpatch-install.sh\"\ndone",
                hosts.iter().map(|host| format!("\"{host}\"")).collect::<Vec<_>>().join(" ")
            ),
            note: "The account needs passwordless sudo on each Linux/macOS host.".into(),
        }],
        model::DeployMethod::Ansible => vec![model::DeployCommand {
            label: "Run the generated playbook".into(),
            language: "bash".into(),
            body: format!(
                "ansible-playbook -i inventory.ini deploy-ansible.yml --limit {}\n\n# inventory.ini\n[openpatch_targets]\n{}\n",
                hosts.join(","),
                hosts.iter().map(|host| format!("{host} ansible_connection=ssh")).collect::<Vec<_>>().join("\n")
            ),
            note: "The archive also contains deploy-ansible.yml and inventory.ini; set ansible_user before running.".into(),
        }],
    }
}

pub fn small_caps(text: impl Into<String>) -> RichText {
    theme::bold(text, 8.5, theme::c().dim)
}

pub fn _unused(_: FontFamily, _: FontId) {}

fn csv_escape(value: &str) -> String {
    let mut text = value.replace("\r\n", "\n");
    if let Some(first) = text.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t') {
            text.insert(0, '\'');
        }
    }
    if text.contains(',') || text.contains('"') || text.contains('\n') {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

fn csv_line(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| csv_escape(field))
        .collect::<Vec<_>>()
        .join(",")
        + "\n"
}

fn demo_csv(data: &Demo, kind: &str) -> Result<(String, String), String> {
    let mut body = String::new();
    match kind {
        "nodes" => {
            body.push_str(&csv_line(&[
                "hostname".into(), "fqdn".into(), "os".into(), "version".into(),
                "ring".into(), "status".into(), "ip".into(), "pending_patches".into(),
                "open_cves".into(), "last_seen".into(),
            ]));
            for node in &data.nodes {
                body.push_str(&csv_line(&[
                    node.hostname.clone(), node.fqdn.clone(), node.os_label.clone(),
                    node.os_version.clone(), node.ring.clone(), node.status.label().into(),
                    node.ip.clone(), node.patches.len().to_string(), node.cves.len().to_string(),
                    node.last_seen.clone(),
                ]));
            }
        }
        "patches" => {
            body.push_str(&csv_line(&[
                "hostname".into(), "advisory".into(), "title".into(), "severity".into(),
                "status".into(), "security".into(),
            ]));
            for node in &data.nodes {
                for patch in &node.patches {
                    body.push_str(&csv_line(&[
                        node.hostname.clone(), patch.kb.clone(), patch.title.clone(),
                        patch.severity.label().into(), patch.status.label().into(),
                        patch.security.to_string(),
                    ]));
                }
            }
        }
        "vulnerabilities" => {
            body.push_str(&csv_line(&[
                "cve".into(), "severity".into(), "cvss".into(), "epss".into(),
                "cisa_kev".into(), "affected".into(), "fixed".into(), "endpoints".into(),
            ]));
            for vuln in &data.vulns {
                body.push_str(&csv_line(&[
                    vuln.cve.clone(), vuln.severity.label().into(),
                    format!("{:.1}", vuln.cvss), format!("{:.4}", vuln.epss),
                    vuln.kev.to_string(), vuln.affected.clone(), vuln.fixed.clone(),
                    vuln.nodes.to_string(),
                ]));
            }
        }
        "cache" => {
            body.push_str(&csv_line(&[
                "package".into(), "platform".into(), "version".into(), "size".into(),
                "object".into(), "sha256".into(), "status".into(),
            ]));
            for item in &data.cache {
                body.push_str(&csv_line(&[
                    item.name.clone(), item.platform.clone(), item.version.clone(),
                    item.size.clone(), item.object.clone(), item.sha.clone(), item.status.clone(),
                ]));
            }
        }
        "audit" => {
            body.push_str(&csv_line(&[
                "time".into(), "actor".into(), "actor_type".into(), "action".into(),
                "target".into(), "ip".into(),
            ]));
            for entry in &data.audit {
                body.push_str(&csv_line(&[
                    entry.time.clone(), entry.actor.clone(), entry.actor_type.clone(),
                    entry.action.clone(), entry.target.clone(), entry.ip.clone(),
                ]));
            }
        }
        other => return Err(format!("{other} reports need a live server")),
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0);
    Ok((format!("openpatch-{kind}-{stamp}.csv"), body))
}

fn short_stamp(raw: &str) -> String {
    if raw.len() >= 16 {
        raw[..16].replace('T', " ")
    } else if raw.is_empty() {
        "—".to_string()
    } else {
        raw.to_string()
    }
}

fn past_tense(action: &str) -> &'static str {
    match action {
        "approve" => "approved",
        "cache" => "cached",
        "push" => "dispatched",
        "rollback" => "rolled back",
        "pause" => "paused",
        "resume" | "start" => "resumed",
        "retry" => "retried",
        _ => "updated",
    }
}

pub fn copilot_instruction(index: usize) -> &'static str {
    match index {
        0 => "produce a prioritized weekly patch and vulnerability brief with three concrete actions",
        1 => "rank the exposed patches by exploitability, blast radius and ring placement, and explain the order",
        2 => "read the failure evidence and give a short root-cause hypothesis with the next diagnostic command",
        3 => "draft a maintenance-window notice for operators and affected users; keep it factual and calm",
        4 => "write a silent install and detection recipe for a third-party app, with rollback and verification steps",
        _ => "summarize the fleet posture for an executive in five short bullets, separating risk from done work",
    }
}

pub fn copilot_system_prompt() -> &'static str {
    "You are OpenPatch Copilot, an advisory assistant inside a self-hosted patch management console. \
     Use only the supplied fleet facts. Never invent hostnames, CVEs, versions or command output. \
     You are read-only: propose actions but do not claim to have executed them. \
     Prefer CISA KEV, EPSS, CVSS, maintenance windows and ring order when prioritizing. \
     Call out uncertainty, ask for missing evidence, and keep answers concise enough for an operator. \
     Never include secrets, tokens, passwords or personal data in an answer."
}

fn sample_copilot_reply(data: &Demo, use_case: usize) -> String {
    let total = data.nodes.len();
    let online = data
        .nodes
        .iter()
        .filter(|node| node.agent_state() == model::AgentState::Online)
        .count();
    let open: Vec<&model::Vuln> = data
        .vulns
        .iter()
        .filter(|vuln| vuln.status == model::VulnStatus::Open)
        .collect();
    let kev = open.iter().filter(|vuln| vuln.kev).count();
    let critical = open
        .iter()
        .filter(|vuln| vuln.severity == model::Severity::Critical)
        .count();
    let top = open
        .iter()
        .max_by(|a, b| {
            a.epss
                .partial_cmp(&b.epss)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .map(|vuln| (vuln.cve.as_str(), vuln.epss, vuln.nodes))
        .unwrap_or(("—", 0.0, 0));
    match use_case {
        1 => format!(
            "PATCH PRIORITY — sample brief (advisory only)\n\n\
             Fleet snapshot: {total} endpoints, {online} online, {critical} critical findings, {kev} CISA KEV listed.\n\n\
             1. {top0} first. It has the highest EPSS in the open set ({top1:.2}) and reaches {top2} endpoints. \
             Finish the cache fill, verify the SHA-256, then move it through Canary before Pilot.\n\
             2. Reboot-pending endpoints next. A patch that is installed but not active still leaves the host exposed; \
             schedule the reboot inside the ring window rather than at the desktop.\n\
             3. Hold any package with a failed install result. Roll back the last batch on that endpoint, capture the \
             exit code and stderr, then retry only after the failure budget is understood.\n\n\
             Why this order: KEV membership and EPSS outweigh raw CVSS when exploitation is already observed. \
             Ring placement limits the blast radius if a package regresses.",
            top0 = top.0,
            top1 = top.1,
            top2 = top.2
        )
        .replace("{target}", &top.0.to_string()),
        2 => "FAILURE ANALYSIS — sample brief (advisory only)\n\n\
              Hypothesis: the install was offered before the package was fully cached, or the endpoint's package \
              manager is holding a lock from an earlier unattended-upgrade run.\n\n\
              Evidence to collect:\n\
              • the task exit code and the last 40 lines of stderr from the endpoint drawer\n\
              • free space on the cache volume and the package SHA-256\n\
              • whether a reboot is already pending (Windows PendingFileRenameOperations, Linux reboot-required)\n\n\
              Next safe step: re-run only the verification command on one endpoint, not the whole ring. \
              If the artifact hash differs, delete the cached object and re-sync it before retrying."
            .into(),
        3 => "MAINTENANCE NOTICE — sample draft\n\n\
              Subject: Patch window for the Pilot ring, Saturday 02:00–04:00 UTC\n\n\
              The next patch batch installs approved security updates on Pilot endpoints. \
              Most hosts complete without a reboot. Where a reboot is required, the workstation will show the standard \
              deferral prompt and servers will restart inside the window.\n\n\
              Before the window: save open work, keep laptops on power, and leave the device connected to the LAN. \
              If a host is offline it will pick up the task at the next heartbeat. \
              Rollback is available per package if a regression is confirmed."
            .into(),
        4 => "SILENT INSTALL RECIPE — sample (review before use)\n\n\
              Detection\n\
              • Registry uninstall key or `Get-Package`/`pkgutil` entry for the app name\n\
              • Compare the installed version to the approved target version\n\n\
              Install\n\
              • Verify the cached installer SHA-256 before running it\n\
              • Windows: `msiexec /i app.msi /qn /norestart` (or the vendor's documented silent switch)\n\
              • macOS: `installer -pkg app.pkg -target /`\n\
              • Linux: install from the local mirror with the distro package manager\n\n\
              Verify and roll back\n\
              • Re-run detection and record the new version\n\
              • Keep the previous installer or package version until the next ring is green\n\
              • Use the recorded uninstall command, not a guessed one\n\n\
              Guardrail: the agent must run this only after an operator approves the recipe and the artifact hash."
            .into(),
        5 => format!(
            "EXECUTIVE SUMMARY — sample\n\n\
             • {total} endpoints are in the managed scope; {online} checked in recently.\n\
             • {critical} critical findings remain, including {kev} on the CISA KEV list. \
             The highest-EPSS item is {top0} on {top2} endpoints.\n\
             • Rollout is staged: Canary is complete, Pilot is progressing, Production is scheduled inside its window.\n\
             • The local patch cache is healthy and air-gap exports are signed; no endpoint needs internet access.\n\
             • Decision requested: approve the next Production batch and confirm the reboot policy for servers.",
            top0 = top.0,
            top2 = top.2
        ),
        _ => format!(
            "FLEET RISK BRIEF — sample (advisory only)\n\n\
             Scope: {total} endpoints, {online} online. {open} open findings, {critical} critical, {kev} KEV listed.\n\n\
             1. Exploit-first: prioritize {top0} (EPSS {top1:.2}, {top2} endpoints). It is the clearest \
             path from a known vulnerability to a compromised host; the canary package already validates the fix.\n\
             2. Operational exposure: reboot-pending endpoints and offline laptops. Installed-but-inactive patches \
             are not protection. Use the ring reboot policy rather than ad-hoc restarts.\n\
             3. Supply chain: keep every artifact SHA-256 verified, keep the cache inside the LAN, and test the signed \
             air-gap import before the isolated site needs it.\n\n\
             First action today: confirm the canary result, then approve the top KEV package for Pilot.",
            open = open.len(),
            top0 = top.0,
            top1 = top.1,
            top2 = top.2
        ),
    }
}

