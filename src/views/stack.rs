use crate::app::App;
use crate::stack::{self, Service, State};
use crate::theme;
use crate::widgets::{self, BtnKind, Icon};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Margin, Sense, Stroke, StrokeKind, Ui, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("stack-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            hero(ui, page_w);
            ui.add_space(12.0);
            api_card(app, ui, page_w);
            ui.add_space(12.0);

            section_title(
                ui,
                "First-party applications",
                "Written and shipped as part of OpenPatch. The console is native; only the server is a container.",
            );
            ui.add_space(7.0);
            if page_w >= 980.0 {
                ui.columns(3, |columns| {
                    control_plane_card(app, &mut columns[0]);
                    console_card(&mut columns[1]);
                    agent_card(&mut columns[2]);
                });
            } else {
                control_plane_card(app, ui);
                ui.add_space(8.0);
                console_card(ui);
                ui.add_space(8.0);
                agent_card(ui);
            }

            ui.add_space(14.0);
            section_title(
                ui,
                "Data services and optional add-ons",
                "PostgreSQL and Redis are required, but they are not the API and never answer on port 8080.",
            );
            ui.add_space(7.0);
            if page_w >= 980.0 {
                ui.columns(3, |columns| {
                    database_card(app, &mut columns[0], "postgres", "PostgreSQL",
                        "Fleet, patch, certificate and audit records. Private to the stack.",
                        "postgres", "5432");
                    database_card(app, &mut columns[1], "redis", "Redis",
                        "Task queues and rate limiting. Private to the stack.",
                        "redis", "6379");
                    optional_card(&mut columns[2]);
                });
            } else {
                database_card(app, ui, "postgres", "PostgreSQL",
                    "Fleet, patch, certificate and audit records. Private to the stack.",
                    "postgres", "5432");
                ui.add_space(8.0);
                database_card(app, ui, "redis", "Redis",
                    "Task queues and rate limiting. Private to the stack.",
                    "redis", "6379");
                ui.add_space(8.0);
                optional_card(ui);
            }

            ui.add_space(14.0);
            check_card(app, ui);
            ui.add_space(10.0);
            footer_note(ui);
        });
}

fn hero(ui: &mut Ui, page_w: f32) {
    let p = theme::c();
    let height = if page_w < 760.0 { 142.0 } else { 112.0 };
    let (rect, _) = ui.allocate_exact_size(Vec2::new(page_w, height), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(16), p.panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(16),
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(18.0, 14.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    child.horizontal(|ui| {
        let (number_rect, _) = ui.allocate_exact_size(Vec2::new(70.0, 66.0), Sense::hover());
        ui.painter()
            .rect_filled(number_rect, CornerRadius::same(14), p.accent_dark);
        ui.painter().text(
            number_rect.center(),
            egui::Align2::CENTER_CENTER,
            "3",
            theme::bold_font(42.0),
            p.accent,
        );
        ui.add_space(12.0);
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                ui.label(theme::bold(
                    "first-party applications",
                    18.0,
                    p.text,
                ));
                widgets::badge(ui, "SERVER · CONSOLE · AGENT", p.accent, p.accent_dark);
            });
            ui.add_space(2.0);
            ui.label(theme::text(
                "Plus two required data services (PostgreSQL and Redis) and one optional AI container.",
                10.3,
                p.muted,
            ));
            ui.add_space(3.0);
            ui.label(theme::text(
                "Running two databases is not enough. The API is its own server process, and the console is a native window, not a third container.",
                9.3,
                p.text_soft,
            ));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "ONE OPENPATCH IMAGE", p.blue, p.blue_dark);
            ui.add_space(4.0);
            widgets::badge(ui, "NO MINIO CONTAINER", p.purple, p.purple_dark);
        });
    });
}

fn section_title(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.label(theme::bold(title, 13.0, theme::c().text));
        ui.add_space(4.0);
        ui.label(theme::text(subtitle, 9.2, theme::c().muted));
    });
}

fn api_card(app: &mut App, ui: &mut Ui, page_w: f32) {
    let p = theme::c();
    let status = app.stack_status.clone();
    let api_up = status
        .as_ref()
        .is_some_and(|value| value.api.state == State::Up);
    let checking = app.stack_busy && status.is_none();
    let (fg, bg, title, body) = if api_up {
        (
            p.accent,
            p.accent_dark,
            "The API is running".to_string(),
            "The control plane answered its health check. The console can load live fleet data now.".to_string(),
        )
    } else if checking {
        (
            p.blue,
            p.blue_dark,
            "Checking the control plane…".to_string(),
            "Looking for the API on the address in the connection panel.".to_string(),
        )
    } else {
        (
            p.red,
            p.red_dark,
            "The API is a separate application — and it is not running".to_string(),
            "PostgreSQL and Redis are databases. They only answer inside the stack's private network; neither one serves this console on port 8080. The API container named server has to be running too.".to_string(),
        )
    };

    let api_url = app.api_url.clone();
    let live = app.is_live();
    let mut start = false;
    let mut check = false;
    let mut connect = false;
    let mut refresh = false;
    let mut copy = false;
    let mut details = false;

    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(18, 14))
        .show(ui, |ui| {
            ui.set_width((page_w - 38.0).max(280.0));
            ui.horizontal(|ui| {
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                ui.painter()
                    .rect_filled(icon_rect, CornerRadius::same(9), bg);
                widgets::paint_icon(
                    ui.painter(),
                    icon_rect.shrink(8.0),
                    if api_up { Icon::Check } else { Icon::Warning },
                    fg,
                );
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(theme::bold(title, 15.0, p.text));
                    ui.label(theme::text(body, 9.6, p.text_soft));
                });
            });

            if !api_up && !checking {
                ui.add_space(8.0);
                let mut line = |label: &str, value: String, color: Color32| {
                    ui.horizontal(|ui| {
                        widgets::dot(ui, color, 7.0);
                        ui.add_space(3.0);
                        ui.add(
                            egui::Label::new(theme::text(
                                format!("{label}: {value}"),
                                9.2,
                                p.text_soft,
                            ))
                            .wrap(),
                        );
                    });
                };
                line(
                    &format!("API at {api_url}"),
                    match status.as_ref() {
                        Some(value) => value.api.detail.clone(),
                        None => "not checked yet".to_string(),
                    },
                    p.red,
                );
                if let Some(value) = status.as_ref() {
                    match value.service("server") {
                        Some(service) => line(
                            "server container",
                            service_status(service),
                            service_color(service),
                        ),
                        None if value.docker_error.is_some() => line(
                            "server container",
                            "Docker status unavailable".to_string(),
                            p.muted,
                        ),
                        None => line(
                            "server container",
                            "not created".to_string(),
                            p.amber,
                        ),
                    }
                    for name in ["postgres", "redis"] {
                        if let Some(service) = value.service(name) {
                            line(name, service_status(service), service_color(service));
                        }
                    }
                }
                ui.add_space(6.0);
                ui.label(theme::text(
                    "A single openpatch-server image in `docker images` is expected. The desktop console does not run in Docker, and the endpoint agent is a binary installed on each computer.",
                    8.7,
                    p.muted,
                ));
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if !api_up {
                    if widgets::button(ui, "Start the local stack", BtnKind::Primary).clicked() {
                        start = true;
                    }
                } else if live {
                    if widgets::button(ui, "Refresh live data", BtnKind::Primary).clicked() {
                        refresh = true;
                    }
                } else if widgets::button(ui, "Connect and load live data", BtnKind::Primary).clicked() {
                    connect = true;
                }
                if widgets::button(ui, "Check again", BtnKind::Secondary).clicked() {
                    check = true;
                }
                if widgets::button(ui, "Copy start command", BtnKind::Ghost).clicked() {
                    copy = true;
                }
                if !api_up {
                    if widgets::button(ui, "Connection details", BtnKind::Ghost).clicked() {
                        details = true;
                    }
                }
            });
            if let Some(note) = &app.stack_note {
                ui.add_space(5.0);
                ui.label(theme::text(note.clone(), 8.7, p.text_soft));
            }
        });

    if start {
        app.start_stack(ui.ctx());
    }
    if check {
        app.probe_stack(ui.ctx());
    }
    if connect {
        app.connect(ui.ctx());
    }
    if refresh {
        app.retry_snapshot(ui.ctx());
    }
    if details {
        app.api_panel_open = true;
    }
    if copy {
        ui.ctx().copy_text("docker compose up -d --build".to_string());
        app.stack_note = Some(
            "Copied. Run it in the folder that contains docker-compose.yml, then press Check again."
                .into(),
        );
    }
}

fn control_plane_card(app: &App, ui: &mut Ui) {
    let status = app.stack_status.as_ref();
    let (state, state_fg, state_bg) = match status {
        Some(value) if value.api.state == State::Up => ("RUNNING", theme::c().accent, theme::c().accent_dark),
        Some(_) => ("DOWN", theme::c().red, theme::c().red_dark),
        None => ("CHECKING", theme::c().muted, theme::c().panel_alt),
    };
    component_card(
        ui,
        Icon::Server,
        "Control plane (API)",
        "Go server · Docker image openpatch-server",
        "REQUIRED · PORT 8080",
        state,
        state_fg,
        state_bg,
        "Enrollment, mTLS, RBAC, audit, patch rollout, VAPT and every admin API route. This is the separate `server` container.",
        status.map(|value| value.api.detail.as_str()),
    );
}

fn console_card(ui: &mut Ui) {
    component_card(
        ui,
        Icon::Monitor,
        "Desktop console",
        "Rust + egui · this window",
        "RUNNING · NATIVE",
        "RUNNING",
        theme::c().accent,
        theme::c().accent_dark,
        "The operator UI you are using. It reads the API over HTTP; it is not a container and does not replace PostgreSQL or Redis.",
        Some("No Docker image is expected for the console."),
    );
}

fn agent_card(ui: &mut Ui) {
    component_card(
        ui,
        Icon::Shield,
        "Endpoint agent",
        "Go daemon · Windows, Linux, macOS",
        "PER DEVICE",
        "INSTALLED PER DEVICE",
        theme::c().blue,
        theme::c().blue_dark,
        "Inventories each computer, reports installed software and CVEs, and installs approved patches. It runs on the managed device, not on the server.",
        Some("One binary per OS/architecture; no container on the server."),
    );
}

fn database_card(
    app: &App,
    ui: &mut Ui,
    service_name: &str,
    title: &str,
    detail: &str,
    port_hint: &str,
    port: &str,
) {
    let (state, state_fg, state_bg, extra) = match app
        .stack_status
        .as_ref()
        .and_then(|value| value.service(service_name))
    {
        Some(service) if service.state.eq_ignore_ascii_case("running") => (
            "RUNNING",
            theme::c().accent,
            theme::c().accent_dark,
            service_status(service),
        ),
        Some(service) => (
            "NOT RUNNING",
            theme::c().red,
            theme::c().red_dark,
            service_status(service),
        ),
        None => (
            "UNKNOWN",
            theme::c().muted,
            theme::c().panel_alt,
            "Docker status not available".to_string(),
        ),
    };
    component_card(
        ui,
        Icon::Database,
        title,
        &format!("Compose service {port_hint} · private port {port}"),
        "REQUIRED DATA SERVICE",
        state,
        state_fg,
        state_bg,
        detail,
        Some(extra.as_str()),
    );
}

fn optional_card(ui: &mut Ui) {
    component_card(
        ui,
        Icon::Spark,
        "AI copilot (optional)",
        "Ollama container · off by default",
        "OPTIONAL · PROFILE ai",
        "OPTIONAL",
        theme::c().purple,
        theme::c().purple_dark,
        "Local triage, patch prioritisation and failed-install analysis. OpenPatch and the fleet keep working when it is absent.",
        Some("Start only when wanted: docker compose --profile ai up -d"),
    );
}

fn component_card(
    ui: &mut Ui,
    icon: Icon,
    title: &str,
    subtitle: &str,
    tag: &str,
    state: &str,
    state_fg: Color32,
    state_bg: Color32,
    body: &str,
    extra: Option<&str>,
) {
    let p = theme::c();
    egui::Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                ui.painter()
                    .rect_filled(icon_rect, CornerRadius::same(9), state_bg);
                widgets::paint_icon(ui.painter(), icon_rect.shrink(7.0), icon, state_fg);
                ui.add_space(3.0);
                ui.vertical(|ui| {
                    ui.label(theme::bold(title, 13.0, p.text));
                    ui.label(theme::text(subtitle, 8.8, p.muted));
                });
            });
            ui.add_space(7.0);
            ui.horizontal(|ui| {
                widgets::badge(ui, state, state_fg, state_bg);
                ui.add_space(3.0);
                ui.label(theme::text(tag, 7.6, p.dim));
            });
            ui.add_space(7.0);
            ui.label(theme::text(body, 9.2, p.text_soft));
            if let Some(extra) = extra {
                ui.add_space(5.0);
                ui.label(theme::text(extra, 8.4, p.muted));
            }
            ui.add_space(2.0);
        });
}

fn check_card(app: &mut App, ui: &mut Ui) {
    let p = theme::c();
    let status = app.stack_status.clone();
    let compose = status
        .as_ref()
        .and_then(|value| value.compose.clone())
        .or_else(stack::find_compose_file);
    let mut check = false;
    let mut start = false;
    let mut copy = false;

    widgets::card(ui, |ui| {
        widgets::card_header(
            ui,
            "Check and start",
            Some("The same checks the installer runs, without reading your token."),
        );
        ui.add_space(6.0);
        if let Some(value) = &status {
            ui.label(theme::text(
                format!(
                    "Last checked {} · API {}",
                    value.checked_label(),
                    match value.api.state {
                        State::Up => "answering",
                        State::Down => "not answering",
                        State::Unknown => "not checked",
                    }
                ),
                9.0,
                p.muted,
            ));
        } else {
            ui.label(theme::text(
                "No check has run yet. Press Check again.",
                9.0,
                p.muted,
            ));
        }
        ui.add_space(4.0);
        match &compose {
            Some(path) => {
                ui.label(theme::text(
                    format!("Compose file: {}", path.display()),
                    8.8,
                    p.text_soft,
                ));
            }
            None => {
                ui.label(theme::text(
                    "No docker-compose.yml found beside the app. Run the console from the project folder or start the stack from a terminal.",
                    8.8,
                    p.amber,
                ));
            }
        }
        if let Some(error) = status.as_ref().and_then(|value| value.docker_error.clone()) {
            ui.add_space(4.0);
            ui.label(theme::text(
                format!("Docker status: {error}"),
                8.6,
                p.amber,
            ));
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if widgets::button(ui, "Check again", BtnKind::Secondary).clicked() {
                check = true;
            }
            if widgets::button(ui, "Start the local stack", BtnKind::Primary).clicked() {
                start = true;
            }
            if widgets::button(ui, "Copy start command", BtnKind::Ghost).clicked() {
                copy = true;
            }
            if app.stack_starting {
                ui.label(theme::text("starting…", 8.8, p.blue));
            }
        });
        ui.add_space(8.0);
        widgets::code_block(
            ui,
            "docker compose up -d --build\ncurl http://localhost:8080/api/v1/health\ndocker compose ps",
            84.0,
        );
        ui.add_space(5.0);
        ui.label(theme::text(
            "Run these from the folder that contains docker-compose.yml. Only the API port 8080 is published; PostgreSQL and Redis stay on the private stack network.",
            8.6,
            p.muted,
        ));
        if let Some(note) = &app.stack_note {
            ui.add_space(5.0);
            ui.label(theme::text(note.clone(), 8.8, p.text_soft));
        }
    });

    if check {
        app.probe_stack(ui.ctx());
    }
    if start {
        app.start_stack(ui.ctx());
    }
    if copy {
        ui.ctx().copy_text("docker compose up -d --build".to_string());
        app.stack_note = Some("Copied the start command.".into());
    }
}

fn footer_note(ui: &mut Ui) {
    let p = theme::c();
    egui::Frame::new()
        .fill(p.panel_alt)
        .stroke(Stroke::new(1.0, p.border_soft))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.label(theme::text(
                "Nothing here changes your fleet data. Starting the stack is a normal Docker Compose start; checks only read the health endpoint and `docker compose ps`.",
                8.8,
                p.muted,
            ));
        });
}

fn service_status(service: &Service) -> String {
    let health = service.health.trim();
    if health.is_empty()
        || health.eq_ignore_ascii_case("none")
        || service
            .status
            .to_ascii_lowercase()
            .contains(&health.to_ascii_lowercase())
    {
        service.status.clone()
    } else {
        format!("{} · {}", service.status, health)
    }
}

fn service_color(service: &Service) -> Color32 {
    let state = service.state.to_ascii_lowercase();
    if state == "running" {
        if service.health.eq_ignore_ascii_case("unhealthy")
            || service.health.eq_ignore_ascii_case("starting")
        {
            theme::c().amber
        } else {
            theme::c().accent
        }
    } else if state == "restarting" || state == "dead" || state == "exited" {
        theme::c().red
    } else {
        theme::c().amber
    }
}
