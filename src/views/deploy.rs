use crate::app::App;
use crate::theme;
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, CornerRadius, Layout, Margin, Pos2, Rect, Sense, Stroke, StrokeKind, Ui,
    UiBuilder, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let page_w = ui.available_width();
    // The deployment page is taller than a 900px laptop screen once the
    // directory form and the 128-row table are both present. Scroll the page
    // as a whole, and let the two dense tables keep their own scroll areas.
    let viewport = ui.available_rect_before_wrap();
    egui::ScrollArea::vertical()
        .id_salt("deploy-page")
        .auto_shrink([false, false])
        .stick_to_bottom(app.start_scrolled)
        .show(ui, |ui| {
            ui.set_clip_rect(viewport.intersect(ui.clip_rect()));
            ui.set_width(page_w);
            let top_side = page_w >= 900.0;
            let mid_side = page_w >= 1120.0;
            let top_h = 246.0;

            if top_side {
                let left_w = (page_w * 0.60).floor();
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    widgets::panel(ui, Vec2::new(left_w, top_h), |ui| {
                        install_card(app, ui);
                    });
                    ui.add_space(12.0);
                    let right_w = ui.available_width();
                    widgets::panel(ui, Vec2::new(right_w, top_h), |ui| {
                        token_card(app, ui);
                    });
                });
            } else {
                widgets::card(ui, |ui| install_card(app, ui));
                ui.add_space(12.0);
                widgets::card(ui, |ui| token_card(app, ui));
            }

            ui.add_space(12.0);
            widgets::card(ui, |ui| {
                status_explainer(app, ui);
            });

            // The guide sits immediately above the directory form so "what do
            // I type?" and the boxes to type it in are on the same screen.
            ui.add_space(12.0);
            widgets::card(ui, |ui| ad_quickstart(app, ui));

            ui.add_space(12.0);
            if mid_side {
                let mid_h = 438.0;
                let gpo_w = (page_w * 0.34).floor();
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    widgets::panel(ui, Vec2::new(gpo_w, mid_h), |ui| {
                        gpo_card(app, ui);
                    });
                    ui.add_space(12.0);
                    let right_w = ui.available_width();
                    widgets::panel(ui, Vec2::new(right_w, mid_h), |ui| {
                        directory_panel(app, ui);
                    });
                });
            } else {
                widgets::card(ui, |ui| directory_panel(app, ui));
                ui.add_space(12.0);
                widgets::card(ui, |ui| gpo_card(app, ui));
            }

            ui.add_space(12.0);
            widgets::card(ui, |ui| {
                remote_deploy_panel(app, ui);
            });

            ui.add_space(12.0);
            widgets::panel(ui, Vec2::new(page_w, 500.0), |ui| {
                deploy_bottom(app, ui);
            });
        });
}

/// Plain-language setup card for the person adding their first Windows AD.
/// It answers the two questions the form itself cannot: which account format
/// to type, and whether discovery is enough to patch a machine.
fn ad_quickstart(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Server, theme::c().purple);
        ui.add_space(3.0);
        ui.label(theme::bold(
            "Adding Windows AD — the exact format",
            13.5,
            theme::c().text,
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "READ ME FIRST", theme::c().purple, theme::c().purple_dark);
        });
    });
    ui.add(
        egui::Label::new(theme::text(
            "OpenPatch does not join PCs to a domain. It signs in to your domain controller and reads the computer list. Join the endpoints with Windows first; then OpenPatch can discover them.",
            9.0,
            theme::c().muted,
        ))
        .wrap(),
    );
    ui.add_space(6.0);

    let code = theme::c().text;
    let hint = theme::c().dim;
    egui::Grid::new("ad-quickstart-formats")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .min_col_width(158.0)
        .show(ui, |ui| {
            ui.label(theme::bold("DOMAIN (WINDOWS JOIN)", 7.8, hint));
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::text("example.com", 8.8, code).monospace());
                ui.label(theme::text(
                    "FQDN only — used when joining a new PC, not in this form",
                    7.9,
                    hint,
                ));
            });
            ui.end_row();

            ui.label(theme::bold("DOMAIN CONTROLLER", 7.8, hint));
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::text("192.0.2.10", 8.8, code).monospace());
                ui.label(theme::text("or", 7.9, hint));
                ui.label(theme::text("dc01.example.com", 8.8, code).monospace());
                ui.label(theme::text("· port 389 (LDAP) or 636 (LDAPS)", 7.9, hint));
            });
            ui.end_row();

            ui.label(theme::bold("BIND ACCOUNT", 7.8, hint));
            ui.vertical(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(theme::text("svc-openpatch@example.com", 8.8, code).monospace());
                    ui.label(theme::text("UPN — simplest", 7.9, hint));
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(theme::text("EXAMPLE\\svc-openpatch", 8.8, code).monospace());
                    ui.label(theme::text("NetBIOS", 7.9, hint));
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        theme::text(
                            "CN=svc-openpatch,CN=Users,DC=example,DC=com",
                            8.8,
                            code,
                        )
                        .monospace(),
                    );
                    ui.label(theme::text("full DN", 7.9, hint));
                });
            });
            ui.end_row();

            ui.label(theme::bold("PASSWORD", 7.8, hint));
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::text("svc-openpatch's password", 8.8, code).monospace());
                ui.label(theme::text(
                    "type it in the form below; the server seals it, the console holds it only for the request",
                    7.9,
                    hint,
                ));
            });
            ui.end_row();

            ui.label(theme::bold("BASE DN", 7.8, hint));
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::text("DC=example,DC=com", 8.8, code).monospace());
                ui.label(theme::text("leave blank to use the domain's naming context", 7.9, hint));
            });
            ui.end_row();

            ui.label(theme::bold("COMPUTER FILTER", 7.8, hint));
            ui.label(theme::text("(objectCategory=computer)", 8.8, code).monospace());
            ui.end_row();
        });

    ui.add_space(6.0);
    let mut fill = false;
    let mut test = false;
    let mut discover = false;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.spacing_mut().item_spacing.y = 5.0;
        if widgets::button(
            ui,
            "Fill the form for example.com",
            widgets::BtnKind::Primary,
        )
        .clicked()
        {
            fill = true;
        }
        if widgets::button(ui, "Test connection", widgets::BtnKind::Secondary).clicked() {
            test = true;
        }
        if widgets::button(ui, "Discover computers", widgets::BtnKind::Secondary).clicked() {
            discover = true;
        }
    });
    if fill {
        app.data.directory.host = "192.0.2.10".into();
        app.data.directory.port = 389;
        app.data.directory.use_tls = false;
        app.data.directory.bind_dn = "svc-openpatch@example.com".into();
        app.data.directory.base_dn = "DC=example,DC=com".into();
        app.data.directory.computer_filter = "(objectCategory=computer)".into();
        app.focus_directory = true;
        app.notify(
            ui.ctx(),
            "AD values filled · type svc-openpatch's password in the form below, then press Test connection",
        );
    }
    if test {
        if app.directory_password.is_empty() && !app.data.directory.password_set {
            app.notify_error(
                ui.ctx(),
                "Type svc-openpatch's password in the Password box first — an anonymous bind only reads the domain name, not the computer list",
            );
        } else {
            app.test_directory(ui.ctx());
        }
    }
    if discover {
        if app.directory_password.is_empty() && !app.data.directory.password_set {
            app.notify_error(
                ui.ctx(),
                "Type svc-openpatch's password in the Password box first — discovery needs an authenticated bind",
            );
        } else {
            app.discover_directory(ui.ctx());
        }
    }

    ui.add_space(5.0);
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Monitor, theme::c().amber);
        ui.add_space(3.0);
        ui.label(theme::bold(
            "After discovery: the agent is still required",
            8.8,
            theme::c().text,
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "DISCOVERY ≠ CONTROL", theme::c().amber, theme::c().amber_dark);
        });
    });
    ui.add(
        egui::Label::new(theme::text(
            "AD discovery only lists computers that already exist in the domain. To control, patch, reboot or roll back a machine, install the OpenPatch agent on it — use Remote agent deployment below, the GPO package, or the install command. Until the agent enrolls and heartbeats, the host shows Pending enrollment and cannot be patched. For a first test, svc-openpatch works; for daily use create a read-only service account.",
            8.7,
            theme::c().muted,
        ))
        .wrap(),
    );
}

/// The single explanation an operator needs before reading the computer table.
/// Discovery proves the AD object exists; only the agent heartbeat proves the
/// endpoint is managed. Keeping these two facts side by side prevents healthy
/// LAN computers from being mistaken for network outages.
fn status_explainer(app: &mut App, ui: &mut Ui) {
    let total = app.directory_computers.len();
    let enabled = app
        .directory_computers
        .iter()
        .filter(|computer| computer.enabled)
        .count();
    let managed = app
        .directory_computers
        .iter()
        .filter(|computer| computer.agent_state().is_managed())
        .count();
    let online = app
        .directory_computers
        .iter()
        .filter(|computer| computer.agent_state() == crate::model::AgentState::Online)
        .count();
    let pending = app
        .directory_computers
        .iter()
        .filter(|computer| computer.agent_state() == crate::model::AgentState::PendingEnrollment)
        .count();

    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Server, theme::c().amber);
        ui.add_space(4.0);
        ui.label(theme::bold(
            "Discovered in AD is not the same as managed by OpenPatch",
            13.0,
            theme::c().text,
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "EXPLAINED", theme::c().amber, theme::c().amber_dark);
        });
    });
    ui.add_space(4.0);
    ui.add(
        egui::Label::new(theme::text(
            "Discovery only proves that Active Directory knows the computer. A node becomes Online only after the agent is installed, registers with a one-use token and sends a heartbeat. Until then it is Pending enrollment — not down, and not yet patchable. Use Remote agent deployment below to install the agent on selected hosts or an OU.",
            9.3,
            theme::c().muted,
        ))
        .wrap(),
    );
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        for (label, value, color, bg) in [
            ("AD OBJECTS", total, theme::c().purple, theme::c().purple_dark),
            ("ENABLED", enabled, theme::c().text_soft, theme::c().panel_alt),
            ("ENROLLED", managed, theme::c().accent, theme::c().accent_dark),
            ("ONLINE NOW", online, theme::c().blue, theme::c().blue_dark),
            ("PENDING ENROLLMENT", pending, theme::c().amber, theme::c().amber_dark),
        ] {
            let response = widgets::badge(ui, &format!("{label} · {value}"), color, bg);
            response.on_hover_text(match label {
                "AD OBJECTS" => "Computer objects returned by the directory search.",
                "ENROLLED" => "Computers that have registered an agent certificate or secret.",
                "ONLINE NOW" => "Enrolled agents that have heartbeated within the server's stale window.",
                "PENDING ENROLLMENT" => "Known to AD, but no agent has registered yet.",
                _ => "AD computer accounts that are not disabled.",
            });
            ui.add_space(4.0);
        }
        if app.directory_computers.is_empty() {
            if widgets::button(ui, "Discover computers", widgets::BtnKind::Primary).clicked() {
                app.discover_directory(ui.ctx());
            }
        }
    });
}

fn remote_deploy_panel(app: &mut App, ui: &mut Ui) {
    let total = app.directory_computers.len();
    let pending = app
        .directory_computers
        .iter()
        .filter(|computer| computer.agent_state() == crate::model::AgentState::PendingEnrollment)
        .count();
    let managed = app
        .directory_computers
        .iter()
        .filter(|computer| computer.agent_state().is_managed())
        .count();
    let selected = app.selected_computers.len();
    let mut ous: Vec<String> = app
        .directory_computers
        .iter()
        .map(|computer| {
            if computer.ou.trim().is_empty() {
                "(no OU)".to_string()
            } else {
                computer.ou.clone()
            }
        })
        .collect();
    ous.sort();
    ous.dedup();
    ous.insert(0, "All OUs".to_string());

    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Rocket, theme::c().accent);
        ui.add_space(4.0);
        ui.label(theme::bold("Remote agent deployment", 13.0, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "GPO · WINRM · SSH · ANSIBLE", theme::c().accent, theme::c().accent_dark);
            ui.add_space(4.0);
            widgets::badge(ui, "AUDITABLE", theme::c().blue, theme::c().blue_dark);
        });
    });
    ui.add_space(3.0);
    ui.add(
        egui::Label::new(theme::text(
            "Pick selected hosts or an OU, choose a target ring, then generate a ready-to-run deployment. The server issues a short-lived, use-limited token and stores the job with enrollment progress. WinRM/SSH execution uses the operator's own credentials and is never stored by OpenPatch.",
            9.1,
            theme::c().muted,
        ))
        .wrap(),
    );
    ui.add_space(8.0);

    ui.horizontal_wrapped(|ui| {
        ui.label(theme::bold(
            format!("{selected} selected"),
            11.0,
            if selected == 0 { theme::c().muted } else { theme::c().accent },
        ));
        ui.add_space(8.0);
        ui.label(theme::text(
            format!("{pending} pending agent · {managed} already managed · {total} discovered"),
            8.8,
            theme::c().dim,
        ));
    });
    ui.add_space(5.0);

    let mut select_pending = false;
    let mut select_ou = false;
    let mut clear = false;
    let options: Vec<&str> = ous.iter().map(String::as_str).collect();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if widgets::button(ui, &format!("Select pending ({pending})"), widgets::BtnKind::Secondary)
            .clicked()
        {
            select_pending = true;
        }
        if widgets::button(ui, "Select OU", widgets::BtnKind::Secondary).clicked() {
            select_ou = true;
        }
        widgets::combo(ui, "deploy-ou", &mut app.deploy_ou_filter, &options, 210.0);
        if widgets::button(ui, "Clear", widgets::BtnKind::Ghost).clicked() {
            clear = true;
        }
        ui.add_space(8.0);
        ui.label(theme::text("TARGET RING", 7.5, theme::c().dim));
        widgets::combo(
            ui,
            "deploy-ring",
            &mut app.deploy_ring,
            &["Canary", "Pilot", "Production"],
            116.0,
        );
    });
    if select_pending {
        app.selected_computers = app
            .directory_computers
            .iter()
            .filter(|computer| {
                computer.agent_state() == crate::model::AgentState::PendingEnrollment
            })
            .map(|computer| computer.hostname.to_lowercase())
            .collect();
    }
    if select_ou {
        let filter = app.deploy_ou_filter.clone();
        app.selected_computers = app
            .directory_computers
            .iter()
            .filter(|computer| {
                filter == "All OUs"
                    || computer.ou == filter
                    || (filter == "(no OU)" && computer.ou.trim().is_empty())
            })
            .map(|computer| computer.hostname.to_lowercase())
            .collect();
    }
    if clear {
        app.selected_computers.clear();
    }

    ui.add_space(7.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.label(theme::text("METHOD", 7.5, theme::c().dim));
        for method in [
            crate::model::DeployMethod::Gpo,
            crate::model::DeployMethod::WinRm,
            crate::model::DeployMethod::Ssh,
            crate::model::DeployMethod::Ansible,
        ] {
            let selected = app.deploy_method == method;
            let label = format!("{} · {}", method.label(), method.description());
            if widgets::button(
                ui,
                &label,
                if selected {
                    widgets::BtnKind::Primary
                } else {
                    widgets::BtnKind::Secondary
                },
            )
            .clicked()
            {
                app.deploy_method = method;
            }
        }
    });

    ui.add_space(8.0);
    let plan = app.deploy_plan_job.clone();
    let commands = app.deploy_commands.clone();
    let token = app.deploy_token.clone();
    let artifact_url = app.deploy_artifact_url.clone();
    let mut generate = false;
    let mut download = false;
    let mut dispatch = false;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let label = if app.deploy_busy {
            "Generating…".to_string()
        } else {
            format!("Generate deployment plan ({selected})")
        };
        if widgets::button(ui, &label, widgets::BtnKind::Primary).clicked() && !app.deploy_busy {
            generate = true;
        }
        if let Some(job) = plan.as_ref() {
            if widgets::button(ui, "Download archive", widgets::BtnKind::Secondary).clicked() {
                download = true;
            }
            if job.status == "ready"
                && widgets::button(ui, "Mark dispatched", widgets::BtnKind::Ghost).clicked()
            {
                dispatch = true;
            }
        }
        if !artifact_url.is_empty() {
            widgets::badge(ui, "ARCHIVE READY", theme::c().accent, theme::c().accent_dark);
        }
        if !token.is_empty() {
            if widgets::button(ui, "Copy token", widgets::BtnKind::Ghost).clicked() {
                ui.ctx().copy_text(token.clone());
                app.notify(ui.ctx(), "Deployment token copied");
            }
        }
    });
    if generate {
        app.create_remote_deployment(ui.ctx());
    }
    if download {
        if let Some(job) = plan.as_ref() {
            app.download_deployment_artifact(ui.ctx(), &job.id);
        }
    }
    if dispatch {
        if let Some(job) = plan.as_ref() {
            app.mark_deployment(ui.ctx(), &job.id, "dispatched");
        }
    }
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        widgets::dot(
            ui,
            if app.deploy_busy { theme::c().amber } else { theme::c().accent },
            7.0,
        );
        ui.add(
            egui::Label::new(theme::text(app.deploy_status_text.clone(), 8.7, theme::c().text_soft))
                .wrap(),
        );
    });
    if !app.deploy_note.is_empty() {
        ui.add(
            egui::Label::new(theme::text(app.deploy_note.clone(), 8.3, theme::c().dim)).wrap(),
        );
    }

    if !commands.is_empty() {
        ui.add_space(6.0);
        for command in commands.iter().take(2) {
            ui.horizontal(|ui| {
                ui.label(theme::bold(command.label.clone(), 10.0, theme::c().text_soft));
                widgets::badge(ui, &command.language.to_uppercase(), theme::c().muted, theme::c().panel_alt);
                if widgets::button(ui, "Copy", widgets::BtnKind::Ghost).clicked() {
                    ui.ctx().copy_text(command.body.clone());
                    app.notify(ui.ctx(), "Deployment command copied");
                }
            });
            if !command.note.is_empty() {
                ui.add(
                    egui::Label::new(theme::text(command.note.clone(), 8.2, theme::c().dim)).wrap(),
                );
            }
            widgets::code_block(ui, &command.body, 120.0);
            ui.add_space(5.0);
        }
        if commands.len() > 2 {
            ui.label(theme::text(
                format!("{} more command block(s) inside the downloaded archive", commands.len() - 2),
                8.2,
                theme::c().dim,
            ));
        }
    }
    if !token.is_empty() {
        ui.add_space(3.0);
        ui.label(theme::text(
            format!("One-use token · {} · also sealed inside the archive", token),
            8.2,
            theme::c().dim,
        ));
    }
}

const LINUX_CMD: &str = "curl -fsSL https://patch.internal.lan/install.sh \\\n  | sudo bash -s -- --token op_enroll_7f3c9a2e \\\n    --server https://patch.internal.lan --ring canary";
const MAC_CMD: &str = "curl -fsSL https://patch.internal.lan/install.sh \\\n  | sudo bash -s -- --token op_enroll_7f3c9a2e \\\n    --server https://patch.internal.lan --launchd";
const WIN_CMD: &str = "$t = 'op_enroll_7f3c9a2e'\nirm https://patch.internal.lan/install.ps1 -OutFile $env:TEMP\\op.ps1\n& $env:TEMP\\op.ps1 -Token $t -Server https://patch.internal.lan";

fn install_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Terminal, theme::c().accent);
        ui.add_space(1.0);
        ui.label(theme::bold("Install an agent", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "mTLS OUTBOUND ONLY", theme::c().accent, theme::c().accent_dark);
        });
    });
    ui.add_space(3.0);
    ui.label(theme::text(
        "A single static binary for Windows, Linux and macOS. No inbound ports are opened.",
        9.3,
        theme::c().muted,
    ));
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (i, (label, icon)) in [
            ("Linux", Icon::Terminal),
            ("macOS", Icon::Cpu),
            ("Windows", Icon::Monitor),
        ]
        .iter()
        .enumerate()
        {
            let selected = app.deploy_os == i;
            let width = 74.0;
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 29.0), Sense::click());
            ui.painter().rect_filled(
                rect,
                CornerRadius::same(6),
                if selected {
                    theme::c().selected
                } else if resp.hovered() {
                    theme::c().hover
                } else {
                    theme::c().panel_alt
                },
            );
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(6),
                Stroke::new(1.0, if selected { theme::c().accent_soft } else { theme::c().border }),
                StrokeKind::Inside,
            );
            widgets::paint_icon(
                ui.painter(),
                Rect::from_center_size(Pos2::new(rect.left() + 18.0, rect.center().y), Vec2::splat(14.0)),
                *icon,
                if selected { theme::c().accent } else { theme::c().muted },
            );
            ui.painter().text(
                Pos2::new(rect.left() + 31.0, rect.center().y),
                Align2::LEFT_CENTER,
                *label,
                theme::bold_font(8.4),
                if selected { theme::c().text } else { theme::c().muted },
            );
            if resp.clicked() {
                app.deploy_os = i;
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text("Agent v1.8.2 · 11.4 MB", 8.5, theme::c().dim));
        });
    });
    ui.add_space(8.0);
    let cmd = match app.deploy_os {
        0 => LINUX_CMD,
        1 => MAC_CMD,
        _ => WIN_CMD,
    };
    widgets::code_block(ui, cmd, 82.0);
    ui.add_space(7.0);
    ui.horizontal_wrapped(|ui| {
        if widgets::button(ui, "Copy command", widgets::BtnKind::Primary).clicked() {
            ui.ctx().copy_text(cmd.to_string());
            app.notify(ui.ctx(), "Install command copied to clipboard");
        }
        if widgets::button(ui, "Download script", widgets::BtnKind::Secondary).clicked() {
            app.download_installer(ui.ctx(), app.deploy_os == 2);
        }
        ui.label(theme::text("systemd / launchd / Windows Service", 8.4, theme::c().dim));
    });
}

fn token_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Key, theme::c().amber);
        ui.add_space(1.0);
        ui.label(theme::bold("Enrollment token", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let label = if app.is_live() { "SINGLE USE" } else { "SAMPLE TOKEN" };
            widgets::badge(ui, label, theme::c().amber, theme::c().amber_dark);
        });
    });
    ui.add_space(3.0);
    ui.label(theme::text(
        "Short-lived token used once to issue an X.509 client certificate.",
        9.3,
        theme::c().muted,
    ));
    ui.add_space(11.0);
    let token = app
        .full_token
        .clone()
        .or_else(|| {
            app.data
                .tokens
                .iter()
                .find(|t| t.state == "Active")
                .map(|t| t.token.clone())
        })
        .unwrap_or_else(|| "op_enroll_7f3c9a2e".to_string());
    widgets::code_block(ui, &token, 39.0);
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::text("EXPIRES", 7.5, theme::c().dim));
            ui.label(theme::bold("in 23 hours", 10.2, theme::c().text_soft));
        });
        ui.add_space(24.0);
        ui.vertical(|ui| {
            ui.label(theme::text("USES", 7.5, theme::c().dim));
            ui.label(theme::bold("0 of 1", 10.2, theme::c().text_soft));
        });
        ui.add_space(24.0);
        ui.vertical(|ui| {
            ui.label(theme::text("ROOT CA", 7.5, theme::c().dim));
            ui.label(theme::bold("7F:3C:9A:2E", 10.2, theme::c().text_soft));
        });
    });
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        let label = if app.is_live() {
            "Generate on server"
        } else {
            "Connect to issue"
        };
        if widgets::button(ui, label, widgets::BtnKind::Primary).clicked() {
            app.new_token(ui.ctx());
        }
        if widgets::button(ui, "Copy", widgets::BtnKind::Secondary).clicked() {
            ui.ctx().copy_text(token);
            app.notify(ui.ctx(), "Enrollment token copied");
        }
        if app.is_live() {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::badge(ui, "SERVER", theme::c().accent, theme::c().accent_dark);
            });
        }
    });
    ui.add_space(7.0);
    ui.label(theme::text(
        if app.is_live() {
            "Tokens are hashed in PostgreSQL, expire automatically and are consumed once by agent registration."
        } else {
            "Sample token only. The server issues real enrollment tokens after you connect; Generate in the connect panel is the desktop admin token, a different value."
        },
        8.3,
        theme::c().dim,
    ));
}

fn gpo_card(app: &mut App, ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Folder, theme::c().blue);
        ui.add_space(1.0);
        ui.label(theme::bold("Windows GPO & MSI", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "SIGNED", theme::c().blue, theme::c().blue_dark);
        });
    });
    ui.add_space(4.0);
    ui.label(theme::text(
        "Pre-baked with server URL, root CA and a one-use enrollment token.",
        8.9,
        theme::c().muted,
    ));
    ui.add_space(7.0);
    for line in [
        "GPO startup script · install.ps1",
        "MSI wrapper for Intune / SCCM",
        "Root CA certificate · PEM",
        "Optional remote push over WinRM",
    ] {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(13.0), Sense::hover());
            widgets::paint_icon(ui.painter(), r, Icon::Check, theme::c().accent);
            ui.add_space(1.0);
            ui.label(theme::text(line, 8.8, theme::c().text_soft));
        });
        ui.add_space(1.0);
    }
    ui.add_space(5.0);
    ui.horizontal(|ui| {
        if widgets::button(ui, "Export GPO package", widgets::BtnKind::Primary).clicked() {
            app.export_gpo(ui.ctx());
        }
        if widgets::button(ui, "Push over WinRM", widgets::BtnKind::Secondary).clicked() {
            app.add_audit("Pushed agent over WinRM", "12 discovered computers");
            app.notify(ui.ctx(), "Agent push queued for 12 computers");
        }
    });
}

fn directory_panel(app: &mut App, ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 3.0;
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Server, theme::c().purple);
        ui.add_space(1.0);
        ui.add(egui::Label::new(theme::bold("Active Directory / LDAP", 13.5, theme::c().text)).truncate());
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            toggle(ui, &mut app.ad_enabled);
            ui.add_space(3.0);
            widgets::badge(
                ui,
                if app.ad_enabled { "ENABLED" } else { "DISABLED" },
                if app.ad_enabled { theme::c().accent } else { theme::c().muted },
                if app.ad_enabled { theme::c().accent_dark } else { theme::c().panel_alt },
            );
        });
    });
    ui.label(theme::text(
        "Test the bind and discover computers directly from this app even when the server is down.",
        8.7,
        theme::c().muted,
    ));
    ui.add_space(4.0);

    let transport = if !app.data.directory.use_tls {
        "LDAP"
    } else if app.data.directory.port == 636 {
        "LDAPS"
    } else {
        "StartTLS"
    };
    let width = ui.available_width();
    let mut port_text = app.data.directory.port.to_string();
    let host_w = (width - 168.0).max(130.0);
    ui.horizontal(|ui| {
        labeled_field(
            ui,
            host_w,
            "HOST",
            &mut app.data.directory.host,
            "192.0.2.10",
            false,
        );
        ui.add_space(8.0);
        labeled_field(ui, 66.0, "PORT", &mut port_text, "389", false);
        ui.add_space(8.0);
        ui.vertical(|ui| {
            ui.label(theme::bold("TRANSPORT", 7.2, theme::c().dim));
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let mut tls = app.data.directory.use_tls;
                if toggle(ui, &mut tls).clicked() {
                    app.data.directory.use_tls = tls;
                    app.data.directory.port = if tls { 636 } else { 389 };
                    port_text = app.data.directory.port.to_string();
                }
                ui.add_space(2.0);
                ui.label(theme::text(
                    transport,
                    8.2,
                    if app.data.directory.use_tls {
                        theme::c().accent
                    } else {
                        theme::c().muted
                    },
                ));
            });
        });
    });
    if let Ok(port) = port_text.parse::<u16>() {
        if port > 0 {
            app.data.directory.port = port;
        }
    }
    labeled_field(
        ui,
        ui.available_width(),
        "BIND ACCOUNT",
        &mut app.data.directory.bind_dn,
        "svc-openpatch@example.com · EXAMPLE\\svc-openpatch · or full DN",
        false,
    );
    let mut focus_rect: Option<Rect> = None;
    if width >= 360.0 {
        let row = ui.horizontal(|ui| {
            let half = ((ui.available_width() - 8.0) / 2.0).max(140.0);
            labeled_field(
                ui,
                half,
                "PASSWORD",
                &mut app.directory_password,
                if app.data.directory.password_set {
                    "sealed on server · blank reuses"
                } else {
                    "bind password"
                },
                true,
            );
            ui.add_space(8.0);
            labeled_field(
                ui,
                ui.available_width(),
                "BASE DN",
                &mut app.data.directory.base_dn,
                "DC=example,DC=com · blank = domain root",
                false,
            );
        });
        focus_rect = Some(row.response.rect);
    } else {
        let block = ui.vertical(|ui| {
            labeled_field(
                ui,
                ui.available_width(),
                "PASSWORD",
                &mut app.directory_password,
                if app.data.directory.password_set {
                    "sealed on server · blank reuses"
                } else {
                    "bind password"
                },
                true,
            );
            labeled_field(
                ui,
                ui.available_width(),
                "BASE DN",
                &mut app.data.directory.base_dn,
                "DC=example,DC=com · blank = domain root",
                false,
            );
        });
        focus_rect = Some(block.response.rect);
    }
    labeled_field(
        ui,
        ui.available_width(),
        "COMPUTER FILTER",
        &mut app.data.directory.computer_filter,
        "(objectCategory=computer)",
        false,
    );
    labeled_field(
        ui,
        ui.available_width(),
        "AD GROUP → ROLE",
        &mut app.data.directory.group_roles,
        "OP-PatchOperators=patch_operator, OP-Admins=super_admin",
        false,
    );
    ui.add_space(5.0);

    let mut test = false;
    let mut discover = false;
    let mut save = false;
    let mut sync = false;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.spacing_mut().item_spacing.y = 5.0;
        if widgets::button(ui, "Test connection", widgets::BtnKind::Primary).clicked() {
            test = true;
        }
        if widgets::button(ui, "Discover computers", widgets::BtnKind::Secondary).clicked() {
            discover = true;
        }
        if widgets::button(ui, "Save settings", widgets::BtnKind::Secondary).clicked() {
            save = true;
        }
        if widgets::button(ui, "Sync now", widgets::BtnKind::Secondary).clicked() {
            sync = true;
        }
        if app.directory_busy {
            ui.label(theme::text("working…", 8.2, theme::c().amber));
        } else {
            ui.label(theme::text(
                format!("every {} min", app.data.directory.sync_minutes),
                8.2,
                theme::c().dim,
            ));
        }
    });
    if test {
        app.test_directory(ui.ctx());
    }
    if discover {
        app.discover_directory(ui.ctx());
    }
    if save {
        app.save_directory_settings(ui.ctx());
    }
    if sync {
        app.sync_directory(ui.ctx());
    }

    ui.add_space(4.0);
    let status_color = match app.directory_source {
        crate::app::DirectorySource::Demo | crate::app::DirectorySource::Failed => theme::c().amber,
        _ if !app.data.directory.last_error.is_empty() => theme::c().amber,
        _ => theme::c().accent,
    };
    ui.horizontal(|ui| {
        widgets::dot(ui, status_color, 7.0);
        ui.add(
            egui::Label::new(theme::text(app.directory_status.clone(), 8.4, theme::c().text_soft))
                .wrap(),
        );
    });
    ui.horizontal(|ui| {
        ui.label(theme::text(
            "Computer discovery opens in the panel below; credentials stay sealed.",
            8.0,
            theme::c().dim,
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (fg, bg) = match app.directory_source {
                crate::app::DirectorySource::Live => (theme::c().accent, theme::c().accent_dark),
                crate::app::DirectorySource::Demo => (theme::c().amber, theme::c().amber_dark),
                crate::app::DirectorySource::Failed => (theme::c().red, theme::c().red_dark),
                crate::app::DirectorySource::None => (theme::c().muted, theme::c().panel_alt),
            };
            widgets::badge(
                ui,
                &format!("{} · {}", app.directory_source.label(), app.directory_computers.len()),
                fg,
                bg,
            );
        });
    });
    if app.focus_directory {
        // The quick-start card filled the fields; bring the password box into
        // view instead of making the person hunt for it further down the page.
        app.focus_directory = false;
        if let Some(rect) = focus_rect {
            ui.scroll_to_rect(rect.expand(60.0), Some(Align::Center));
        }
    }
}

/// Label above the input. This stays readable when the form is squeezed into
/// a half-width card on a 1280px window, unlike the old inline label fields.
fn labeled_field(
    ui: &mut Ui,
    width: f32,
    label: &str,
    value: &mut String,
    hint: &str,
    password: bool,
) {
    ui.vertical(|ui| {
        ui.label(theme::bold(label, 7.2, theme::c().dim));
        ui.add_space(1.0);
        ui.add_sized(
            [width.max(60.0), 25.0],
            egui::TextEdit::singleline(value)
                .password(password)
                .hint_text(theme::text(hint, 8.3, theme::c().dim))
                .font(theme::regular_font(9.3))
                .text_color(theme::c().text)
                .frame(
                    egui::Frame::new()
                        .fill(theme::c().input)
                        .stroke(Stroke::new(1.0, theme::c().border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(7, 3)),
                ),
        );
    });
}

fn deploy_bottom(app: &mut App, ui: &mut Ui) {
    let mut tokens = false;
    let mut discovered = false;
    let mut deployments = false;
    egui::ScrollArea::horizontal()
        .id_salt("deploy-subtabs")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                if tab_link(ui, "Enrollment tokens", app.deploy_bottom_tab == 0).clicked() {
                    tokens = true;
                }
                ui.add_space(14.0);
                if tab_link(
                    ui,
                    &format!(
                        "Discovered computers · {} · {}",
                        app.directory_computers.len(),
                        app.directory_source.label()
                    ),
                    app.deploy_bottom_tab == 1,
                )
                .clicked()
                {
                    discovered = true;
                }
                ui.add_space(14.0);
                if tab_link(
                    ui,
                    &format!("Deployment jobs · {}", app.data.deployments.len()),
                    app.deploy_bottom_tab == 2,
                )
                .clicked()
                {
                    deployments = true;
                }
                if app.deploy_bottom_tab == 0 {
                    ui.add_space(14.0);
                    if widgets::button(ui, "New token", widgets::BtnKind::Secondary).clicked() {
                        app.new_token(ui.ctx());
                    }
                }
                if app.deploy_bottom_tab == 1 {
                    ui.add_space(14.0);
                    if widgets::button(
                        ui,
                        &format!("Deploy selected ({})", app.selected_computers.len()),
                        widgets::BtnKind::Secondary,
                    )
                    .clicked()
                    {
                        app.create_remote_deployment(ui.ctx());
                    }
                }
            });
        });
    if tokens {
        app.deploy_bottom_tab = 0;
    }
    if discovered {
        app.deploy_bottom_tab = 1;
    }
    if deployments {
        app.deploy_bottom_tab = 2;
    }
    ui.add_space(6.0);
    match app.deploy_bottom_tab {
        0 => tokens_table(app, ui),
        1 => directory_computers_table(app, ui),
        _ => deployments_panel(app, ui),
    }
}

fn tab_link(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let response = ui.add(
        egui::Label::new(theme::bold(
            label,
            11.0,
            if selected { theme::c().text } else { theme::c().muted },
        ))
        .sense(Sense::click()),
    );
    if selected {
        let rect = response.rect;
        ui.painter().line_segment(
            [
                Pos2::new(rect.left(), rect.bottom() + 2.0),
                Pos2::new(rect.right(), rect.bottom() + 2.0),
            ],
            Stroke::new(1.5, theme::c().accent),
        );
    }
    response
}

fn directory_computers_table(app: &mut App, ui: &mut Ui) {
    let narrow = ui.available_width() < 760.0;
    if narrow {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(theme::bold("Discovered AD computers", 13.5, theme::c().text)).truncate());
            let (fg, bg) = directory_source_colors(app.directory_source);
            widgets::badge(ui, app.directory_source.label(), fg, bg);
        });
        widgets::search_field(
            ui,
            &mut app.directory_computer_search,
            "Filter host, OU or OS",
            ui.available_width().min(280.0),
        );
    } else {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(theme::bold("Discovered AD computers", 13.5, theme::c().text));
                    ui.add_space(6.0);
                    let (fg, bg) = directory_source_colors(app.directory_source);
                    widgets::badge(ui, app.directory_source.label(), fg, bg);
                });
                ui.label(theme::text(
                    "Tick hosts for remote deployment. Agent column separates AD discovery from a live heartbeat.",
                    9.2,
                    theme::c().muted,
                ));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::search_field(
                    ui,
                    &mut app.directory_computer_search,
                    "Filter host, OU or OS",
                    230.0,
                );
            });
        });
    }
    ui.add_space(5.0);
    let needle = app.directory_computer_search.to_ascii_lowercase();
    let filtered: Vec<usize> = app
        .directory_computers
        .iter()
        .enumerate()
        .filter(|(_, computer)| {
            needle.is_empty()
                || computer.hostname.to_ascii_lowercase().contains(&needle)
                || computer.fqdn.to_ascii_lowercase().contains(&needle)
                || computer.ou.to_ascii_lowercase().contains(&needle)
                || computer.os.to_ascii_lowercase().contains(&needle)
                || computer.ring.to_ascii_lowercase().contains(&needle)
        })
        .map(|(index, _)| index)
        .collect();
    let visible_selected = filtered
        .iter()
        .filter(|index| {
            app.selected_computers
                .contains(&app.directory_computers[**index].hostname.to_lowercase())
        })
        .count();
    let pending = app
        .directory_computers
        .iter()
        .filter(|computer| computer.agent_state() == crate::model::AgentState::PendingEnrollment)
        .count();
    let mut select_visible = false;
    let mut select_pending = false;
    let mut clear = false;
    let mut deploy = false;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if widgets::button(ui, "Select visible", widgets::BtnKind::Ghost).clicked() {
            select_visible = true;
        }
        if widgets::button(ui, &format!("Select pending ({pending})"), widgets::BtnKind::Ghost).clicked() {
            select_pending = true;
        }
        if widgets::button(ui, "Clear", widgets::BtnKind::Ghost).clicked() {
            clear = true;
        }
        ui.add_space(4.0);
        ui.label(theme::text(
            format!(
                "{} selected · {} visible · {} of {} loaded",
                app.selected_computers.len(),
                visible_selected,
                filtered.len(),
                app.directory_computers.len()
            ),
            8.6,
            theme::c().dim,
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::button(
                ui,
                &format!("Remote deploy ({})", app.selected_computers.len()),
                widgets::BtnKind::Secondary,
            )
            .clicked()
            {
                deploy = true;
            }
        });
    });
    if select_visible {
        for index in &filtered {
            app.selected_computers
                .insert(app.directory_computers[*index].hostname.to_lowercase());
        }
    }
    if select_pending {
        for computer in &app.directory_computers {
            if computer.agent_state() == crate::model::AgentState::PendingEnrollment {
                app.selected_computers
                    .insert(computer.hostname.to_lowercase());
            }
        }
    }
    if clear {
        app.selected_computers.clear();
    }
    if deploy {
        app.create_remote_deployment(ui.ctx());
    }
    ui.add_space(4.0);
    if app.directory_computers.is_empty() {
        let message = match app.directory_source {
            crate::app::DirectorySource::Demo => {
                "Sample rows only. Connect to the control plane, then press Discover computers to list real AD objects."
            }
            crate::app::DirectorySource::Live => {
                "Live discovery returned no computers. Check the filter, base DN and the account's read rights."
            }
            crate::app::DirectorySource::Failed => {
                "The last live discovery failed. Read the error above, correct the account, base DN or filter, then retry."
            }
            crate::app::DirectorySource::None => {
                "No live discovery yet. Press Discover computers to query (objectCategory=computer)."
            }
        };
        ui.add(egui::Label::new(theme::text(message, 9.0, theme::c().dim)).wrap());
        return;
    }
    if filtered.is_empty() {
        ui.add(
            egui::Label::new(theme::text(
                format!(
                    "No computer matches \"{}\". Clear the filter or widen the search; {} objects are loaded.",
                    app.directory_computer_search.trim(),
                    app.directory_computers.len()
                ),
                9.0,
                theme::c().muted,
            ))
            .wrap(),
        );
        return;
    }
    let min_table_w = 1090.0;
    let table_outer = ui.available_width();
    let mut toggle: Option<usize> = None;
    egui::ScrollArea::horizontal()
        .scroll_bar_visibility(if table_outer - 30.0 < min_table_w {
            egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded
        } else {
            egui::scroll_area::ScrollBarVisibility::AlwaysHidden
        })
        .id_salt("directory-h")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let table_w = (table_outer - 30.0).max(min_table_w);
            ui.set_min_width(min_table_w);
            let row_w = table_w - 14.0;
            let cols = [
                row_w * 0.035,
                row_w * 0.125,
                row_w * 0.175,
                row_w * 0.205,
                row_w * 0.125,
                row_w * 0.070,
                row_w * 0.095,
                row_w * 0.105,
                row_w * 0.095,
            ];
            widgets::table_header(
                ui,
                &[
                    ("", cols[0]),
                    ("HOST", cols[1]),
                    ("DNS NAME", cols[2]),
                    ("ORGANIZATIONAL UNIT", cols[3]),
                    ("OPERATING SYSTEM", cols[4]),
                    ("RING", cols[5]),
                    ("LAST LOGON", cols[6]),
                    ("AGENT STATE", cols[7]),
                    ("HEARTBEAT", cols[8]),
                ],
            );
            egui::ScrollArea::vertical()
                .id_salt("directory-v")
                .max_height(230.0)
                .auto_shrink([false, true])
                .show_rows(ui, 36.0, filtered.len(), |ui, range| {
                    for row_index in range {
                        let index = filtered[row_index];
                        let computer = &app.directory_computers[index];
                        let key = computer.hostname.to_lowercase();
                        let is_selected = app.selected_computers.contains(&key);
                        let resp = widgets::row(
                            ui,
                            ("directory-computer", index),
                            36.0,
                            is_selected,
                            |ui| {
                                widgets::cell(ui, cols[0], |ui| {
                                    let (rect, _) =
                                        ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                    ui.painter().rect_filled(
                                        rect,
                                        CornerRadius::same(4),
                                        if is_selected { theme::c().accent_soft } else { theme::c().input },
                                    );
                                    ui.painter().rect_stroke(
                                        rect,
                                        CornerRadius::same(4),
                                        Stroke::new(1.0, if is_selected { theme::c().accent } else { theme::c().border }),
                                        StrokeKind::Inside,
                                    );
                                    if is_selected {
                                        widgets::paint_icon(
                                            ui.painter(),
                                            rect.shrink(3.0),
                                            Icon::Check,
                                            theme::c().accent,
                                        );
                                    }
                                });
                                widgets::cell_text(ui, cols[1], computer.hostname.clone(), 9.6, theme::c().text);
                                widgets::cell_text(
                                    ui,
                                    cols[2],
                                    if computer.fqdn.is_empty() { "—".into() } else { computer.fqdn.clone() },
                                    9.0,
                                    theme::c().text_soft,
                                );
                                widgets::cell_text(
                                    ui,
                                    cols[3],
                                    if computer.ou.is_empty() { "—".into() } else { computer.ou.clone() },
                                    8.6,
                                    theme::c().muted,
                                );
                                widgets::cell_text(
                                    ui,
                                    cols[4],
                                    format!("{} {}", computer.os, computer.os_version).trim().to_string(),
                                    8.7,
                                    theme::c().text_soft,
                                );
                                widgets::cell_text(
                                    ui,
                                    cols[5],
                                    if computer.ring.is_empty() { "Unassigned".into() } else { computer.ring.clone() },
                                    8.6,
                                    theme::c().text_soft,
                                );
                                widgets::cell_text(
                                    ui,
                                    cols[6],
                                    if computer.last_logon.is_empty() { "—".into() } else { computer.last_logon.clone() },
                                    8.4,
                                    theme::c().dim,
                                );
                                widgets::cell(ui, cols[7], |ui| {
                                    let state = computer.agent_state();
                                    let (fg, bg) = match state {
                                        crate::model::AgentState::Online => (theme::c().accent, theme::c().accent_dark),
                                        crate::model::AgentState::Offline => (theme::c().amber, theme::c().amber_dark),
                                        crate::model::AgentState::PendingEnrollment => (theme::c().blue, theme::c().blue_dark),
                                        crate::model::AgentState::AdDisabled => (theme::c().muted, theme::c().panel_alt),
                                    };
                                    widgets::badge(ui, state.short(), fg, bg);
                                });
                                widgets::cell_text(
                                    ui,
                                    cols[8],
                                    computer.heartbeat_label().to_string(),
                                    8.4,
                                    theme::c().dim,
                                );
                            },
                        );
                        if resp.clicked() {
                            toggle = Some(index);
                        }
                    }
                });
        });
    if let Some(index) = toggle {
        let key = app.directory_computers[index].hostname.to_lowercase();
        if !app.selected_computers.insert(key.clone()) {
            app.selected_computers.remove(&key);
        }
    }
}

fn deployments_panel(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.label(theme::bold("Deployment jobs", 13.5, theme::c().text));
        ui.add_space(5.0);
        widgets::badge(ui, "ENROLLMENT PROGRESS", theme::c().accent, theme::c().accent_dark);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text(
                "A job is complete when every selected host has registered an agent.",
                8.6,
                theme::c().dim,
            ));
        });
    });
    if app.data.deployments.is_empty() {
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(theme::text(
                "No deployment jobs yet. Select discovered computers above, then generate a GPO, WinRM, SSH or Ansible plan.",
                9.2,
                theme::c().muted,
            ))
            .wrap(),
        );
        return;
    }
    ui.add_space(5.0);
    let min_table_w = 1080.0;
    let table_outer = ui.available_width();
    let mut open_job: Option<String> = None;
    let mut download_job: Option<String> = None;
    egui::ScrollArea::horizontal()
        .scroll_bar_visibility(if table_outer - 30.0 < min_table_w {
            egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded
        } else {
            egui::scroll_area::ScrollBarVisibility::AlwaysHidden
        })
        .id_salt("deployment-jobs-h")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let table_w = (table_outer - 30.0).max(min_table_w);
            ui.set_min_width(min_table_w);
            let row_w = table_w - 14.0;
            let cols = [
                row_w * 0.17,
                row_w * 0.10,
                row_w * 0.20,
                row_w * 0.09,
                row_w * 0.075,
                row_w * 0.085,
                row_w * 0.12,
                row_w * 0.08,
                row_w * 0.08,
            ];
            widgets::table_header(
                ui,
                &[
                    ("METHOD", cols[0]),
                    ("RING", cols[1]),
                    ("ENROLLMENT", cols[2]),
                    ("ENROLLED", cols[3]),
                    ("ONLINE", cols[4]),
                    ("PENDING", cols[5]),
                    ("STATUS", cols[6]),
                    ("CREATED", cols[7]),
                    ("", cols[8]),
                ],
            );
            egui::ScrollArea::vertical()
                .id_salt("deployment-jobs-v")
                .max_height(190.0)
                .auto_shrink([false, true])
                .show_rows(ui, 38.0, app.data.deployments.len(), |ui, range| {
                    for index in range {
                        let job = &app.data.deployments[index];
                        let selected = app
                            .deploy_plan_job
                            .as_ref()
                            .map(|plan| plan.id == job.id)
                            .unwrap_or(false);
                        let resp = widgets::row(ui, ("deployment", index), 38.0, selected, |ui| {
                            widgets::cell(ui, cols[0], |ui| {
                                ui.vertical(|ui| {
                                    ui.label(theme::bold(job.method.label(), 9.6, theme::c().text));
                                    widgets::ellipsis(ui, job.created_by.clone(), 8.0, theme::c().dim);
                                });
                            });
                            widgets::cell_text(ui, cols[1], job.ring.clone(), 9.0, theme::c().text_soft);
                            widgets::cell(ui, cols[2], |ui| {
                                ui.vertical(|ui| {
                                    ui.label(theme::text(
                                        format!("{}/{} · {}%", job.enrolled, job.target_count, job.progress),
                                        8.4,
                                        theme::c().text_soft,
                                    ));
                                    let width = (cols[2] - 14.0).max(40.0);
                                    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 6.0), Sense::hover());
                                    ui.painter().rect_filled(rect, CornerRadius::same(3), theme::c().border);
                                    let fill = Rect::from_min_size(
                                        rect.min,
                                        Vec2::new(rect.width() * (job.progress as f32 / 100.0), rect.height()),
                                    );
                                    ui.painter().rect_filled(
                                        fill,
                                        CornerRadius::same(3),
                                        if job.progress >= 100 { theme::c().accent } else { theme::c().blue },
                                    );
                                });
                            });
                            widgets::cell_text(ui, cols[3], job.enrolled.to_string(), 9.4, theme::c().accent);
                            widgets::cell_text(ui, cols[4], job.online.to_string(), 9.4, theme::c().blue);
                            widgets::cell_text(ui, cols[5], job.pending.to_string(), 9.4, theme::c().amber);
                            widgets::cell(ui, cols[6], |ui| {
                                let (fg, bg) = match job.state_key() {
                                    "complete" => (theme::c().accent, theme::c().accent_dark),
                                    "running" => (theme::c().blue, theme::c().blue_dark),
                                    "failed" => (theme::c().red, theme::c().red_dark),
                                    _ => (theme::c().amber, theme::c().amber_dark),
                                };
                                widgets::badge(ui, job.status_label(), fg, bg);
                            });
                            widgets::cell_text(ui, cols[7], job.created.clone(), 8.5, theme::c().dim);
                            widgets::cell(ui, cols[8], |ui| {
                                if widgets::button(ui, "Open", widgets::BtnKind::Ghost).clicked() {
                                    download_job = Some(job.id.clone());
                                }
                            });
                        });
                        if resp.clicked() {
                            open_job = Some(job.id.clone());
                        }
                    }
                });
        });
    if let Some(id) = open_job {
        app.deploy_plan_job = app.data.deployments.iter().find(|job| job.id == id).cloned();
    }
    if let Some(id) = download_job {
        app.deploy_plan_job = app.data.deployments.iter().find(|job| job.id == id).cloned();
    }
    ui.add_space(6.0);
    if let Some(job) = app.deploy_plan_job.clone() {
        widgets::section_rule(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label(theme::bold(
                format!("{} · {} · ring {}", job.method.label(), job.status_label(), job.ring),
                11.0,
                theme::c().text,
            ));
            widgets::badge(
                ui,
                &format!("{}/{} ENROLLED", job.enrolled, job.target_count),
                theme::c().accent,
                theme::c().accent_dark,
            );
            if widgets::button(ui, "Download archive", widgets::BtnKind::Secondary).clicked() {
                app.download_deployment_artifact(ui.ctx(), &job.id);
            }
            if job.status == "ready"
                && widgets::button(ui, "Mark dispatched", widgets::BtnKind::Ghost).clicked()
            {
                app.mark_deployment(ui.ctx(), &job.id, "dispatched");
            }
            if job.status != "cancelled" && job.status != "complete" {
                if widgets::button(ui, "Cancel", widgets::BtnKind::Ghost).clicked() {
                    app.mark_deployment(ui.ctx(), &job.id, "cancelled");
                }
            }
            ui.label(theme::text(
                format!("token {}", job.token_prefix),
                8.4,
                theme::c().dim,
            ));
        });
        if !job.artifact_name.is_empty() {
            ui.label(theme::text(
                format!("Artifact · {}", job.artifact_name),
                8.2,
                theme::c().dim,
            ));
        }
        if !job.targets.is_empty() {
            ui.add_space(3.0);
            egui::ScrollArea::vertical()
                .id_salt("deployment-targets")
                .max_height(130.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for target in &job.targets {
                        ui.horizontal(|ui| {
                            let (fg, bg) = match target.agent_state {
                                crate::model::AgentState::Online => (theme::c().accent, theme::c().accent_dark),
                                crate::model::AgentState::Offline => (theme::c().amber, theme::c().amber_dark),
                                crate::model::AgentState::PendingEnrollment => (theme::c().blue, theme::c().blue_dark),
                                crate::model::AgentState::AdDisabled => (theme::c().muted, theme::c().panel_alt),
                            };
                            widgets::ellipsis(ui, target.hostname.clone(), 9.0, theme::c().text_soft);
                            widgets::badge(ui, target.agent_state.short(), fg, bg);
                            widgets::ellipsis(ui, target.last_seen.clone(), 8.2, theme::c().dim);
                            if !target.ou.is_empty() {
                                widgets::ellipsis(ui, target.ou.clone(), 8.0, theme::c().faint);
                            }
                        });
                    }
                });
        }
    }
}

fn directory_source_colors(
    source: crate::app::DirectorySource,
) -> (eframe::egui::Color32, eframe::egui::Color32) {
    match source {
        crate::app::DirectorySource::Live => (theme::c().accent, theme::c().accent_dark),
        crate::app::DirectorySource::Demo => (theme::c().amber, theme::c().amber_dark),
        crate::app::DirectorySource::Failed => (theme::c().red, theme::c().red_dark),
        crate::app::DirectorySource::None => (theme::c().muted, theme::c().panel_alt),
    }
}

fn field_row(
    ui: &mut Ui,
    label: &str,
    value: &mut String,
    hint: &str,
    password: bool,
    label_w: f32,
) {
    let input_w = (ui.available_width() - label_w - 4.0).max(120.0);
    ui.horizontal(|ui| {
        field_inline(ui, label, value, hint, password, label_w, input_w);
    });
}

fn field_inline(
    ui: &mut Ui,
    label: &str,
    value: &mut String,
    hint: &str,
    password: bool,
    label_w: f32,
    input_w: f32,
) {
    let (label_rect, _) = ui.allocate_exact_size(Vec2::new(label_w, 22.0), Sense::hover());
    ui.painter().text(
        Pos2::new(label_rect.left(), label_rect.center().y),
        Align2::LEFT_CENTER,
        label,
        theme::bold_font(7.2),
        theme::c().dim,
    );
    ui.add_sized(
        [input_w.max(40.0), 23.0],
        egui::TextEdit::singleline(value)
            .password(password)
            .hint_text(theme::text(hint, 8.3, theme::c().dim))
            .font(theme::regular_font(9.3))
            .text_color(theme::c().text)
            .frame(
                egui::Frame::new()
                    .fill(theme::c().input)
                    .stroke(Stroke::new(1.0, theme::c().border))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(7, 3)),
            ),
    );
}

fn info_row(ui: &mut Ui, key: &str, value: &str) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 18.0), Sense::hover());
    let mut row = ui.new_child(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    row.spacing_mut().item_spacing.x = 0.0;
    let (label_rect, _) = row.allocate_exact_size(Vec2::new(92.0, 18.0), Sense::hover());
    let mut label = row.new_child(
        UiBuilder::new()
            .max_rect(label_rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    label.label(theme::text(key, 7.2, theme::c().dim));
    row.label(theme::text(value, 8.6, theme::c().text_soft));
}

fn toggle(ui: &mut Ui, value: &mut bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(34.0, 18.0), Sense::click());
    if resp.clicked() {
        *value = !*value;
    }
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(9),
        if *value { theme::c().accent_soft } else { theme::c().border },
    );
    let cx = if *value { rect.right() - 9.0 } else { rect.left() + 9.0 };
    ui.painter()
        .circle_filled(Pos2::new(cx, rect.center().y), 6.0, if *value { theme::c().accent } else { theme::c().muted });
    resp
}

fn tokens_table(app: &mut App, ui: &mut Ui) {
    ui.label(theme::text(
        "One use per token · hashed at rest · 24-hour lifetime",
        8.4,
        theme::c().dim,
    ));
    ui.add_space(4.0);
    if app.data.tokens.is_empty() {
        ui.add(
            egui::Label::new(theme::text(
                "No enrollment tokens yet. Press New token to issue a single-use token for a new agent.",
                9.0,
                theme::c().muted,
            ))
            .wrap(),
        );
        return;
    }
    let min_table_w = 760.0;
    
    let mut revoke: Option<usize> = None;
    let table_outer = ui.available_width();
    egui::ScrollArea::horizontal()
                        .scroll_bar_visibility(if table_outer - 30.0 < min_table_w { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded } else { egui::scroll_area::ScrollBarVisibility::AlwaysHidden })
.id_salt("tokens-h")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let w = (table_outer - 30.0).max(min_table_w);
            ui.set_min_width(min_table_w);
            let row_w = w - 14.0;
            let cols = [row_w * 0.30, row_w * 0.15, row_w * 0.13, row_w * 0.11, row_w * 0.13, row_w * 0.18];
            widgets::table_header(
                ui,
                &[
                    ("TOKEN", cols[0]),
                    ("CREATED", cols[1]),
                    ("EXPIRES", cols[2]),
                    ("USES", cols[3]),
                    ("STATE", cols[4]),
                    ("", cols[5]),
                ],
            );
            egui::ScrollArea::vertical()
                .id_salt("tokens-v")
                .max_height(260.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (i, token) in app.data.tokens.iter().enumerate() {
                        widgets::row(ui, ("token", i), 36.0, false, |ui| {
                            widgets::cell(ui, cols[0], |ui| {
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                                widgets::paint_icon(ui.painter(), r, Icon::Key, theme::c().muted);
                                ui.add_space(4.0);
                                widgets::ellipsis(ui, token.token.clone(), 9.3, theme::c().text);
                            });
                            widgets::cell_text(ui, cols[1], token.created.clone(), 8.8, theme::c().muted);
                            widgets::cell_text(ui, cols[2], token.expires.clone(), 8.8, theme::c().muted);
                            widgets::cell_text(ui, cols[3], token.uses.clone(), 8.8, theme::c().text_soft);
                            widgets::cell(ui, cols[4], |ui| {
                                let (fg, bg) = match token.state.as_str() {
                                    "Active" => (theme::c().accent, theme::c().accent_dark),
                                    "Used" => (theme::c().muted, theme::c().panel_alt),
                                    _ => (theme::c().red, theme::c().red_dark),
                                };
                                widgets::badge(ui, &token.state.to_uppercase(), fg, bg);
                            });
                            widgets::cell(ui, cols[5], |ui| {
                                if token.state == "Active" {
                                    let (r, resp) = ui.allocate_exact_size(Vec2::new(64.0, 24.0), Sense::click());
                                    ui.painter().rect_filled(
                                        r,
                                        CornerRadius::same(6),
                                        if resp.hovered() { theme::c().red_dark } else { theme::c().panel_alt },
                                    );
                                    ui.painter().text(
                                        r.center(),
                                        Align2::CENTER_CENTER,
                                        "Revoke",
                                        theme::bold_font(8.0),
                                        theme::c().red,
                                    );
                                    if resp.clicked() {
                                        revoke = Some(i);
                                    }
                                }
                            });
                        });
                    }
                });
        });
    if let Some(i) = revoke {
        app.revoke_token(ui.ctx(), i);
    }
    ui.add_space(4.0);
    ui.label(theme::text(
        "Agents present their certificate on every request. Revoke a token to block new enrollment; existing certificates rotate after 90 days.",
        8.2,
        theme::c().dim,
    ));
}
