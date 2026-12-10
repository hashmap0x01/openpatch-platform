use crate::app::App;
use crate::theme;
use crate::views::overview::truncate;
use crate::widgets::{self, Icon};
use eframe::egui::{self, Align, CornerRadius, Layout, Sense, Ui, UiBuilder, Vec2};

pub fn show(app: &mut App, ui: &mut Ui) {
    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("security-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let top_h = 272.0;
            if page_w >= 860.0 {
                let left_w = (page_w * 0.38).floor();
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    widgets::panel(ui, Vec2::new(left_w, top_h), |ui| {
                        ca_card(app, ui);
                    });
                    ui.add_space(12.0);
                    let right_w = ui.available_width();
                    widgets::panel(ui, Vec2::new(right_w, top_h), |ui| {
                        roles_card(app, ui);
                    });
                });
            } else {
                widgets::card(ui, |ui| ca_card(app, ui));
                ui.add_space(12.0);
                widgets::card(ui, |ui| roles_card(app, ui));
            }

            ui.add_space(12.0);
            let total_h = 520.0;
            let cert_h = 252.0;
            let ops_h = 256.0;
            if page_w >= 1000.0 {
                let left_w = (page_w * 0.63).floor();
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.vertical(|ui| {
                        widgets::panel(ui, Vec2::new(left_w, cert_h), |ui| {
                            cert_table(app, ui);
                        });
                        ui.add_space(12.0);
                        widgets::panel(ui, Vec2::new(left_w, ops_h), |ui| {
                            operators_card(app, ui);
                        });
                    });
                    ui.add_space(12.0);
                    let right_w = ui.available_width();
                    widgets::panel(ui, Vec2::new(right_w, total_h), |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("directory-security-scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                directory_card(app, ui);
                            });
                    });
                });
            } else {
                widgets::panel(ui, Vec2::new(page_w, cert_h), |ui| {
                    cert_table(app, ui);
                });
                ui.add_space(12.0);
                widgets::panel(ui, Vec2::new(page_w, ops_h), |ui| {
                    operators_card(app, ui);
                });
                ui.add_space(12.0);
                widgets::panel(ui, Vec2::new(page_w, 420.0), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("directory-security-scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            directory_card(app, ui);
                        });
                });
            }
        });
}

fn ca_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Lock, theme::c().accent);
        ui.add_space(1.0);
        ui.label(theme::bold("mTLS certificate authority", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "INTERNAL CA", theme::c().accent, theme::c().accent_dark);
        });
    });
    ui.add_space(4.0);
    ui.label(theme::text(
        "Per-agent client certificates · 90-day lifetime · automatic renewal at 14 days",
        8.9,
        theme::c().muted,
    ));
    ui.add_space(8.0);
    let ca = app.data.ca.clone();
    let cw = ((ui.available_width() - 12.0) / 2.0).floor();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        info_cell(ui, cw, "ROOT FINGERPRINT", &truncate(&ca.fingerprint, 26));
        ui.add_space(12.0);
        info_cell(ui, ui.available_width(), "ROOT VALID UNTIL", &ca.valid_until);
    });
    ui.add_space(5.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        info_cell(ui, cw, "ACTIVE CERTIFICATES", &ca.active.to_string());
        ui.add_space(12.0);
        info_cell(ui, ui.available_width(), "REVOKED / EXPIRED", &ca.revoked.to_string());
    });
    ui.add_space(5.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        info_cell(ui, cw, "SIGNING ALGORITHM", "ECDSA P-256 · SHA-256");
        ui.add_space(12.0);
        info_cell(ui, ui.available_width(), "REVOCATION LIST", "signed CRL · 5 min cache");
    });
    ui.add_space(7.0);
    ui.horizontal(|ui| {
        if widgets::button(ui, "Rotate all certificates", widgets::BtnKind::Primary).clicked() {
            app.add_audit("Queued fleet-wide certificate rotation", "247 nodes");
            app.notify(ui.ctx(), "Rotation queued · agents renew on next check-in");
        }
        if widgets::button(ui, "Download CRL", widgets::BtnKind::Secondary).clicked() {
            app.download_crl(ui.ctx());
        }
    });
    ui.add_space(6.0);
    ui.label(theme::text(
        "Bind passwords and directory secrets are sealed with AES-256-GCM under the server master key.",
        8.0,
        theme::c().dim,
    ));
}

fn roles_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::User, theme::c().blue);
        ui.add_space(1.0);
        ui.label(theme::bold("Role-based access control", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "ENFORCED", theme::c().accent, theme::c().accent_dark);
        });
    });
    ui.add_space(4.0);
    ui.label(theme::text(
        "Every API route names a permission; denials and sign-ins are written to the immutable audit trail.",
        8.9,
        theme::c().muted,
    ));
    ui.add_space(8.0);
    let roles = app.data.roles.clone();
    for role in &roles {
        ui.horizontal(|ui| {
            let color = match role.name.as_str() {
                "super_admin" => theme::c().purple,
                "patch_operator" => theme::c().blue,
                _ => theme::c().accent,
            };
            let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 3.0, color);
            ui.add_space(2.0);
            ui.vertical(|ui| {
                ui.label(theme::bold(&role.label, 9.6, theme::c().text));
                ui.add_space(-2.0);
                ui.label(theme::text(&role.description, 7.8, theme::c().dim));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::badge(ui, &format!("{} USERS", role.members), theme::c().muted, theme::c().panel_alt);
                ui.add_space(4.0);
                let shown = if role.permissions.iter().any(|p| p == "*") {
                    "all permissions".to_string()
                } else {
                    format!("{} permissions", role.permissions.len())
                };
                widgets::badge(ui, &shown, color, theme::c().panel_alt);
            });
        });
        ui.add_space(5.0);
    }
    ui.add_space(1.0);
    ui.horizontal(|ui| {
        if widgets::button(ui, "Manage operators", widgets::BtnKind::Secondary).clicked() {
            app.notify(ui.ctx(), "Operator management uses /api/v1/users");
        }
        if widgets::button(ui, "Review audit trail", widgets::BtnKind::Secondary).clicked() {
            app.tab = crate::app::Tab::Audit;
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text("sessions expire after 12 h", 8.0, theme::c().dim));
        });
    });
}

fn cert_table(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Shield, theme::c().purple);
        ui.add_space(1.0);
        ui.label(theme::bold("Issued agent certificates", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "AUTO-ROTATE", theme::c().purple, theme::c().purple_dark);
        });
    });
    ui.add_space(6.0);
    let mut revoke: Option<usize> = None;
    let min_table_w = 540.0;
    let table_outer = ui.available_width();
    egui::ScrollArea::horizontal()
                        .scroll_bar_visibility(if table_outer - 30.0 < min_table_w { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded } else { egui::scroll_area::ScrollBarVisibility::AlwaysHidden })
.id_salt("certs-h")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let w = (table_outer - 30.0).max(min_table_w);
            ui.set_min_width(min_table_w);
            let row_w = w - 14.0;
            let cols = [row_w * 0.20, row_w * 0.16, row_w * 0.20, row_w * 0.14, row_w * 0.13, row_w * 0.17];
            widgets::table_header(
                ui,
                &[
                    ("SERIAL", cols[0]),
                    ("NODE", cols[1]),
                    ("FINGERPRINT", cols[2]),
                    ("EXPIRES", cols[3]),
                    ("STATE", cols[4]),
                    ("", cols[5]),
                ],
            );
            let body_h = (ui.available_height() - 14.0).max(60.0);
            egui::ScrollArea::vertical()
                .id_salt("certs-v")
                .max_height(body_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (i, cert) in app.data.certificates.iter().enumerate() {
                        widgets::row(ui, ("cert", i), 34.0, false, |ui| {
                            widgets::cell_text(ui, cols[0], cert.serial.clone(), 8.6, theme::c().text_soft);
                            widgets::cell_text(ui, cols[1], cert.host.clone(), 8.8, theme::c().text);
                            widgets::cell_text(ui, cols[2], cert.fingerprint.clone(), 8.3, theme::c().muted);
                            widgets::cell_text(ui, cols[3], cert.expires.clone(), 8.4, theme::c().muted);
                            widgets::cell(ui, cols[4], |ui| {
                                let (fg, bg) = match cert.state.as_str() {
                                    "Active" => (theme::c().accent, theme::c().accent_dark),
                                    "Expiring" => (theme::c().amber, theme::c().amber_dark),
                                    _ => (theme::c().red, theme::c().red_dark),
                                };
                                widgets::badge(ui, &cert.state.to_uppercase(), fg, bg);
                            });
                            widgets::cell(ui, cols[5], |ui| {
                                if cert.state != "Revoked" {
                                    if widgets::button(ui, "Revoke", widgets::BtnKind::Danger).clicked() {
                                        revoke = Some(i);
                                    }
                                } else if !cert.reason.is_empty() {
                                    ui.label(theme::text(&cert.reason, 8.0, theme::c().dim));
                                }
                            });
                        });
                    }
                });
        });
    if let Some(i) = revoke {
        app.revoke_certificate(ui.ctx(), i);
    }
}

fn operators_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.label(theme::bold("Operators", 12.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "LOCAL + DIRECTORY", theme::c().blue, theme::c().blue_dark);
        });
    });
    ui.add_space(4.0);
    let w = ui.available_width() - 16.0;
    let cols = [w * 0.30, w * 0.30, w * 0.20, w * 0.20];
    widgets::table_header(
        ui,
        &[
            ("OPERATOR", cols[0]),
            ("EMAIL", cols[1]),
            ("ROLE", cols[2]),
            ("LAST SIGN-IN", cols[3]),
        ],
    );
    let operators = app.data.operators.clone();
    for (i, op) in operators.iter().enumerate() {
        widgets::row(ui, ("operator", i), 27.0, false, |ui| {
            widgets::cell_text(ui, cols[0], op.name.clone(), 8.6, theme::c().text);
            widgets::cell_text(ui, cols[1], op.email.clone(), 8.2, theme::c().muted);
            widgets::cell_text(ui, cols[2], op.role.clone(), 8.2, theme::c().text_soft);
            widgets::cell_text(ui, cols[3], op.last_login.clone(), 8.0, theme::c().dim);
        });
    }
}

fn directory_card(app: &mut App, ui: &mut Ui) {
    let directory = app.data.directory.clone();
    let enabled = app.ad_enabled;
    let mut requested: Option<bool> = None;
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Server, theme::c().purple);
        ui.add_space(1.0);
        ui.label(theme::bold("Active Directory / LDAP", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let mut next = enabled;
            if toggle(ui, &mut next).clicked() {
                requested = Some(next);
            }
            ui.add_space(3.0);
            widgets::badge(
                ui,
                if enabled { "ENABLED" } else { "DISABLED" },
                if enabled { theme::c().accent } else { theme::c().muted },
                if enabled { theme::c().accent_dark } else { theme::c().panel_alt },
            );
        });
    });
    ui.add_space(4.0);
    ui.label(theme::text(
        "Optional. When disabled the control plane never dials the directory.",
        8.9,
        theme::c().muted,
    ));
    ui.add_space(8.0);
    ui.spacing_mut().item_spacing.y = 3.0;
    info(ui, "LDAP HOST", &format!("{}:{}", directory.host, directory.port));
    info(
        ui,
        "TRANSPORT",
        if directory.use_tls { "LDAPS · CA pinned" } else { "plain LDAP" },
    );
    info(ui, "BASE DN", &directory.base_dn);
    info(
        ui,
        "BIND PASSWORD",
        if directory.password_set { "AES-256-GCM sealed" } else { "not set" },
    );
    info(ui, "SYNC INTERVAL", &format!("every {} min", directory.sync_minutes));
    info(ui, "LAST SYNC", &directory.last_sync);
    ui.add_space(7.0);
    ui.horizontal(|ui| {
        ui.label(theme::text("MAPPINGS", 7.2, theme::c().dim));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, &format!("{} rules", directory.mappings.len()), theme::c().purple, theme::c().purple_dark);
        });
    });
    ui.add_space(3.0);
    for (kind, matcher, ring, tag) in &directory.mappings {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
            ui.painter().circle_filled(
                r.center(),
                2.2,
                if kind == "group" { theme::c().blue } else { theme::c().purple },
            );
            ui.add_space(1.0);
            widgets::badge(
                ui,
                if kind == "group" { "GROUP" } else { "OU" },
                theme::c().muted,
                theme::c().panel_alt,
            );
            ui.add_space(2.0);
            ui.label(theme::text(matcher, 8.0, theme::c().text_soft));
            if !ring.is_empty() {
                ui.label(theme::text("→", 8.0, theme::c().dim));
                ui.label(theme::text(ring, 8.0, theme::c().muted));
            }
            if !tag.is_empty() {
                widgets::badge(ui, tag, theme::c().accent, theme::c().accent_dark);
            }
        });
        ui.add_space(2.0);
    }
    ui.add_space(5.0);
    if !directory.last_error.is_empty() {
        ui.label(theme::text(&directory.last_error, 8.0, theme::c().red));
        ui.add_space(4.0);
    }
    ui.horizontal(|ui| {
        if widgets::button(ui, "Test connection", widgets::BtnKind::Secondary).clicked() {
            app.test_directory(ui.ctx());
        }
        if widgets::button(ui, "Sync now", widgets::BtnKind::Primary).clicked() {
            app.sync_directory(ui.ctx());
        }
    });
    ui.add_space(6.0);
    ui.label(theme::text(
        "Group → role mappings decide access; a directory user with no mapped group is refused.",
        8.0,
        theme::c().dim,
    ));
    if let Some(enabled) = requested {
        app.set_directory_enabled(ui.ctx(), enabled);
    }
}

fn info(ui: &mut Ui, key: &str, value: &str) {
    ui.vertical(|ui| {
        ui.label(theme::text(key, 7.2, theme::c().dim));
        ui.add_space(-1.0);
        ui.label(theme::text(value, 8.4, theme::c().text_soft));
    });
}

fn info_cell(ui: &mut Ui, width: f32, key: &str, value: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 27.0), Sense::hover());
    let mut cell = ui.new_child(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::Min)),
    );
    cell.spacing_mut().item_spacing.y = 0.0;
    cell.label(theme::text(key, 7.2, theme::c().dim));
    cell.label(theme::text(value, 8.6, theme::c().text_soft));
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
    ui.painter().circle_filled(
        egui::Pos2::new(cx, rect.center().y),
        6.0,
        if *value { theme::c().accent } else { theme::c().muted },
    );
    resp
}
