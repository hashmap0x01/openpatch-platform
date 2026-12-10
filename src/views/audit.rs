use crate::app::App;
use crate::theme;
use crate::views::overview::truncate;
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("audit-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let top_h = 390.0;
            if page_w >= 900.0 {
                let left_w = (page_w * 0.64).floor();
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    widgets::panel(ui, Vec2::new(left_w, top_h), |ui| {
                        audit_table(app, ui);
                    });
                    ui.add_space(12.0);
                    let right_w = ui.available_width();
                    widgets::panel(ui, Vec2::new(right_w, top_h), |ui| {
                        compliance_card(app, ui);
                    });
                });
            } else {
                widgets::panel(ui, Vec2::new(page_w, top_h), |ui| {
                    audit_table(app, ui);
                });
                ui.add_space(12.0);
                widgets::panel(ui, Vec2::new(page_w, 320.0), |ui| {
                    compliance_card(app, ui);
                });
            }

            ui.add_space(12.0);
            widgets::panel(ui, Vec2::new(page_w, 322.0), |ui| {
                reports_card(app, ui);
            });
        });
}

fn audit_table(app: &mut App, ui: &mut Ui) {
    let narrow = ui.available_width() < 720.0;
    if narrow {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(theme::bold("Audit trail", 13.5, theme::c().text)).truncate());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, "Export", widgets::BtnKind::Secondary).clicked() {
                    app.export_report(ui.ctx(), "audit");
                }
            });
        });
        ui.add(
            egui::Label::new(theme::text(
                "Append-only WORM log · actor, IP and target on every action",
                8.8,
                theme::c().muted,
            ))
            .truncate(),
        );
        ui.add_space(4.0);
        widgets::search_field(ui, &mut app.audit_search, "Search audit…", ui.available_width().min(320.0));
    } else {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(theme::bold("Audit trail", 13.5, theme::c().text));
                ui.add(
                    egui::Label::new(theme::text(
                        "Append-only WORM log · every action is recorded with actor, IP and target",
                        9.2,
                        theme::c().muted,
                    ))
                    .truncate(),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, "Export CSV", widgets::BtnKind::Secondary).clicked() {
                    app.export_report(ui.ctx(), "audit");
                }
                ui.add_space(4.0);
                widgets::search_field(ui, &mut app.audit_search, "Search audit…", 180.0);
            });
        });
    }
    ui.add_space(6.0);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        for actor in ["All", "user", "system", "llm"] {
            if scope_chip(ui, actor, app.audit_actor == actor).clicked() {
                app.audit_actor = actor.to_string();
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text(
                format!("{} records", app.data.audit.len()),
                8.4,
                theme::c().dim,
            ));
        });
    });
    let q = app.audit_search.to_lowercase();
    let rows: Vec<usize> = app
        .data
        .audit
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            let actor_ok = app.audit_actor == "All" || entry.actor_type == app.audit_actor;
            if !actor_ok {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            let hay = format!(
                "{} {} {} {} {} {}",
                entry.time, entry.actor, entry.actor_type, entry.action, entry.target, entry.ip
            )
            .to_lowercase();
            hay.contains(&q)
        })
        .map(|(i, _)| i)
        .collect();
    ui.horizontal(|ui| {
        ui.label(theme::text(
            format!("Showing {} of {} records", rows.len(), app.data.audit.len()),
            8.6,
            theme::c().dim,
        ));
    });
    ui.add_space(2.0);
    let min_table_w = 600.0;
    let table_outer = ui.available_width();
    egui::ScrollArea::horizontal()
                        .scroll_bar_visibility(if table_outer - 30.0 < min_table_w { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded } else { egui::scroll_area::ScrollBarVisibility::AlwaysHidden })
.id_salt("audit-h")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let w = (table_outer - 30.0).max(min_table_w);
            ui.set_min_width(min_table_w);
            let row_w = w - 14.0;
            let cols = [row_w * 0.12, row_w * 0.15, row_w * 0.12, row_w * 0.30, row_w * 0.19, row_w * 0.12];
            widgets::table_header(
                ui,
                &[
                    ("TIME", cols[0]),
                    ("ACTOR", cols[1]),
                    ("TYPE", cols[2]),
                    ("ACTION", cols[3]),
                    ("TARGET", cols[4]),
                    ("IP", cols[5]),
                ],
            );
            let body_h = 110.0;
            egui::ScrollArea::vertical()
                .id_salt("audit-v")
                .auto_shrink([false, true])
                .max_height(body_h)
                .show_rows(ui, 34.0, rows.len(), |ui, range| {
                    if rows.is_empty() {
                        widgets::empty_state(ui, "No audit entries match this filter");
                    }
                    for row_index in range {
                        let i = rows[row_index];
                        let entry = &app.data.audit[i];
                        widgets::row(ui, ("audit", i), 34.0, false, |ui| {
                            widgets::cell_text(ui, cols[0], entry.time.clone(), 9.0, theme::c().muted);
                            widgets::cell_text(ui, cols[1], entry.actor.clone(), 9.2, theme::c().text);
                            widgets::cell(ui, cols[2], |ui| {
                                let (fg, bg) = actor_badge(&entry.actor_type);
                                widgets::badge(ui, &entry.actor_type.to_uppercase(), fg, bg);
                            });
                            widgets::cell_text(ui, cols[3], entry.action.clone(), 9.0, theme::c().text_soft);
                            widgets::cell_text(ui, cols[4], entry.target.clone(), 8.8, theme::c().muted);
                            widgets::cell_text(ui, cols[5], entry.ip.clone(), 8.6, theme::c().dim);
                        });
                    }
                });
        });
}

fn scope_chip(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let width = 18.0 + label.len() as f32 * 5.6;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 24.0), Sense::click());
    let fill = if selected {
        theme::c().panel_alt
    } else if resp.hovered() {
        theme::c().hover
    } else {
        theme::c().panel
    };
    ui.painter().rect_filled(rect, CornerRadius::same(6), fill);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, if selected { theme::c().accent_soft } else { theme::c().border }),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::bold_font(8.4),
        if selected { theme::c().accent } else { theme::c().muted },
    );
    resp
}

fn actor_badge(kind: &str) -> (Color32, Color32) {
    match kind {
        "user" => (theme::c().blue, theme::c().blue_dark),
        "system" => (theme::c().muted, theme::c().panel_alt),
        "llm" => (theme::c().purple, theme::c().purple_dark),
        _ => (theme::c().accent, theme::c().accent_dark),
    }
}

fn compliance_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Compliance posture", 13.5, theme::c().text));
            ui.label(theme::text(
                "Aggregated from endpoint CIS-style checks",
                9.2,
                theme::c().muted,
            ));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (label, fg, bg) = app.data_badge();
            widgets::badge(ui, label, fg, bg);
        });
    });
    ui.add_space(10.0);

    let cats = compliance_categories(app);
    for (name, pass, total) in &cats {
        let pct = if *total == 0 { 0.0 } else { *pass as f32 / *total as f32 };
        ui.horizontal(|ui| {
            ui.label(theme::text(name.clone(), 9.2, theme::c().text_soft));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(theme::bold(
                    format!("{}/{}  {:.0}%", pass, total, pct * 100.0),
                    8.8,
                    if pct >= 0.85 { theme::c().accent } else if pct >= 0.7 { theme::c().amber } else { theme::c().red },
                ));
            });
        });
        ui.add_space(3.0);
        let color = if pct >= 0.85 { theme::c().accent } else if pct >= 0.7 { theme::c().amber } else { theme::c().red };
        widgets::progress(ui, pct, color, 7.0, theme::c().border);
        ui.add_space(8.0);
    }

    ui.add_space(2.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, theme::c().border_soft);
    ui.add_space(8.0);
    let total_checks: usize = app.data.nodes.iter().map(|n| n.checks.len()).sum();
    let total_pass: usize = app.data.nodes.iter().map(|n| n.checks.iter().filter(|c| c.pass).count()).sum();
    if total_checks == 0 {
        ui.label(theme::text(
            "No hardened-endpoint results yet. The API supplies enrollment and inventory; CIS checks are collected by the agent phase.",
            8.8,
            theme::c().muted,
        ));
        ui.add_space(6.0);
    }
    let overall = if total_checks == 0 { 0.0 } else { total_pass as f32 / total_checks as f32 };
    ui.horizontal(|ui| {
        ui.label(theme::bold("Overall compliance", 10.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::bold(format!("{:.0}%", overall * 100.0), 18.0, theme::c().accent));
        });
    });
    ui.add_space(4.0);
    ui.label(theme::text(
        format!("{total_pass} of {total_checks} checks passing across {} endpoints", app.data.nodes.len()),
        8.6,
        theme::c().dim,
    ));
}

fn compliance_categories(app: &App) -> Vec<(String, usize, usize)> {
    let mut cats: Vec<(String, usize, usize)> = Vec::new();
    for node in &app.data.nodes {
        for check in &node.checks {
            if let Some(entry) = cats.iter_mut().find(|c| c.0 == check.category) {
                entry.2 += 1;
                if check.pass {
                    entry.1 += 1;
                }
            } else {
                cats.push((check.category.clone(), if check.pass { 1 } else { 0 }, 1));
            }
        }
    }
    cats.sort_by(|a, b| a.0.cmp(&b.0));
    cats
}

fn reports_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Reports & exports", 13.5, theme::c().text));
            ui.label(theme::text(
                "Generate compliance, vulnerability and patch reports for stakeholders",
                9.2,
                theme::c().muted,
            ));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "WORM STORAGE", theme::c().blue, theme::c().blue_dark);
        });
    });
    ui.add_space(10.0);

    let reports = [
        ("Fleet Compliance Snapshot", "Node status, reboots and open exposure", "CSV", "nodes", Icon::Shield),
        ("Vulnerability Exposure Report", "Open CVEs ranked by CVSS, EPSS and KEV", "CSV", "vulnerabilities", Icon::Shield),
        ("Patch Deployment History", "Rollout outcomes, failures and rollbacks by ring", "CSV", "patches", Icon::Layers),
        ("Endpoint Inventory Snapshot", "Full hardware, OS, agent and patch state", "CSV", "nodes", Icon::Monitor),
    ];

    let card_w = ((ui.available_width() - 12.0 * 3.0) / 4.0).floor();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (i, (title, desc, formats, kind, icon)) in reports.iter().enumerate() {
            if i > 0 {
                ui.add_space(12.0);
            }
            let (rect, _) = ui.allocate_exact_size(Vec2::new(card_w, 118.0), Sense::hover());
            ui.painter().rect_filled(rect, CornerRadius::same(10), theme::c().panel_alt);
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(10),
                Stroke::new(1.0, theme::c().border_soft),
                StrokeKind::Inside,
            );
            let mut inner = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(rect.shrink(12.0))
                    .layout(Layout::top_down(Align::Min)),
            );
            inner.set_clip_rect(rect.intersect(ui.clip_rect()));
            inner.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                ui.painter().rect_filled(
                    ir,
                    CornerRadius::same(5),
                    Color32::from_rgba_unmultiplied(theme::c().accent.r(), theme::c().accent.g(), theme::c().accent.b(), 26),
                );
                widgets::paint_icon(ui.painter(), ir.shrink(3.5), *icon, theme::c().accent);
                ui.add_space(4.0);
                ui.label(theme::bold(truncate(title, 24), 10.0, theme::c().text));
            });
            inner.add_space(4.0);
            inner.label(theme::text(truncate(desc, 52), 8.4, theme::c().muted));
            inner.add_space(2.0);
            inner.label(theme::text(*formats, 7.8, theme::c().dim));
            inner.add_space(6.0);
            let btn_w = rect.width() - 24.0;
            inner.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if small_btn(ui, "Download CSV", btn_w, theme::c().blue).clicked() {
                    app.export_report(ui.ctx(), kind);
                }
            });
        }
    });

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(theme::text("Recent reports", 9.5, theme::c().text_soft));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text("Stored in WORM bucket · 90-day retention", 8.2, theme::c().dim));
        });
    });
    ui.add_space(4.0);
    let recent = [
        ("CIS Compliance Summary — 2026-12-01.pdf", "Yesterday 23:00", "a.mercer"),
        ("Vulnerability Exposure — 2026-12-02.csv", "Today 05:58", "system"),
        ("Endpoint Inventory Snapshot — 2026-12-01.csv", "Yesterday 18:30", "j.okafor"),
    ];
    for (name, when, actor) in recent {
        let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::hover());
        ui.painter().line_segment(
            [Pos2::new(r.left(), r.bottom()), Pos2::new(r.right(), r.bottom())],
            Stroke::new(1.0, theme::c().border_soft),
        );
        let icon_r = Rect::from_min_size(Pos2::new(r.left() + 2.0, r.top() + 4.0), Vec2::splat(14.0));
        widgets::paint_icon(ui.painter(), icon_r, Icon::Clipboard, theme::c().muted);
        ui.painter().text(
            Pos2::new(r.left() + 22.0, r.center().y),
            Align2::LEFT_CENTER,
            name,
            theme::regular_font(9.0),
            theme::c().text_soft,
        );
        ui.painter().text(
            Pos2::new(r.right() - 140.0, r.center().y),
            Align2::LEFT_CENTER,
            when,
            theme::regular_font(8.6),
            theme::c().dim,
        );
        ui.painter().text(
            Pos2::new(r.right() - 4.0, r.center().y),
            Align2::RIGHT_CENTER,
            actor,
            theme::regular_font(8.6),
            theme::c().muted,
        );
    }
}

fn small_btn(ui: &mut Ui, label: &str, width: f32, color: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 24.0), Sense::click());
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(6),
        if resp.hovered() { theme::c().hover } else { theme::c().panel },
    );
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, theme::c().border),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::bold_font(8.0),
        if resp.hovered() { theme::c().text } else { color },
    );
    resp
}
