use crate::app::{App, Modal};
use crate::model::{Severity, VulnStatus};
use crate::theme;
use crate::views::overview::{severity_bg, severity_color};
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, ScrollArea, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let open = app
        .data
        .vulns
        .iter()
        .filter(|v| v.status == VulnStatus::Open)
        .count();
    let affected: u32 = app
        .data
        .vulns
        .iter()
        .filter(|v| v.status == VulnStatus::Open)
        .map(|v| v.nodes)
        .sum();
    let kev = app.data.vulns.iter().filter(|v| v.kev && v.status == VulnStatus::Open).count();
    let mean_epss = app
        .data
        .vulns
        .iter()
        .filter(|v| v.status == VulnStatus::Open)
        .map(|v| v.epss)
        .sum::<f32>()
        / open.max(1) as f32;

    let gap = 12.0;
    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("vulns-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
    let per_row: usize = if page_w >= 1120.0 { 4 } else { 2 };
    let w = ((page_w - gap * (per_row.saturating_sub(1)) as f32) / per_row as f32).floor();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        metric(ui, w, "Open CVEs", &open.to_string(), "matched to installed CPEs", theme::c().red, Icon::Shield);
        ui.add_space(gap);
        metric(ui, w, "Affected endpoints", &affected.to_string(), "across 3 operating systems", theme::c().amber, Icon::Monitor);
        if per_row == 2 {
            return;
        }
        ui.add_space(gap);
        metric(ui, w, "CISA KEV", &kev.to_string(), "known exploited in the wild", theme::c().red, Icon::Warning);
        ui.add_space(gap);
        metric(ui, w, "Mean EPSS", &format!("{:.0}%", mean_epss * 100.0), "30-day exploit likelihood", theme::c().purple, Icon::Spark);
    });
    if per_row == 2 {
        ui.add_space(gap);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            metric(ui, w, "CISA KEV", &kev.to_string(), "known exploited in the wild", theme::c().red, Icon::Warning);
            ui.add_space(gap);
            metric(ui, w, "Mean EPSS", &format!("{:.0}%", mean_epss * 100.0), "30-day exploit likelihood", theme::c().purple, Icon::Spark);
        });
    }
    ui.add_space(14.0);

    // filters
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.spacing_mut().item_spacing.y = 5.0;
        for scope in ["All", "Open", "KEV", "Accepted risk", "Remediated"] {
            if scope_chip(ui, scope, app.vuln_scope == scope).clicked() {
                app.vuln_scope = scope.to_string();
            }
        }
        if page_w >= 1120.0 {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, "Prioritize with AI", widgets::BtnKind::Secondary).clicked() {
                    if app.ai_brief {
                        app.notify(ui.ctx(), "AI brief is already up to date");
                    } else {
                        app.modal = Modal::AiBrief;
                    }
                }
                ui.add_space(4.0);
                widgets::search_field(ui, &mut app.vuln_search, "Search CVE, package or platform", 250.0);
            });
        }
    });
    if page_w < 1120.0 {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            let search_w = (page_w - 190.0).clamp(160.0, 520.0);
            widgets::search_field(ui, &mut app.vuln_search, "Search CVE, package or platform", search_w);
            if widgets::button(ui, "Prioritize with AI", widgets::BtnKind::Secondary).clicked() {
                app.modal = Modal::AiBrief;
            }
        });
    }
    ui.add_space(8.0);

    let q = app.vuln_search.to_lowercase();
    let rows: Vec<usize> = app
        .data
        .vulns
        .iter()
        .enumerate()
        .filter(|(_, v)| {
            let scope_ok = match app.vuln_scope.as_str() {
                "Open" => v.status == VulnStatus::Open,
                "KEV" => v.kev,
                "Accepted risk" => v.status == VulnStatus::AcceptedRisk,
                "Remediated" => v.status == VulnStatus::Remediated,
                _ => true,
            };
            scope_ok
                && (q.is_empty()
                    || v.cve.to_lowercase().contains(&q)
                    || v.title.to_lowercase().contains(&q)
                    || v.affected.to_lowercase().contains(&q))
        })
        .map(|(i, _)| i)
        .collect();

    ui.horizontal(|ui| {
        ui.label(theme::text(
            format!(
                "Showing {} of {} findings · {} with a known fix",
                rows.len(),
                app.data.vulns.len(),
                app.data.vulns.iter().filter(|v| !v.fixed.is_empty()).count()
            ),
            8.8,
            theme::c().dim,
        ));
    });
    ui.add_space(2.0);
    let table_h: f32 = 420.0;
    let w_avail = page_w;
    let min_table_w: f32 = 940.0;
    
    let mut action: Option<(usize, bool)> = None;
    widgets::panel(ui, Vec2::new(w_avail, table_h), |ui| {
        let table_outer = ui.available_width();
        ScrollArea::horizontal()
                                    .scroll_bar_visibility(if table_outer - 30.0 < min_table_w { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded } else { egui::scroll_area::ScrollBarVisibility::AlwaysHidden })
.id_salt("vulns-h")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let table_w = (table_outer - 30.0).max(min_table_w);
                ui.set_min_width(min_table_w);
                let fixed = 100.0 + 78.0 + 54.0 + 54.0 + 46.0 + 132.0 + 86.0 + 70.0;
                let row_w = table_w - 14.0;
                let title_w = (row_w - fixed).max(200.0);
                let cols = [
                    100.0,
                    title_w,
                    78.0,
                    54.0,
                    54.0,
                    46.0,
                    132.0,
                    86.0,
                    70.0,
                ];
                widgets::table_header(
                    ui,
                    &[
                        ("CVE", cols[0]),
                        ("DESCRIPTION", cols[1]),
                        ("SEVERITY", cols[2]),
                        ("CVSS", cols[3]),
                        ("EPSS", cols[4]),
                        ("KEV", cols[5]),
                        ("AFFECTED", cols[6]),
                        ("STATUS", cols[7]),
                        ("", cols[8]),
                    ],
                );
                ScrollArea::vertical()
                    .id_salt("vulns-v")
                    .auto_shrink([false, true])
                    .max_height((ui.available_height() - 14.0).max(60.0))
                    .show_rows(ui, 38.0, rows.len(), |ui, range| {
                        if rows.is_empty() {
                            widgets::empty_state(ui, "No vulnerabilities match this filter");
                        }
                        for row_index in range {
                            let vi = rows[row_index];
                            let v = &app.data.vulns[vi];
                            let resp = widgets::row(ui, ("vuln", vi), 38.0, false, |ui| {
                                widgets::cell(ui, cols[0], |ui| {
                                    widgets::ellipsis(ui, v.cve.clone(), 10.2, theme::c().text);
                                });
                                widgets::cell_text(ui, cols[1], v.title.clone(), 9.8, theme::c().text_soft);
                                widgets::cell(ui, cols[2], |ui| {
                                    widgets::badge(ui, v.severity.label(), severity_color(v.severity), severity_bg(v.severity));
                                });
                                widgets::cell(ui, cols[3], |ui| {
                                    ui.label(theme::bold(format!("{:.1}", v.cvss), 9.8, severity_color(v.severity)));
                                });
                                widgets::cell(ui, cols[4], |ui| {
                                    ui.label(theme::text(format!("{:.2}", v.epss), 9.6, theme::c().amber));
                                });
                                widgets::cell(ui, cols[5], |ui| {
                                    if v.kev {
                                        widgets::badge(ui, "KEV", theme::c().red, theme::c().red_dark);
                                    } else {
                                        ui.label(theme::text("—", 9.0, theme::c().faint));
                                    }
                                });
                                widgets::cell_text(ui, cols[6], v.affected.clone(), 9.2, theme::c().muted);
                                widgets::cell(ui, cols[7], |ui| {
                                    let (fg, bg) = match v.status {
                                        VulnStatus::Open => (theme::c().red, theme::c().red_dark),
                                        VulnStatus::Remediated => (theme::c().accent, theme::c().accent_dark),
                                        VulnStatus::AcceptedRisk => (theme::c().amber, theme::c().amber_dark),
                                    };
                                    widgets::badge(ui, v.status.label(), fg, bg);
                                });
                                widgets::cell(ui, cols[8], |ui| {
                                    let (label, color) = if v.status == VulnStatus::Open {
                                        ("Accept", theme::c().muted)
                                    } else if v.status == VulnStatus::AcceptedRisk {
                                        ("Reopen", theme::c().amber)
                                    } else {
                                        ("Closed", theme::c().dim)
                                    };
                                    let (r, rr) = ui.allocate_exact_size(Vec2::new(66.0, 24.0), Sense::click());
                                    ui.painter().rect_filled(
                                        r,
                                        CornerRadius::same(6),
                                        if rr.hovered() { theme::c().hover } else { theme::c().panel_alt },
                                    );
                                    ui.painter().text(
                                        r.center(),
                                        Align2::CENTER_CENTER,
                                        label,
                                        theme::bold_font(8.0),
                                        color,
                                    );
                                    if rr.clicked() && v.status != VulnStatus::Remediated {
                                        action = Some((vi, v.status == VulnStatus::Open));
                                    }
                                });
                            });
                            if resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                        }
                    });
            });
    });

    if let Some((vi, accept)) = action {
        let v = &mut app.data.vulns[vi];
        if accept {
            v.status = VulnStatus::AcceptedRisk;
            v.nodes = 0;
        } else {
            v.status = VulnStatus::Open;
            v.nodes = 6;
        }
        let cve = v.cve.clone();
        app.add_audit(
            if accept { "Accepted vulnerability risk" } else { "Reopened vulnerability" },
            &cve,
        );
        app.notify(
            ui.ctx(),
            if accept {
                format!("{cve} accepted as risk")
            } else {
                format!("{cve} reopened")
            },
        );
    }

    ui.add_space(12.0);
    let bottom_h = 268.0;
    let left_w = (page_w * 0.56).floor();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        widgets::panel(ui, Vec2::new(left_w, bottom_h), |ui| {
            exposure_breakdown(app, ui);
        });
        ui.add_space(12.0);
        let right_w = ui.available_width();
        widgets::panel(ui, Vec2::new(right_w, bottom_h), |ui| {
            ai_panel(app, ui);
        });
    });
        });
}

fn metric(ui: &mut Ui, width: f32, label: &str, value: &str, note: &str, color: Color32, icon: Icon) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 82.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(10), theme::c().panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, theme::c().border_soft),
        StrokeKind::Inside,
    );
    let (ir, _) = ui.allocate_exact_size(Vec2::ZERO, Sense::hover());
    let _ = ir;
    let icon_rect = Rect::from_min_size(Pos2::new(rect.left() + 14.0, rect.top() + 15.0), Vec2::splat(19.0));
    ui.painter().rect_filled(
        icon_rect,
        CornerRadius::same(5),
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26),
    );
    widgets::paint_icon(ui.painter(), icon_rect.shrink(3.5), icon, color);
    ui.painter().text(
        Pos2::new(rect.left() + 41.0, rect.top() + 24.0),
        Align2::LEFT_CENTER,
        label,
        theme::regular_font(9.4),
        theme::c().muted,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 14.0, rect.top() + 53.0),
        Align2::LEFT_CENTER,
        value,
        theme::bold_font(21.0),
        theme::c().text,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 14.0, rect.top() + 70.0),
        Align2::LEFT_CENTER,
        note,
        theme::regular_font(8.2),
        theme::c().dim,
    );
}

fn scope_chip(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let width = 20.0 + label.len() as f32 * 5.6;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::click());
    let fill = if selected { theme::c().accent_dark } else if resp.hovered() { theme::c().hover } else { theme::c().panel };
    ui.painter().rect_filled(rect, CornerRadius::same(7), fill);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(7),
        Stroke::new(1.0, if selected { theme::c().accent_soft } else { theme::c().border }),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::bold_font(9.0),
        if selected { theme::c().accent } else { theme::c().muted },
    );
    resp
}

fn exposure_breakdown(app: &App, ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Exposure by platform", 13.5, theme::c().text));
            ui.label(theme::text("Open CVEs joined with the installed SBOM", 9.8, theme::c().muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "LIVE FEED", theme::c().accent, theme::c().accent_dark);
        });
    });
    ui.add_space(9.0);
    let items = [
        ("Windows", 118u32, 0.58f32, theme::c().blue, "42 endpoints · 2 KEV"),
        ("Linux", 61, 0.31, theme::c().accent, "24 endpoints · 1 KEV"),
        ("macOS", 22, 0.11, theme::c().purple, "11 endpoints · 0 KEV"),
    ];
    for (label, count, pct, color, note) in items {
        ui.horizontal(|ui| {
            ui.label(theme::text(label, 10.0, theme::c().text_soft));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(theme::text(format!("{count} findings"), 9.4, theme::c().muted));
            });
        });
        widgets::progress(ui, pct, color, 5.0, theme::c().border);
        ui.add_space(2.0);
        ui.label(theme::text(note, 8.6, theme::c().dim));
        ui.add_space(4.0);
    }
    ui.add_space(2.0);
    let (rule, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rule, CornerRadius::ZERO, theme::c().border_soft);
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        widgets::key_value(ui, "OLDEST OPEN EXPOSURE", "14 days · CVE-2026-21445", theme::c().text_soft);
        ui.add_space(26.0);
        widgets::key_value(ui, "REMEDIATED · 30 DAYS", "312 findings", theme::c().accent);
        ui.add_space(26.0);
        widgets::key_value(ui, "ACCEPTED RISK", "3 endpoints", theme::c().amber);
    });
    let _ = app;
}

fn ai_panel(app: &mut App, ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(17.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Spark, theme::c().accent);
        ui.label(theme::bold("AI prioritization", 13.5, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "OLLAMA · LOCAL", theme::c().purple, theme::c().purple_dark);
        });
    });
    ui.add_space(7.0);
    if !app.ai_brief {
        ui.label(theme::text(
            "Rank the fleet by exploit likelihood, business ring and patch readiness — without sending data to a cloud model.",
            9.6,
            theme::c().text_soft,
        ));
        ui.add_space(8.0);
        for line in [
            "CISA KEV and EPSS weighted together",
            "Checks whether the fix is already cached",
            "Explains failed installs from stderr",
        ] {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 2.4, theme::c().accent);
                ui.add_space(4.0);
                ui.label(theme::text(line, 9.0, theme::c().muted));
            });
        }
        ui.add_space(8.0);
        if widgets::button(ui, "Generate fleet brief", widgets::BtnKind::Primary).clicked() {
            app.modal = Modal::AiBrief;
        }
    } else {
        if app.ai_busy {
            ui.label(theme::text(
                "Generating on the local model… patch and cache controls stay usable.",
                9.2,
                theme::c().text_soft,
            ));
        } else {
            ui.label(theme::text(app.ai_text(), 9.2, theme::c().text_soft));
        }
        if let Some(error) = &app.ai_error {
            ui.add_space(6.0);
            ui.label(theme::text(
                format!("Local model unavailable · {error}"),
                8.6,
                theme::c().amber,
            ));
        }
        ui.add_space(7.0);
        if widgets::button(ui, "Review recommendation", widgets::BtnKind::Secondary).clicked() {
            app.tab = crate::app::Tab::Rings;
        }
    }
    let _ = Severity::Critical;
}
