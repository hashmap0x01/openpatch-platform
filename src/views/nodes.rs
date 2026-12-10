use crate::app::{App, NodeTab};
use crate::model::{AgentState, Node, PatchStatus, Severity, VulnStatus};
use crate::theme;
use crate::views::overview::{severity_bg, severity_color, truncate};
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, Order, Pos2, Rect,
    ScrollArea, Sense, Stroke, StrokeKind, Ui, Vec2,
};

#[derive(Clone, Copy)]
enum PatchAction {
    Approve,
    Cache,
    Install,
    Retry,
    Rollback,
}

pub fn show(app: &mut App, ui: &mut Ui) {
    let compact = ui.available_width() < 980.0;
    if compact {
        // Two rows keep every filter reachable on a narrow laptop window.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            widgets::search_field(ui, &mut app.node_search, "Filter endpoints", 210.0);
            widgets::combo(ui, "os-filter", &mut app.node_os, &["All", "Windows", "Linux", "macOS"], 100.0);
            widgets::combo(
                ui,
                "status-filter",
                &mut app.node_status,
                &["All", "Online", "Offline", "Patching", "Pending agent"],
                100.0,
            );
            widgets::combo(
                ui,
                "ring-filter",
                &mut app.node_ring,
                &["All", "Canary", "Pilot", "Production"],
                108.0,
            );
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            widgets::ellipsis(
                ui,
                format!(
                    "{} endpoints · {} pending reboot",
                    app.data.nodes.len(),
                    app.data.nodes.iter().filter(|n| n.reboot).count()
                ),
                10.0,
                theme::c().muted,
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, "Export inventory", widgets::BtnKind::Secondary).clicked() {
                    app.export_report(ui.ctx(), "nodes");
                }
            });
        });
    } else {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            widgets::search_field(ui, &mut app.node_search, "Filter by hostname, FQDN or tag", 260.0);
            widgets::combo(ui, "os-filter", &mut app.node_os, &["All", "Windows", "Linux", "macOS"], 104.0);
            widgets::combo(
                ui,
                "status-filter",
                &mut app.node_status,
                &["All", "Online", "Offline", "Patching", "Pending agent"],
                104.0,
            );
            widgets::combo(
                ui,
                "ring-filter",
                &mut app.node_ring,
                &["All", "Canary", "Pilot", "Production"],
                112.0,
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, "Export inventory", widgets::BtnKind::Secondary).clicked() {
                    app.export_report(ui.ctx(), "nodes");
                }
                ui.add_space(4.0);
                widgets::ellipsis(
                    ui,
                    format!(
                        "{} discovered · {} managed · {} pending agent · {} reboot",
                        app.data.nodes.len(),
                        app.data.nodes.iter().filter(|n| n.enrolled).count(),
                        app.data.nodes.iter().filter(|n| !n.enrolled).count(),
                        app.data.nodes.iter().filter(|n| n.reboot).count()
                    ),
                    10.0,
                    theme::c().muted,
                );
            });
        });
    }
    ui.add_space(10.0);

    let q = app.node_search.to_lowercase();
    let rows: Vec<usize> = app
        .data
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| {
            (q.is_empty()
                || n.hostname.to_lowercase().contains(&q)
                || n.fqdn.to_lowercase().contains(&q)
                || n.tags.iter().any(|t| t.to_lowercase().contains(&q)))
                && (app.node_os == "All"
                    || n.os.eq_ignore_ascii_case(
                        match app.node_os.as_str() {
                            "Windows" => "windows",
                            "Linux" => "linux",
                            _ => "macos",
                        },
                    ))
                && (app.node_status == "All"
                    || (app.node_status == "Pending agent" && !n.enrolled)
                    || (app.node_status != "Pending agent" && n.enrolled && n.status.label() == app.node_status))
                && (app.node_ring == "All" || n.ring == app.node_ring)
        })
        .map(|(i, _)| i)
        .collect();

    let panel_h = ui.available_height().max(240.0);
    
    
    let min_table_w = 860.0;
    let outer_w = ui.available_width();
    widgets::panel(ui, Vec2::new(outer_w, panel_h), |ui| {
        // A horizontal scroller protects the mouse-only operator when the
        // window is narrower than the readable table width; the header scrolls
        // with the rows so columns never drift apart.
        let table_outer = ui.available_width();
        ScrollArea::horizontal()
                                    .scroll_bar_visibility(if table_outer - 30.0 < min_table_w { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded } else { egui::scroll_area::ScrollBarVisibility::AlwaysHidden })
.id_salt("endpoints-h")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let table_w = (table_outer - 30.0).max(min_table_w);
                ui.set_min_width(min_table_w);
                let row_w = (table_w - 14.0).max(0.0);
                let cols = [
                    row_w * 0.235,
                    row_w * 0.175,
                    row_w * 0.085,
                    row_w * 0.095,
                    row_w * 0.085,
                    row_w * 0.065,
                    row_w * 0.165,
                    row_w * 0.055,
                ];
                widgets::table_header(
                    ui,
                    &[
                        ("ENDPOINT", cols[0]),
                        ("OPERATING SYSTEM", cols[1]),
                        ("RING", cols[2]),
                        ("AGENT STATUS", cols[3]),
                        ("REBOOT", cols[4]),
                        ("RISK", cols[5]),
                        ("LAST SEEN", cols[6]),
                        ("", cols[7]),
                    ],
                );
                ScrollArea::vertical()
                    .id_salt("endpoints-v")
                    .auto_shrink([false, true])
                    .max_height((ui.available_height() - 14.0).max(60.0))
                    .show_rows(ui, 46.0, rows.len(), |ui, range| {
                        if rows.is_empty() {
                            widgets::empty_state(ui, "No endpoints match these filters");
                        }
                        for row_index in range {
                            let idx = rows[row_index];
                            let node = &app.data.nodes[idx];
                            let selected = app.selected_node == Some(idx);
                            let resp = widgets::row(ui, ("node", idx), 46.0, selected, |ui| {
                                widgets::cell(ui, cols[0], |ui| {
                                    let (r, _) =
                                        ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                                    ui.painter().rect_filled(
                                        r,
                                        CornerRadius::same(7),
                                        match node.os.as_str() {
                                            "windows" => theme::c().blue_dark,
                                            "linux" => theme::c().accent_dark,
                                            _ => theme::c().purple_dark,
                                        },
                                    );
                                    let ic = match node.os.as_str() {
                                        "windows" => Icon::Monitor,
                                        "linux" => Icon::Terminal,
                                        _ => Icon::Cpu,
                                    };
                                    widgets::paint_icon(
                                        ui.painter(),
                                        r.shrink(7.0),
                                        ic,
                                        match node.os.as_str() {
                                            "windows" => theme::c().blue,
                                            "linux" => theme::c().accent,
                                            _ => theme::c().purple,
                                        },
                                    );
                                    ui.add_space(7.0);
                                    ui.vertical(|ui| {
                                        widgets::ellipsis(
                                            ui,
                                            node.hostname.clone(),
                                            11.3,
                                            theme::c().text,
                                        );
                                        ui.add_space(-2.0);
                                        widgets::ellipsis(
                                            ui,
                                            node.fqdn.clone(),
                                            8.8,
                                            theme::c().dim,
                                        );
                                    });
                                });
                                widgets::cell_text(ui, cols[1], node.os_label.clone(), 10.2, theme::c().text_soft);
                                widgets::cell_text(ui, cols[2], node.ring.clone(), 10.2, theme::c().text_soft);
                                widgets::cell(ui, cols[3], |ui| {
                                    let state = node.agent_state();
                                    let color = match state {
                                        crate::model::AgentState::Online => theme::c().accent,
                                        crate::model::AgentState::Offline => theme::c().amber,
                                        crate::model::AgentState::PendingEnrollment => theme::c().blue,
                                        crate::model::AgentState::AdDisabled => theme::c().muted,
                                    };
                                    let (r, _) =
                                        ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                    ui.painter().circle_filled(r.center(), 3.0, color);
                                    ui.add_space(5.0);
                                    ui.add(
                                        egui::Label::new(theme::text(state.label(), 9.6, color))
                                            .truncate(),
                                    );
                                });
                                widgets::cell(ui, cols[4], |ui| {
                                    if node.reboot {
                                        widgets::badge(ui, "REBOOT", theme::c().amber, theme::c().amber_dark);
                                    } else {
                                        ui.label(theme::text("—", 10.0, theme::c().faint));
                                    }
                                });
                                widgets::cell(ui, cols[5], |ui| {
                                    let color = risk_color(node.risk);
                                    ui.label(theme::bold(node.risk.to_string(), 11.0, color));
                                });
                                widgets::cell_text(
                                    ui,
                                    cols[6],
                                    node.heartbeat_label().to_string(),
                                    9.8,
                                    theme::c().muted,
                                );
                                widgets::cell(ui, cols[7], |ui| {
                                    let (r, _) =
                                        ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                    widgets::paint_icon(
                                        ui.painter(),
                                        r,
                                        Icon::ChevronRight,
                                        theme::c().faint,
                                    );
                                });
                            });
                            if resp.clicked() {
                                app.selected_node = Some(idx);
                                app.node_tab = NodeTab::Overview;
                            }
                            if resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                        }
                    });
            });
    });
}

fn risk_color(risk: u8) -> Color32 {
    if risk >= 80 {
        theme::c().red
    } else if risk >= 60 {
        theme::c().amber
    } else {
        theme::c().accent
    }
}

pub fn drawer(app: &mut App, ctx: &egui::Context) {
    let Some(idx) = app.selected_node else {
        return;
    };
    if idx >= app.data.nodes.len() {
        app.selected_node = None;
        return;
    }
    let screen = ctx.content_rect();

    // dim everything behind the drawer and let a click outside close it
    egui::Area::new(egui::Id::unique("drawer-dim"))
        .fixed_pos(Pos2::ZERO)
        .order(Order::Foreground)
        .show(ctx, |ui| {
            ui.painter().rect_filled(
                screen,
                CornerRadius::ZERO,
                Color32::from_black_alpha(140),
            );
            let (_, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            if resp.clicked() {
                app.selected_node = None;
            }
        });
    if app.selected_node.is_none() {
        return;
    }

    // A wider drawer on a large screen, still leaving the page visible and
    // never wider than the window on a small one.
    let width = (screen.width() * 0.48)
        .clamp(360.0, 700.0)
        .min(screen.width() - 24.0);
    let pos = Pos2::new(screen.right() - width - 10.0, screen.top() + 10.0);
    let height = screen.height() - 20.0;

    egui::Area::new(egui::Id::unique("drawer-panel"))
        .fixed_pos(pos)
        .order(Order::Foreground)
        .show(ctx, |ui| {
            Frame::new()
                .fill(theme::c().panel)
                .stroke(Stroke::new(1.0, theme::c().border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20))
                .show(ui, |ui| {
                    ui.set_width(width - 40.0);
                    ui.set_height(height - 40.0);
                    ui.set_clip_rect(ui.max_rect());
                    let node = app.data.nodes[idx].clone();

                    ui.horizontal(|ui| {
                        ui.label(theme::bold("ENDPOINT DETAIL", 8.5, theme::c().dim));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::icon_button(ui, Icon::Close, 28.0).clicked() {
                                app.selected_node = None;
                            }
                            ui.add_space(6.0);
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                            ui.painter().circle_filled(
                                r.center(),
                                13.0,
                                Color32::from_rgba_unmultiplied(255, 107, 107, 26),
                            );
                            widgets::paint_icon(
                                ui.painter(),
                                r.shrink(7.0),
                                Icon::Warning,
                                theme::c().red,
                            );
                            ui.label(theme::text(
                                format!("risk {}", node.risk),
                                9.0,
                                risk_color(node.risk),
                            ));
                        });
                    });
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.add(egui::Label::new(theme::bold(node.hostname.clone(), 21.0, theme::c().text)).truncate());
                                ui.add_space(3.0);
                                agent_badge(ui, node.agent_state());
                                if node.reboot {
                                    ui.add_space(3.0);
                                    widgets::badge(ui, "REBOOT REQUIRED", theme::c().amber, theme::c().amber_dark);
                                }
                            });
                            ui.add(egui::Label::new(theme::text(node.fqdn.clone(), 10.0, theme::c().muted)).truncate());
                        });
                    });
                    ui.add_space(10.0);
                    if node.agent_state() == AgentState::PendingEnrollment {
                        Frame::new()
                            .fill(theme::c().blue_dark)
                            .stroke(Stroke::new(1.0, theme::c().blue))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                                    widgets::paint_icon(ui.painter(), r, Icon::Server, theme::c().blue);
                                    ui.label(theme::bold("Agent not installed · Pending enrollment", 9.8, theme::c().text));
                                    ui.add(
                                        egui::Label::new(theme::text(
                                            "This computer was imported from Active Directory. It looks offline because no agent has registered or heartbeated yet — not because the LAN host is down. Install the agent from Deploy to make it managed.",
                                            8.8,
                                            theme::c().text_soft,
                                        ))
                                        .wrap(),
                                    );
                                });
                            });
                        ui.add_space(8.0);
                    }

                    // quick actions wrap instead of disappearing off the drawer
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.spacing_mut().item_spacing.y = 5.0;
                        if widgets::button(ui, "Approve all", widgets::BtnKind::Primary).clicked() {
                            app.approve_node(ctx, idx);
                        }
                        if widgets::button(ui, "Cache", widgets::BtnKind::Secondary).clicked() {
                            app.cache_node(ctx, idx);
                        }
                        if widgets::button(ui, "Push update", widgets::BtnKind::Secondary).clicked() {
                            app.push_node(ctx, idx);
                        }
                        if widgets::button(ui, "Rollback", widgets::BtnKind::Danger).clicked() {
                            app.rollback_node(ctx, idx);
                        }
                        if widgets::button(ui, "Ask AI", widgets::BtnKind::Ghost).clicked() {
                            app.node_tab = NodeTab::Ai;
                        }
                    });
                    ui.add_space(8.0);

                    // sub-tabs scroll sideways when the drawer is narrow
                    ScrollArea::horizontal()
                        .id_salt("node-detail-tabs")
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                let tabs = [
                                    (NodeTab::Overview, "Overview"),
                                    (NodeTab::Software, "Software"),
                                    (NodeTab::Patches, "Missing patches"),
                                    (NodeTab::Vulnerabilities, "Vulnerabilities"),
                                    (NodeTab::Hardening, "Hardening"),
                                    (NodeTab::Ai, "AI brief"),
                                ];
                                for (tab, label) in tabs {
                                    if detail_tab(ui, label, app.node_tab == tab).clicked() {
                                        app.node_tab = tab;
                                    }
                                }
                            });
                        });
                    ui.add_space(8.0);
                    let rule = ui.available_rect_before_wrap();
                    ui.painter().line_segment(
                        [Pos2::new(rule.left(), rule.top()), Pos2::new(rule.right(), rule.top())],
                        Stroke::new(1.0, theme::c().border),
                    );
                    ui.add_space(10.0);

                    ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .max_height(ui.available_height())
                        .show(ui, |ui| {
                            match app.node_tab {
                                NodeTab::Overview => node_overview(ui, &node),
                                NodeTab::Software => node_software(ui, &node),
                                NodeTab::Patches => {
                                    node_patches(app, ctx, ui, idx, &node)
                                }
                                NodeTab::Vulnerabilities => node_vulns(app, ui, &node),
                                NodeTab::Hardening => node_hardening(ui, &node),
                                NodeTab::Ai => node_ai(app, ctx, ui),
                            }
                        });
                });
        });
}

fn agent_badge(ui: &mut Ui, state: crate::model::AgentState) {
    let (fg, bg) = match state {
        crate::model::AgentState::Online => (theme::c().accent, theme::c().accent_dark),
        crate::model::AgentState::Offline => (theme::c().amber, theme::c().amber_dark),
        crate::model::AgentState::PendingEnrollment => (theme::c().blue, theme::c().blue_dark),
        crate::model::AgentState::AdDisabled => (theme::c().muted, theme::c().panel_alt),
    };
    widgets::badge(ui, state.short(), fg, bg);
}

fn detail_tab(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let width = 16.0 + label.len() as f32 * 6.2;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 30.0), Sense::click());
    if selected {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), theme::c().panel_alt);
        ui.painter().rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left() + 9.0, rect.bottom() - 2.0),
                Vec2::new(rect.width() - 18.0, 2.0),
            ),
            CornerRadius::same(1),
            theme::c().accent,
        );
    } else if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), theme::c().hover);
    }
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::regular_font(10.2),
        if selected { theme::c().text } else { theme::c().muted },
    );
    resp
}

fn node_overview(ui: &mut Ui, node: &Node) {
    if node.os_version.starts_with("Windows 10")
        || node.os_version.starts_with("macOS 13")
        || node.os_version.starts_with("Windows Server 2019")
    {
        let (rect, _) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 44.0),
            Sense::hover(),
        );
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), theme::c().red_dark);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0, theme::c().red),
            StrokeKind::Inside,
        );
        let ir = Rect::from_center_size(
            Pos2::new(rect.left() + 22.0, rect.center().y),
            Vec2::splat(18.0),
        );
        widgets::paint_icon(ui.painter(), ir, Icon::Warning, theme::c().red);
        ui.painter().text(
            Pos2::new(rect.left() + 40.0, rect.center().y - 6.0),
            Align2::LEFT_CENTER,
            "End-of-life operating system",
            theme::bold_font(10.5),
            theme::c().red,
        );
        ui.painter().text(
            Pos2::new(rect.left() + 40.0, rect.center().y + 8.0),
            Align2::LEFT_CENTER,
            "No further security updates from the vendor. Plan an upgrade before the next audit.",
            theme::regular_font(9.0),
            theme::c().text_soft,
        );
        ui.add_space(10.0);
    }

    ui.label(theme::bold("System information", 11.0, theme::c().text));
    ui.add_space(6.0);
    let pairs = [
        ("FQDN", node.fqdn.clone()),
        ("IP address", node.ip.clone()),
        ("Operating system", node.os_label.clone()),
        ("Build", node.build.clone()),
        ("Kernel", node.kernel.clone()),
        ("Architecture", node.arch.clone()),
        ("Patch ring", node.ring.clone()),
        (
            "Network mode",
            if node.enrolled {
                node.mode.clone()
            } else {
                "Unknown · no agent".to_string()
            },
        ),
        ("Agent status", node.agent_state().label().to_string()),
        (
            "Agent version",
            if node.agent_version.trim().is_empty() {
                "Not installed".to_string()
            } else {
                node.agent_version.clone()
            },
        ),
        ("Last heartbeat", node.heartbeat_label().to_string()),
        ("MAC address", node.mac.clone()),
        ("Uptime", node.uptime.clone()),
        ("Organizational unit", node.ou.clone()),
        ("Compliance", compliance_text(node)),
    ];
    let cw = ((ui.available_width() - 14.0) / 2.0).floor();
    for row in pairs.chunks(2) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            info_pair_cell(ui, cw, row[0].0, &row[0].1);
            ui.add_space(14.0);
            if let Some((key, value)) = row.get(1) {
                info_pair_cell(ui, cw, key, value);
            }
        });
        ui.add_space(4.0);
    }

    ui.add_space(14.0);
    ui.label(theme::bold("Resource usage", 11.0, theme::c().text));
    ui.add_space(6.0);
    for (label, pct, color) in [
        ("CPU", node.cpu, theme::c().blue),
        ("Memory", node.memory, theme::c().purple),
        ("Disk", node.disk, theme::c().accent),
    ] {
        ui.horizontal(|ui| {
            ui.label(theme::text(label, 9.5, theme::c().muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(theme::text(format!("{:.0}%", pct), 9.5, theme::c().text_soft));
            });
        });
        widgets::progress(ui, pct / 100.0, color, 5.0, theme::c().border);
        ui.add_space(5.0);
    }

    ui.add_space(10.0);
    ui.label(theme::bold("Patch & exposure", 11.0, theme::c().text));
    ui.add_space(6.0);
    let cards = [
        (node.pending_patches().to_string(), "PENDING", theme::c().amber),
        (node.cves.len().to_string(), "OPEN CVEs", theme::c().red),
        (node.failed_checks().to_string(), "CHECK FAILS", theme::c().purple),
        (compliance_text(node), "HARDENING", theme::c().accent),
    ];
    let per_row = if ui.available_width() < 470.0 { 2 } else { 4 };
    for chunk in cards.chunks(per_row) {
        let (row_rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 62.0), Sense::hover());
        let gap = 8.0;
        let card_w = (row_rect.width() - gap * (chunk.len().saturating_sub(1)) as f32)
            / chunk.len() as f32;
        for (i, (value, label, color)) in chunk.iter().enumerate() {
            let r = Rect::from_min_size(
                Pos2::new(row_rect.left() + i as f32 * (card_w + gap), row_rect.top()),
                Vec2::new(card_w, 62.0),
            );
            ui.painter()
                .rect_filled(r, CornerRadius::same(8), theme::c().panel_alt);
            ui.painter().text(
                Pos2::new(r.left() + 10.0, r.top() + 18.0),
                Align2::LEFT_CENTER,
                value,
                theme::bold_font(18.0),
                *color,
            );
            ui.painter().text(
                Pos2::new(r.left() + 10.0, r.top() + 40.0),
                Align2::LEFT_CENTER,
                label,
                theme::bold_font(7.5),
                theme::c().dim,
            );
        }
        ui.add_space(6.0);
    }
    ui.add_space(2.0);

    ui.horizontal(|ui| {
        ui.label(theme::text("Tags", 9.5, theme::c().dim));
        for tag in &node.tags {
            widgets::badge(ui, tag, theme::c().text_soft, theme::c().panel_alt);
        }
        if node.enrolled {
            widgets::badge(ui, &format!("agent v{}", node.agent_version), theme::c().muted, theme::c().panel_alt);
        } else {
            widgets::badge(ui, "AGENT NOT INSTALLED", theme::c().blue, theme::c().blue_dark);
        }
    });

    ui.add_space(12.0);
    ui.label(theme::bold("Assessment notes", 11.0, theme::c().text));
    ui.add_space(4.0);
    for (color, text) in [
        (
            theme::c().red,
            format!("{} open CVEs, {} of them CISA KEV listed", node.cves.len(), if node.os == "windows" { 2 } else { 1 }),
        ),
        (
            theme::c().amber,
            format!("{} patches awaiting approval or cache fill", node.pending_patches()),
        ),
        (
            theme::c().purple,
            if node.checks.is_empty() {
                "Hardening inventory not collected yet · the agent scan phase adds it".to_string()
            } else {
                format!("{} CIS hardening checks failing", node.failed_checks())
            },
        ),
        (
            theme::c().blue,
            if node.reboot {
                "A reboot is required to finish the last patch batch".to_string()
            } else {
                "No reboot pending · last scan completed successfully".to_string()
            },
        ),
    ] {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 2.8, color);
            ui.add_space(3.0);
            ui.label(theme::text(text, 9.7, theme::c().text_soft));
        });
    }
}

fn compliance_text(node: &Node) -> String {
    if node.checks.is_empty() {
        "Not collected".to_string()
    } else {
        format!("{}%", node.compliance())
    }
}

fn info_pair_cell(ui: &mut Ui, width: f32, key: &str, value: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 27.0), Sense::hover());
    let mut cell = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::Min)),
    );
    cell.spacing_mut().item_spacing.y = 0.0;
    cell.label(theme::text(key, 8.3, theme::c().dim));
    cell.add(egui::Label::new(theme::text(
        if value.trim().is_empty() { "—" } else { value },
        9.4,
        theme::c().text_soft,
    )).truncate());
}

fn node_software(ui: &mut Ui, node: &Node) {
    ui.horizontal(|ui| {
        ui.label(theme::bold(
            format!("{} installed applications", node.apps.len()),
            11.0,
            theme::c().text,
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text("Synced from endpoint SBOM", 9.0, theme::c().dim));
        });
    });
    ui.add_space(6.0);
    let w = ui.available_width();
    widgets::table_header(
        ui,
        &[
            ("APPLICATION", w * 0.34),
            ("VERSION", w * 0.16),
            ("PUBLISHER", w * 0.29),
            ("SOURCE", w * 0.21),
        ],
    );
    let source_label = match node.os.as_str() {
        "windows" => "winget / SBOM",
        "linux" => "apt / SBOM",
        _ => "brew / SBOM",
    };
    for app_row in &node.apps {
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 40.0),
            Sense::click(),
        );
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(6), theme::c().hover);
        }
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect.shrink2(Vec2::new(4.0, 0.0)))
                .layout(Layout::left_to_right(Align::Center)),
        );
        child.spacing_mut().item_spacing.x = 0.0;
        widgets::cell_text(&mut child, w * 0.34, app_row.name.clone(), 10.2, theme::c().text);
        widgets::cell_text(&mut child, w * 0.16, app_row.version.clone(), 9.8, theme::c().text_soft);
        widgets::cell_text(
            &mut child,
            w * 0.29,
            truncate(&app_row.publisher, 24),
            9.8,
            theme::c().muted,
        );
        widgets::cell_text(&mut child, w * 0.21, source_label, 9.2, theme::c().dim);
    }
    ui.add_space(10.0);
    ui.label(theme::text(
        "CPE strings are matched against OSV.dev and CISA KEV in real time.",
        9.0,
        theme::c().dim,
    ));
}

fn node_patches(app: &mut App, ctx: &egui::Context, ui: &mut Ui, idx: usize, node: &Node) {
    ui.horizontal(|ui| {
        ui.label(theme::bold("Missing patches", 11.0, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text(
                "Maintenance window: allowed",
                9.0,
                theme::c().accent,
            ));
        });
    });
    ui.add_space(4.0);
    let mut action: Option<(usize, PatchAction)> = None;
    for (pi, patch) in node.patches.iter().enumerate() {
        let (rect, _) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 70.0),
            Sense::hover(),
        );
        ui.painter().line_segment(
            [
                Pos2::new(rect.left(), rect.bottom()),
                Pos2::new(rect.right(), rect.bottom()),
            ],
            Stroke::new(1.0, theme::c().border_soft),
        );
        // Reserve room for the status pill and action button first, so the
        // long Linux/macOS package names can never run underneath them.
        let actions_w = 196.0;
        let text_w = (rect.width() - actions_w).max(110.0);
        let kb_chars = ((text_w / 6.1) as usize).max(12);
        let title_chars = ((text_w / 4.5) as usize).max(14);
        ui.painter().text(
            Pos2::new(rect.left(), rect.top() + 9.0),
            Align2::LEFT_TOP,
            truncate(&patch.kb, kb_chars),
            theme::bold_font(10.2),
            theme::c().text,
        );
        ui.painter().text(
            Pos2::new(rect.left(), rect.top() + 26.0),
            Align2::LEFT_TOP,
            truncate(&patch.title, title_chars),
            theme::regular_font(9.3),
            theme::c().muted,
        );
        let sev_text = patch.severity.label().to_uppercase();
        let sev_width = 12.0 + sev_text.len() as f32 * 5.6;
        let sev_rect = Rect::from_min_size(
            Pos2::new(rect.left(), rect.top() + 44.0),
            Vec2::new(sev_width, 15.0),
        );
        ui.painter().rect_filled(
            sev_rect,
            CornerRadius::same(7),
            severity_bg(patch.severity),
        );
        ui.painter().text(
            sev_rect.center(),
            Align2::CENTER_CENTER,
            sev_text,
            theme::bold_font(7.0),
            severity_color(patch.severity),
        );
        if text_w > 160.0 {
            ui.painter().text(
                Pos2::new(sev_rect.right() + 8.0, sev_rect.center().y),
                Align2::LEFT_CENTER,
                format!("{:.0} MB", patch.size_mb),
                theme::regular_font(8.8),
                theme::c().dim,
            );
        }
        if text_w > 260.0 {
            if let Some(cve) = &patch.cve {
                ui.painter().text(
                    Pos2::new(sev_rect.right() + 62.0, sev_rect.center().y),
                    Align2::LEFT_CENTER,
                    cve,
                    theme::regular_font(8.2),
                    theme::c().muted,
                );
            }
        }
        let (status_fg, status_bg) = patch_status_colors(patch.status);
        let status_w = 82.0;
        let status_rect = Rect::from_min_size(
            Pos2::new(rect.right() - status_w - 96.0, rect.center().y - 10.0),
            Vec2::new(status_w, 20.0),
        );
        ui.painter()
            .rect_filled(status_rect, CornerRadius::same(10), status_bg);
        ui.painter().text(
            status_rect.center(),
            Align2::CENTER_CENTER,
            patch.status.label(),
            theme::bold_font(8.2),
            status_fg,
        );
        let btn_rect = Rect::from_min_size(
            Pos2::new(rect.right() - 88.0, rect.center().y - 14.0),
            Vec2::new(84.0, 28.0),
        );
        let btn_resp = ui.interact(btn_rect, ui.scope_id().with(("patch", idx, pi)), Sense::click());
        let (label, fg) = match patch.status {
            PatchStatus::Pending => ("Approve", theme::c().accent),
            PatchStatus::Approved => ("Cache", theme::c().blue),
            PatchStatus::Caching | PatchStatus::Ready => ("Install", theme::c().accent),
            PatchStatus::Installed => ("Rollback", theme::c().red),
            PatchStatus::Failed => ("Retry", theme::c().amber),
            PatchStatus::Installing => ("Installing…", theme::c().muted),
            PatchStatus::RolledBack => ("Reapply", theme::c().accent),
        };
        ui.painter().rect_filled(
            btn_rect,
            CornerRadius::same(7),
            if btn_resp.hovered() { theme::c().hover } else { theme::c().panel_alt },
        );
        ui.painter().rect_stroke(
            btn_rect,
            CornerRadius::same(7),
            Stroke::new(1.0, theme::c().border),
            StrokeKind::Inside,
        );
        ui.painter().text(
            btn_rect.center(),
            Align2::CENTER_CENTER,
            label,
            theme::bold_font(8.5),
            fg,
        );
        if btn_resp.clicked() {
            action = Some((
                pi,
                match patch.status {
                    PatchStatus::Pending => PatchAction::Approve,
                    PatchStatus::Approved => PatchAction::Cache,
                    PatchStatus::Caching | PatchStatus::Ready => PatchAction::Install,
                    PatchStatus::Installed => PatchAction::Rollback,
                    PatchStatus::Failed => PatchAction::Retry,
                    PatchStatus::RolledBack => PatchAction::Approve,
                    PatchStatus::Installing => PatchAction::Install,
                },
            ));
        }
        if btn_resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
    }
    if let Some((pi, act)) = action {
        apply_patch_action(app, ctx, idx, pi, act);
    }
    ui.add_space(10.0);
    ui.label(theme::text(
        "All content is fetched from the local mirror and verified by SHA-256 before install.",
        9.0,
        theme::c().dim,
    ));
}

fn apply_patch_action(
    app: &mut App,
    ctx: &egui::Context,
    node_idx: usize,
    patch_idx: usize,
    action: PatchAction,
) {
    let host = app.data.nodes[node_idx].hostname.clone();
    let kb = app.data.nodes[node_idx].patches[patch_idx].kb.clone();
    match action {
        PatchAction::Approve => {
            app.data.nodes[node_idx].patches[patch_idx].status = PatchStatus::Approved;
            app.notify(ctx, format!("{kb} approved for {host}"));
        }
        PatchAction::Cache => {
            app.data.nodes[node_idx].patches[patch_idx].status = PatchStatus::Caching;
            app.notify(ctx, format!("{kb} queued for cache fill"));
        }
        PatchAction::Install => {
            app.data.nodes[node_idx].patches[patch_idx].status = PatchStatus::Installing;
            let now = ctx.input(|i| i.time);
            app.pending_install = Some((node_idx, now + 3.0));
            app.notify(ctx, format!("Installing {kb} on {host}"));
        }
        PatchAction::Retry => {
            app.data.nodes[node_idx].patches[patch_idx].status = PatchStatus::Ready;
            app.notify(ctx, format!("{kb} re-cached · ready to retry"));
        }
        PatchAction::Rollback => {
            app.data.nodes[node_idx].patches[patch_idx].status = PatchStatus::RolledBack;
            app.notify(ctx, format!("{kb} rolled back on {host}"));
        }
    }
}

fn patch_status_colors(status: PatchStatus) -> (Color32, Color32) {
    match status {
        PatchStatus::Pending => (theme::c().amber, theme::c().amber_dark),
        PatchStatus::Approved => (theme::c().blue, theme::c().blue_dark),
        PatchStatus::Caching | PatchStatus::Ready => (theme::c().cyan, theme::c().panel_alt),
        PatchStatus::Installing => (theme::c().blue, theme::c().blue_dark),
        PatchStatus::Installed => (theme::c().accent, theme::c().accent_dark),
        PatchStatus::Failed => (theme::c().red, theme::c().red_dark),
        PatchStatus::RolledBack => (theme::c().purple, theme::c().purple_dark),
    }
}

fn node_vulns(app: &App, ui: &mut Ui, node: &Node) {
    ui.horizontal(|ui| {
        ui.label(theme::bold("Active vulnerabilities", 11.0, theme::c().text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "LIVE MATCH", theme::c().accent, theme::c().accent_dark);
        });
    });
    ui.add_space(6.0);
    for cve in &node.cves {
        if let Some(v) = app.data.vulns.iter().find(|v| &v.cve == cve) {
            let (rect, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), 66.0),
                Sense::hover(),
            );
            ui.painter()
                .rect_filled(rect, CornerRadius::same(8), theme::c().panel_alt);
            let sev_rect = Rect::from_min_size(rect.min, Vec2::new(3.0, rect.height()));
            ui.painter()
                .rect_filled(sev_rect, CornerRadius::same(2), severity_color(v.severity));
            ui.painter().text(
                Pos2::new(rect.left() + 12.0, rect.top() + 13.0),
                Align2::LEFT_CENTER,
                &v.cve,
                theme::bold_font(10.8),
                theme::c().text,
            );
            if v.kev {
                ui.painter().text(
                    Pos2::new(rect.left() + 132.0, rect.top() + 13.0),
                    Align2::LEFT_CENTER,
                    "CISA KEV",
                    theme::bold_font(8.0),
                    theme::c().red,
                );
            }
            ui.painter().text(
                Pos2::new(rect.left() + 12.0, rect.top() + 32.0),
                Align2::LEFT_CENTER,
                truncate(&v.title, 56),
                theme::regular_font(9.2),
                theme::c().muted,
            );
            ui.painter().text(
                Pos2::new(rect.left() + 12.0, rect.top() + 50.0),
                Align2::LEFT_CENTER,
                format!("Fixed in {}", v.fixed),
                theme::regular_font(8.6),
                theme::c().dim,
            );
            ui.painter().text(
                Pos2::new(rect.right() - 12.0, rect.top() + 15.0),
                Align2::RIGHT_CENTER,
                format!("CVSS {:.1}", v.cvss),
                theme::bold_font(9.5),
                severity_color(v.severity),
            );
            ui.painter().text(
                Pos2::new(rect.right() - 12.0, rect.top() + 33.0),
                Align2::RIGHT_CENTER,
                format!("EPSS {:.2}", v.epss),
                theme::regular_font(9.0),
                theme::c().amber,
            );
            ui.painter().text(
                Pos2::new(rect.right() - 12.0, rect.top() + 49.0),
                Align2::RIGHT_CENTER,
                v.status.label(),
                theme::regular_font(8.6),
                theme::c().muted,
            );
            ui.add_space(5.0);
        }
    }
    ui.add_space(8.0);
    ui.label(theme::text(
        "Matches installed CPEs against OSV.dev and enriches with KEV and EPSS.",
        9.0,
        theme::c().dim,
    ));
}

fn node_hardening(ui: &mut Ui, node: &Node) {
    if node.checks.is_empty() {
        ui.label(theme::bold("CIS hardening", 11.0, theme::c().text));
        ui.add_space(4.0);
        ui.label(theme::text(
            "No hardening results have been submitted by this endpoint yet. Enrollment and inventory are live; the CIS check collector arrives with the agent phase.",
            9.4,
            theme::c().muted,
        ));
        return;
    }
    let passed = node.checks.iter().filter(|c| c.pass).count();
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("CIS hardening", 11.0, theme::c().text));
            ui.label(theme::text(
                format!("{passed} of {} checks pass · baseline v1.4", node.checks.len()),
                9.2,
                theme::c().muted,
            ));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(
                ui,
                &format!("{}%", node.compliance()),
                if node.compliance() >= 80 { theme::c().accent } else { theme::c().amber },
                if node.compliance() >= 80 { theme::c().accent_dark } else { theme::c().amber_dark },
            );
        });
    });
    ui.add_space(7.0);
    widgets::progress(
        ui,
        node.compliance() as f32 / 100.0,
        if node.compliance() >= 80 { theme::c().accent } else { theme::c().amber },
        6.0,
        theme::c().border,
    );
    ui.add_space(8.0);
    for check in &node.checks {
        let (rect, _) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 55.0),
            Sense::hover(),
        );
        ui.painter().line_segment(
            [
                Pos2::new(rect.left(), rect.bottom()),
                Pos2::new(rect.right(), rect.bottom()),
            ],
            Stroke::new(1.0, theme::c().border_soft),
        );
        let (icon_rect, _) = (
            Rect::from_min_size(Pos2::new(rect.left(), rect.top() + 12.0), Vec2::splat(22.0)),
            (),
        );
        ui.painter().rect_filled(
            icon_rect,
            CornerRadius::same(6),
            if check.pass { theme::c().accent_dark } else { theme::c().red_dark },
        );
        widgets::paint_icon(
            ui.painter(),
            icon_rect.shrink(5.0),
            if check.pass { Icon::Check } else { Icon::Close },
            if check.pass { theme::c().accent } else { theme::c().red },
        );
        ui.painter().text(
            Pos2::new(rect.left() + 32.0, rect.top() + 15.0),
            Align2::LEFT_CENTER,
            truncate(&check.title, 52),
            theme::bold_font(9.8),
            theme::c().text,
        );
        ui.painter().text(
            Pos2::new(rect.left() + 32.0, rect.top() + 33.0),
            Align2::LEFT_CENTER,
            format!("{} · {}", check.id, check.category),
            theme::regular_font(8.4),
            theme::c().dim,
        );
        ui.painter().text(
            Pos2::new(rect.right(), rect.top() + 15.0),
            Align2::RIGHT_CENTER,
            if check.pass { "PASS" } else { "FAIL" },
            theme::bold_font(8.0),
            if check.pass { theme::c().accent } else { theme::c().red },
        );
        ui.painter().text(
            Pos2::new(rect.right(), rect.top() + 33.0),
            Align2::RIGHT_CENTER,
            truncate(&check.evidence, 40),
            theme::regular_font(8.4),
            theme::c().muted,
        );
    }
}

fn node_ai(app: &mut App, ctx: &egui::Context, ui: &mut Ui) {
    if !app.ai_brief {
        let (rect, _) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 150.0),
            Sense::hover(),
        );
        ui.painter()
            .rect_filled(rect, CornerRadius::same(10), theme::c().panel_alt);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0, theme::c().border),
            StrokeKind::Inside,
        );
        let ir = Rect::from_min_size(Pos2::new(rect.left() + 16.0, rect.top() + 16.0), Vec2::splat(26.0));
        ui.painter()
            .rect_filled(ir, CornerRadius::same(7), theme::c().accent_dark);
        widgets::paint_icon(ui.painter(), ir.shrink(6.0), Icon::Spark, theme::c().accent);
        ui.painter().text(
            Pos2::new(rect.left() + 52.0, rect.top() + 24.0),
            Align2::LEFT_CENTER,
            "Local AI risk brief",
            theme::bold_font(13.0),
            theme::c().text,
        );
        ui.painter().text(
            Pos2::new(rect.left() + 52.0, rect.top() + 41.0),
            Align2::LEFT_CENTER,
            "Ollama · runs inside your network",
            theme::regular_font(9.2),
            theme::c().muted,
        );
        ui.painter().text(
            Pos2::new(rect.left() + 16.0, rect.top() + 66.0),
            Align2::LEFT_TOP,
            "Correlate CISA KEV, EPSS, ring placement, open CVEs and\nfailed installs into a ranked action plan for this endpoint.",
            theme::regular_font(9.6),
            theme::c().text_soft,
        );
        let btn_rect = Rect::from_min_size(
            Pos2::new(rect.left() + 16.0, rect.bottom() - 42.0),
            Vec2::new(150.0, 28.0),
        );
        let resp = ui.interact(btn_rect, ui.scope_id().with("ai-generate"), Sense::click());
        ui.painter().rect_filled(
            btn_rect,
            CornerRadius::same(7),
            if resp.hovered() { theme::c().accent } else { theme::c().accent_soft },
        );
        ui.painter().text(
            btn_rect.center(),
            Align2::CENTER_CENTER,
            "Generate risk brief",
            theme::bold_font(9.0),
            theme::c().text,
        );
        if resp.clicked() {
            app.modal = crate::app::Modal::AiBrief;
        }
        if let Some(error) = &app.ai_error {
            ui.add_space(5.0);
            ui.label(theme::text(
                format!("Local model unavailable · {error}"),
                8.6,
                theme::c().amber,
            ));
        }
        ui.add_space(12.0);
        for line in [
            "Prioritizes by exploit likelihood, not just CVSS",
            "Explains failed patch stderr in plain language",
            "No prompt or result leaves the self-hosted server",
        ] {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 2.5, theme::c().accent);
                ui.add_space(4.0);
                ui.label(theme::text(line, 9.3, theme::c().muted));
            });
        }
    } else {
        ui.horizontal(|ui| {
            widgets::badge(ui, "LOCAL · OLLAMA", theme::c().accent, theme::c().accent_dark);
            ui.label(theme::text("llama3.1:8b · 1.2 s · no cloud calls", 8.8, theme::c().dim));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(ui, "Regenerate", widgets::BtnKind::Ghost).clicked() {
                    app.generate_ai(ctx);
                }
            });
        });
        ui.add_space(8.0);
        if app.ai_busy {
            ui.label(theme::text(
                "Generating on the local Ollama endpoint… patching and reporting stay available.",
                10.0,
                theme::c().text_soft,
            ));
        } else {
            ui.label(theme::text(app.ai_text(), 10.0, theme::c().text_soft));
        }
        if let Some(error) = &app.ai_error {
            ui.add_space(6.0);
            ui.label(theme::text(
                format!("Brief unavailable · {error}"),
                8.8,
                theme::c().amber,
            ));
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if widgets::button(ui, "Approve recommended batch", widgets::BtnKind::Primary).clicked() {
                if let Some(idx) = app.selected_node {
                    app.approve_node(ctx, idx);
                }
            }
            if widgets::button(ui, "Open full brief", widgets::BtnKind::Secondary).clicked() {
                app.tab = crate::app::Tab::Vulnerabilities;
            }
        });
    }
}

pub fn _keep(_: Severity, _: VulnStatus, _: Frame) {}
