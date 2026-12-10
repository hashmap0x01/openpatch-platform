use crate::app::{App, Tab};
use crate::model::{self, Severity};
use crate::theme;
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, Response, Sense, Shape, Stroke,
    StrokeKind, Ui, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let gap = 12.0;
    let mut actions: Vec<Tab> = Vec::new();
    let mut review_pending = false;

    let discovered = app.data.nodes.len();
    let enrolled = app.data.nodes.iter().filter(|node| node.enrolled).count();
    let pending_agent = discovered.saturating_sub(enrolled);
    let online = app
        .data
        .nodes
        .iter()
        .filter(|n| {
            n.enrolled
                && (n.status == model::NodeStatus::Online
                    || n.status == model::NodeStatus::Patching)
        })
        .count();
    let missing: usize = app.data.nodes.iter().map(|n| n.pending_patches()).sum();
    let critical_patches: usize = app
        .data
        .nodes
        .iter()
        .flat_map(|n| n.patches.iter())
        .filter(|p| p.severity == Severity::Critical && p.status != model::PatchStatus::Installed)
        .count();
    let critical_cves = app
        .data
        .vulns
        .iter()
        .filter(|v| v.status == model::VulnStatus::Open && v.severity == Severity::Critical)
        .count();
    let kev = app
        .data
        .vulns
        .iter()
        .filter(|v| v.status == model::VulnStatus::Open && v.kev)
        .count();
    let compliance_values: Vec<u8> = app
        .data
        .nodes
        .iter()
        .filter(|n| !n.checks.is_empty())
        .map(|n| n.compliance())
        .collect();
    let compliance_label = if compliance_values.is_empty() {
        "—".to_string()
    } else {
        format!(
            "{}%",
            compliance_values.iter().map(|v| *v as u32).sum::<u32>() / compliance_values.len() as u32
        )
    };

    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("overview-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
    let kpis = [
            (
                "Managed agents",
                enrolled.to_string(),
                format!("{discovered} discovered · {pending_agent} pending agent"),
                theme::c().accent,
                Icon::Monitor,
                &[221.0, 224.0, 226.0, 227.0, 231.0, 234.0, 238.0, 241.0, 242.0, 248.0][..],
                Tab::Endpoints,
            ),
            (
                "Online now",
                online.to_string(),
                format!("{} managed offline", enrolled.saturating_sub(online)),
                theme::c().blue,
                Icon::Globe,
                &[228.0, 226.0, 232.0, 229.0, 234.0, 236.0, 231.0, 233.0, 230.0, 231.0][..],
                Tab::Endpoints,
            ),
            (
                "Missing patches",
                missing.to_string(),
                format!("{critical_patches} critical"),
                theme::c().amber,
                Icon::Layers,
                &[1410.0, 1398.0, 1420.0, 1372.0, 1348.0, 1361.0, 1329.0, 1302.0, 1291.0, 1284.0][..],
                Tab::Endpoints,
            ),
            (
                "Critical exposures",
                critical_cves.to_string(),
                format!("{kev} in CISA KEV"),
                theme::c().red,
                Icon::Shield,
                &[17.0, 16.0, 15.0, 15.0, 14.0, 13.0, 12.0, 11.0, 10.0, 9.0][..],
                Tab::Vulnerabilities,
            ),
            (
                "CIS compliance",
                compliance_label,
                if compliance_values.is_empty() {
                    "agent scan pending".to_string()
                } else {
                    format!("{} endpoints", compliance_values.len())
                },
                theme::c().purple,
                Icon::Check,
                &[78.0, 79.0, 80.0, 80.0, 82.0, 83.0, 84.0, 85.0, 86.0, 87.0][..],
                Tab::Audit,
            ),
        ];
        // Five cards do not fit legibly on a 1280px laptop; 3+2 with the same
        // card width is much easier to scan and keeps every sparkline inside
        // its own card.
        let per_row = if page_w >= 1120.0 {
            5
        } else if page_w >= 820.0 {
            3
        } else {
            2
        };
        for chunk in kpis.chunks(per_row) {
            let card_w = ((page_w - gap * (chunk.len().saturating_sub(1)) as f32)
                / chunk.len() as f32)
                .floor();
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (i, (label, value, delta, color, icon, spark, tab)) in chunk.iter().enumerate() {
                    if i > 0 {
                        ui.add_space(gap);
                    }
                    if kpi(ui, card_w, label, value, delta, *color, *icon, spark).clicked() {
                        actions.push(*tab);
                    }
                }
            });
            ui.add_space(12.0);
        }

    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::hover());
            widgets::paint_icon(ui.painter(), r.shrink(3.0), Icon::Server, theme::c().amber);
            ui.add_space(4.0);
            ui.label(theme::bold(
                "Discovered is not the same as managed",
                12.0,
                theme::c().text,
            ));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::badge(ui, "EXPLAINED", theme::c().amber, theme::c().amber_dark);
            });
        });
        ui.add_space(3.0);
        ui.add(
            egui::Label::new(theme::text(
                format!(
                    "{discovered} AD computers are known to the server. {enrolled} have an enrolled agent; {pending_agent} show Pending enrollment until the agent is installed and sends its first heartbeat. A powered-on LAN computer is not an offline agent."
                ),
                9.3,
                theme::c().muted,
            ))
            .wrap(),
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if widgets::button(ui, "Open deploy", widgets::BtnKind::Primary).clicked() {
                actions.push(Tab::Deploy);
            }
            if widgets::button(ui, "Review pending", widgets::BtnKind::Secondary).clicked() {
                review_pending = true;
            }
            ui.label(theme::text(
                "Online = a recent agent heartbeat, not an open network port.",
                8.7,
                theme::c().dim,
            ));
        });
    });
    ui.add_space(12.0);

    for tab in actions {
        app.tab = tab;
    }
    if review_pending {
        app.tab = Tab::Endpoints;
        app.node_status = "Pending agent".into();
    }

    ui.add_space(2.0);
    let height_row1 = 304.0;
    let left_w = (page_w * 0.655).floor();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        widgets::panel(ui, Vec2::new(left_w, height_row1), |ui| {
            patch_activity(ui);
        });
        ui.add_space(14.0);
        let right_w = ui.available_width();
        widgets::panel(ui, Vec2::new(right_w, height_row1), |ui| {
            cache_card(app, ui);
        });
    });

    ui.add_space(14.0);
    let row2_h = 316.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let left_w = (page_w * 0.655).floor();
        widgets::panel(ui, Vec2::new(left_w, row2_h), |ui| {
            rings_card(app, ui);
        });
        ui.add_space(14.0);
        let right_w = ui.available_width();
        widgets::panel(ui, Vec2::new(right_w, row2_h), |ui| {
            exposures_card(app, ui);
        });
    });
        });
}

fn kpi(
    ui: &mut Ui,
    width: f32,
    label: &str,
    value: &str,
    delta: &str,
    color: Color32,
    icon_kind: Icon,
    spark: &[f32],
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 124.0), Sense::click());
    let hover = resp.hovered();
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(12),
        if hover { theme::c().panel_alt } else { theme::c().panel },
    );
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(12),
        Stroke::new(1.0, if hover { theme::c().border } else { theme::c().border_soft }),
        StrokeKind::Inside,
    );
    let mut inner = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink(16.0))
            .layout(Layout::top_down(Align::Min)),
    );
    inner.set_clip_rect(rect.intersect(ui.clip_rect()));
    inner.spacing_mut().item_spacing.y = 0.0;
    inner.spacing_mut().interact_size.y = 14.0;
    inner.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(21.0), Sense::hover());
        ui.painter().rect_filled(
            r,
            CornerRadius::same(6),
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28),
        );
        widgets::paint_icon(ui.painter(), r.shrink(4.0), icon_kind, color);
        ui.add_space(3.0);
        ui.label(theme::text(label, 10.5, theme::c().muted));
    });
    inner.add_space(7.0);
    inner.label(theme::bold(value, 26.0, theme::c().text));
    inner.add_space(2.0);
    inner.horizontal(|ui| {
        ui.label(theme::text(delta, 9.5, color));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::sparkline(
                ui,
                spark,
                color,
                Vec2::new(62.0, 20.0),
                false,
            );
        });
    });
    resp
}

fn patch_activity(ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Patch activity", 14.5, theme::c().text));
            ui.label(theme::text("Last 14 days · all rings · sample fleet", 10.5, theme::c().muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "99.1% success", theme::c().accent, theme::c().accent_dark);
            ui.add_space(6.0);
            legend(ui, "Failed", theme::c().red);
            ui.add_space(10.0);
            legend(ui, "Pending", theme::c().amber);
            ui.add_space(10.0);
            legend(ui, "Installed", theme::c().accent);
        });
    });
    ui.add_space(12.0);

    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), ui.available_height() - 4.0),
        Sense::hover(),
    );
    let chart = Rect::from_min_max(
        Pos2::new(rect.left() + 36.0, rect.top() + 6.0),
        Pos2::new(rect.right(), rect.bottom() - 26.0),
    );
    let max_v = 1200.0;
    let installed = [
        620.0, 710.0, 680.0, 840.0, 790.0, 900.0, 860.0, 940.0, 880.0, 1010.0, 960.0,
        1080.0, 1030.0, 1180.0,
    ];
    let pending = [
        430.0, 390.0, 410.0, 370.0, 360.0, 320.0, 350.0, 300.0, 290.0, 270.0, 250.0,
        240.0, 210.0, 190.0,
    ];
    let failed = [
        18.0, 22.0, 14.0, 31.0, 26.0, 19.0, 23.0, 17.0, 29.0, 21.0, 16.0, 25.0, 18.0,
        22.0,
    ];

    // horizontal grid and y labels
    for step in 0..=4 {
        let v = max_v * step as f32 / 4.0;
        let y = chart.bottom() - chart.height() * (v / max_v);
        ui.painter().line_segment(
            [Pos2::new(chart.left(), y), Pos2::new(chart.right(), y)],
            Stroke::new(1.0, theme::c().border_soft),
        );
        let label = if step == 0 {
            "0".to_string()
        } else if step == 4 {
            "1.2k".to_string()
        } else {
            format!("{}", (v / 1000.0 * 10.0) as i32 * 100)
        };
        ui.painter().text(
            Pos2::new(chart.left() - 8.0, y),
            Align2::RIGHT_CENTER,
            label,
            theme::regular_font(8.5),
            theme::c().dim,
        );
    }

    let plot = |values: &[f32]| -> Vec<Pos2> {
        values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let x = chart.left()
                    + chart.width() * (i as f32 / (values.len() - 1) as f32);
                let y = chart.bottom() - chart.height() * (v / max_v);
                Pos2::new(x, y)
            })
            .collect()
    };

    let inst_pts = plot(&installed);
    // soft area made from vertical translucent columns so peaks are not bridged
    for pair in inst_pts.windows(2) {
        let a = pair[0];
        let b = pair[1];
        let quad = vec![
            Pos2::new(a.x, chart.bottom()),
            a,
            b,
            Pos2::new(b.x, chart.bottom()),
        ];
        ui.painter().add(Shape::convex_polygon(
            quad,
            Color32::from_rgba_unmultiplied(52, 224, 161, 14),
            Stroke::NONE,
        ));
    }
    ui.painter()
        .add(Shape::line(inst_pts.clone(), Stroke::new(2.1, theme::c().accent)));

    let pend_pts = plot(&pending);
    ui.painter().add(Shape::line(
        pend_pts,
        Stroke::new(1.6, Color32::from_rgb(154, 113, 52)),
    ));
    let fail_pts = plot(&failed);
    ui.painter()
        .add(Shape::line(fail_pts, Stroke::new(1.5, theme::c().red)));

    // last point halo
    if let Some(last) = inst_pts.last() {
        ui.painter()
            .circle_filled(*last, 4.5, theme::c().panel);
        ui.painter().circle_filled(*last, 3.0, theme::c().accent);
    }

    // x labels: today at the right, every other day
    let days = [
        "19 Nov", "20 Nov", "21 Nov", "22 Nov", "23 Nov", "24 Nov", "25 Nov", "26 Nov",
        "27 Nov", "28 Nov", "29 Nov", "30 Nov", "01 Dec", "02 Dec",
    ];
    for (i, day) in days.iter().enumerate() {
        if i % 2 == 0 || i == days.len() - 1 {
            let x = chart.left() + chart.width() * (i as f32 / (days.len() - 1) as f32);
            let align = if i == 0 {
                Align2::LEFT_CENTER
            } else if i == days.len() - 1 {
                Align2::RIGHT_CENTER
            } else {
                Align2::CENTER_CENTER
            };
            ui.painter().text(
                Pos2::new(x, chart.bottom() + 14.0),
                align,
                *day,
                theme::regular_font(8.5),
                theme::c().dim,
            );
        }
    }

    // summary in the upper right of the chart, on a soft plate so the line
    // behind it never makes the numbers unreadable
    let summary = "12,480 installed · 38 failed";
    let galley = ui.painter().layout_no_wrap(
        summary.to_string(),
        theme::regular_font(9.5),
        theme::c().text_soft,
    );
    let plate = Rect::from_min_size(
        Pos2::new(
            chart.right() - galley.size().x - 12.0,
            chart.top() + 3.0,
        ),
        galley.size() + Vec2::new(8.0, 4.0),
    );
    let plate_color = theme::c().panel;
    ui.painter().rect_filled(
        plate,
        CornerRadius::same(5),
        Color32::from_rgba_unmultiplied(
            plate_color.r(),
            plate_color.g(),
            plate_color.b(),
            235,
        ),
    );
    ui.painter().galley(
        Pos2::new(plate.left() + 4.0, plate.top() + 2.0),
        galley,
        theme::c().text_soft,
    );
}

fn legend(ui: &mut Ui, label: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 3.0, color);
        ui.label(theme::text(label, 9.5, theme::c().muted));
    });
}

fn cache_card(app: &mut App, ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 4.0;
    let compact = ui.available_width() < 400.0;
    let mut sync_clicked = false;
    if compact {
        ui.vertical(|ui| {
            ui.add(egui::Label::new(theme::bold("Local patch cache", 14.5, theme::c().text)).truncate());
            ui.add(egui::Label::new(theme::text("Local disk volume · verified artifacts", 10.5, theme::c().muted)).truncate());
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            widgets::badge(ui, "68% USED", theme::c().amber, theme::c().amber_dark);
            let syncing = app.sync_started.is_some();
            if widgets::button(
                ui,
                if syncing { "Syncing…" } else { "Sync upstream" },
                widgets::BtnKind::Secondary,
            )
            .clicked()
                && !syncing
            {
                sync_clicked = true;
            }
        });
    } else {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(theme::bold("Local patch cache", 14.5, theme::c().text));
                ui.label(theme::text("Local disk volume · verified artifacts", 10.5, theme::c().muted));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::badge(ui, "68% USED", theme::c().amber, theme::c().amber_dark);
                ui.add_space(7.0);
                let syncing = app.sync_started.is_some();
                if widgets::button(
                    ui,
                    if syncing { "Syncing…" } else { "Sync upstream" },
                    widgets::BtnKind::Secondary,
                )
                .clicked()
                    && !syncing
                {
                    sync_clicked = true;
                }
            });
        });
    }
    if sync_clicked {
        app.sync_upstream(ui.ctx());
    }
    ui.add_space(14.0);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("1.36 TB", 23.0, theme::c().text));
            ui.label(theme::text("of 2.0 TB cached", 10.0, theme::c().muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.vertical(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(theme::text("640 GB free", 10.0, theme::c().muted));
                });
                ui.add_space(2.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(theme::text("LRU eviction armed at 75%", 9.5, theme::c().dim));
                });
            });
        });
    });
    ui.add_space(12.0);

    // stacked storage bar
    let (bar, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 12.0), Sense::hover());
    ui.painter()
        .rect_filled(bar, CornerRadius::same(6), theme::c().border);
    let segments = [
        (0.32, theme::c().blue),
        (0.11, theme::c().accent),
        (0.20, theme::c().purple),
    ];
    let mut x = bar.left();
    for (share, color) in segments {
        let w = bar.width() * share;
        let seg = Rect::from_min_size(Pos2::new(x, bar.top()), Vec2::new(w, bar.height()));
        ui.painter()
            .rect_filled(seg, CornerRadius::same(0), color);
        x += w;
    }
    ui.add_space(10.0);

    for (label, value, color) in [
        ("Windows", "642 GB", theme::c().blue),
        ("Linux", "214 GB", theme::c().accent),
        ("macOS", "408 GB", theme::c().purple),
    ] {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 3.0, color);
            ui.label(theme::text(label, 10.0, theme::c().muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(theme::text(value, 10.0, theme::c().text_soft));
            });
        });
    }

    ui.add_space(8.0);
    if let Some(start) = app.sync_started {
        let pct = ((ui.input(|i| i.time) - start) / 2.8).clamp(0.0, 1.0) as f32;
        widgets::progress(ui, pct, theme::c().accent, 4.0, theme::c().border);
        ui.add_space(4.0);
        ui.label(theme::text(
            "Fetching wsusscn2.cab, winget manifests and CVE feeds…",
            8.6,
            theme::c().dim,
        ));
    } else {
        ui.horizontal(|ui| {
            ui.add(
                egui::Label::new(theme::text(
                    "Endpoints only see this LAN.",
                    8.6,
                    theme::c().dim,
                ))
                .truncate(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(theme::text("Last sync 06:21", 8.8, theme::c().dim));
            });
        });
    }
}

fn rings_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Staged rollout", 14.5, theme::c().text));
            ui.label(theme::text("3 rings · 248 endpoints · gated by maintenance windows", 10.5, theme::c().muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::button(ui, "Open ring manager", widgets::BtnKind::Ghost).clicked() {
                app.tab = Tab::Rings;
            }
        });
    });
    ui.add_space(8.0);
    let rings = app.data.rings.clone();
    for (i, ring) in rings.iter().enumerate() {
        if i > 0 {
            ui.add_space(6.0);
        }
        ui.horizontal(|ui| {
            let color = ring_color(ring.state);
            let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 3.2, color);
            ui.label(theme::bold(ring.name.clone(), 12.0, theme::c().text));
            ui.add_space(2.0);
            ui.label(theme::text(
                format!("Ring {} · {} nodes", ring.priority, ring.nodes),
                9.5,
                theme::c().dim,
            ));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(theme::text(
                    format!("{} · {:.0}%", ring.state.label(), ring.progress * 100.0),
                    9.5,
                    color,
                ));
            });
        });
        ui.add_space(3.0);
        widgets::progress(ui, ring.progress, ring_color(ring.state), 5.0, theme::c().border);
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(theme::text(ring.window.clone(), 9.0, theme::c().dim));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(theme::text(
                    format!("{} / {} patches", (ring.total as f32 * ring.progress) as u32, ring.total),
                    9.0,
                    theme::c().muted,
                ));
            });
        });
    }
}

fn ring_color(state: model::RingState) -> Color32 {
    match state {
        model::RingState::Complete => theme::c().accent,
        model::RingState::InProgress => theme::c().blue,
        model::RingState::Scheduled => theme::c().muted,
        model::RingState::Paused => theme::c().amber,
        model::RingState::RolledBack => theme::c().red,
    }
}

fn exposures_card(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Critical exposures", 14.5, theme::c().text));
            ui.label(theme::text("CISA KEV + EPSS prioritized", 10.5, theme::c().muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::button(ui, "View all", widgets::BtnKind::Ghost).clicked() {
                app.tab = Tab::Vulnerabilities;
            }
        });
    });
    ui.add_space(6.0);
    let vulns: Vec<model::Vuln> = app
        .data
        .vulns
        .iter()
        .filter(|v| v.status == model::VulnStatus::Open)
        .take(4)
        .cloned()
        .collect();
    for (i, v) in vulns.iter().enumerate() {
        if i > 0 {
            ui.add_space(2.0);
        }
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 43.0),
            Sense::click(),
        );
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(6), theme::c().hover);
        }
        let bar = Rect::from_min_size(
            Pos2::new(rect.left(), rect.top() + 8.0),
            Vec2::new(2.0, 26.0),
        );
        ui.painter()
            .rect_filled(bar, CornerRadius::same(1), severity_color(v.severity));
        ui.painter().text(
            Pos2::new(rect.left() + 12.0, rect.top() + 11.0),
            Align2::LEFT_CENTER,
            &v.cve,
            theme::bold_font(10.5),
            theme::c().text,
        );
        if v.kev {
            let kr = Rect::from_min_size(
                Pos2::new(rect.left() + 12.0 + v.cve.len() as f32 * 6.1 + 8.0, rect.top() + 6.0),
                Vec2::new(30.0, 13.0),
            );
            ui.painter().rect_filled(kr, CornerRadius::same(6), theme::c().red_dark);
            ui.painter().text(
                kr.center(),
                Align2::CENTER_CENTER,
                "KEV",
                theme::bold_font(7.5),
                theme::c().red,
            );
        }
        ui.painter().text(
            Pos2::new(rect.left() + 12.0, rect.top() + 28.0),
            Align2::LEFT_CENTER,
            truncate(&v.title, 42),
            theme::regular_font(9.5),
            theme::c().muted,
        );
        ui.painter().text(
            Pos2::new(rect.right() - 4.0, rect.top() + 12.0),
            Align2::RIGHT_CENTER,
            format!("EPSS {:.2}", v.epss),
            theme::bold_font(9.5),
            theme::c().amber,
        );
        ui.painter().text(
            Pos2::new(rect.right() - 4.0, rect.top() + 29.0),
            Align2::RIGHT_CENTER,
            format!("{} nodes", v.nodes),
            theme::regular_font(9.0),
            theme::c().dim,
        );
        if resp.clicked() {
            app.tab = Tab::Vulnerabilities;
        }
    }
    ui.add_space(4.0);
    ui.label(theme::text(
        "Prioritized by KEV status, EPSS and business ring.",
        9.0,
        theme::c().faint,
    ));
}

pub fn severity_color(sev: Severity) -> Color32 {
    match sev {
        Severity::Critical => theme::c().red,
        Severity::High => theme::c().amber,
        Severity::Medium => theme::c().blue,
        Severity::Low => theme::c().muted,
    }
}

pub fn severity_bg(sev: Severity) -> Color32 {
    match sev {
        Severity::Critical => theme::c().red_dark,
        Severity::High => theme::c().amber_dark,
        Severity::Medium => theme::c().blue_dark,
        Severity::Low => theme::c().panel_alt,
    }
}

pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
