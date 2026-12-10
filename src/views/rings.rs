use crate::app::{App, Modal};
use crate::model::RingState;
use crate::theme;
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, ScrollArea, Sense, Stroke,
    StrokeKind, Ui, UiBuilder, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let gap = 12.0;
    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("rings-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
    let per_metric: usize = if page_w >= 900.0 { 4 } else { 2 };
    let w = ((page_w - gap * (per_metric.saturating_sub(1)) as f32) / per_metric as f32).floor();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        metric(ui, w, "Active rollout", "1", "Pilot ring · 62% complete", theme::c().blue, Icon::Layers);
        ui.add_space(gap);
        metric(ui, w, "Patch success", "99.1%", "12,480 installed this month", theme::c().accent, Icon::Check);
        if per_metric == 2 {
            return;
        }
        ui.add_space(gap);
        metric(ui, w, "Failures", "2", "under the 8.0% threshold", theme::c().amber, Icon::Warning);
        ui.add_space(gap);
        metric(ui, w, "Rollback window", "72 h", "history retained per ring", theme::c().purple, Icon::Refresh);
    });
    if per_metric == 2 {
        ui.add_space(gap);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            metric(ui, w, "Failures", "2", "under the 8.0% threshold", theme::c().amber, Icon::Warning);
            ui.add_space(gap);
            metric(ui, w, "Rollback window", "72 h", "history retained per ring", theme::c().purple, Icon::Refresh);
        });
    }
    ui.add_space(14.0);

    let per_row: usize = if page_w >= 1000.0 {
        3
    } else if page_w >= 660.0 {
        2
    } else {
        1
    };
    let card_w = ((page_w - gap * (per_row.saturating_sub(1)) as f32) / per_row as f32).floor();
    let mut toggles: Vec<usize> = Vec::new();
    let mut rollback: Option<usize> = None;
    let mut select: Option<usize> = None;
    for (row, chunk) in app.data.rings.chunks(per_row).enumerate() {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for (col, ring) in chunk.iter().enumerate() {
                let i = row * per_row + col;
                if col > 0 {
                    ui.add_space(gap);
                }
                let selected = app.selected_ring == i;
                widgets::panel(ui, Vec2::new(card_w, 332.0), |ui| {
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                        let color = ring_color(ring.state);
                        ui.painter().rect_filled(
                            r,
                            CornerRadius::same(5),
                            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26),
                        );
                        widgets::paint_icon(ui.painter(), r.shrink(4.0), Icon::Layers, color);
                        ui.add_space(2.0);
                        ui.add(egui::Label::new(theme::bold(ring.name.clone(), 15.0, theme::c().text)).truncate());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (fg, bg) = ring_badge(ring.state);
                            widgets::badge(ui, ring.state.label(), fg, bg);
                        });
                    });
                    ui.add_space(2.0);
                    ui.add(
                        egui::Label::new(theme::text(
                            format!("Ring {} · priority {} · {} endpoints", ring.priority, ring.priority, ring.nodes),
                            9.2,
                            theme::c().muted,
                        ))
                        .truncate(),
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(theme::bold(format!("{:.0}%", ring.progress * 100.0), 25.0, theme::c().text));
                            ui.label(theme::text(
                                format!("{} / {} patches", (ring.total as f32 * ring.progress) as u32, ring.total),
                                9.0,
                                theme::c().muted,
                            ));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if selected {
                                widgets::badge(ui, "SHOWING LOG", theme::c().accent, theme::c().accent_dark);
                            } else {
                                widgets::badge(ui, &format!("{} fail", ring.failures), theme::c().muted, theme::c().panel_alt);
                            }
                        });
                    });
                    ui.add_space(6.0);
                    widgets::progress(ui, ring.progress, ring_color(ring.state), 6.0, theme::c().border);
                    ui.add_space(9.0);
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.horizontal(|ui| {
                        let half = ((ui.available_width() - 10.0) / 2.0).max(100.0);
                        field_cell(ui, half, "AUTO-APPROVE", &ring.auto_approve);
                        ui.add_space(10.0);
                        field_cell(ui, half, "REBOOT POLICY", &ring.reboot_policy);
                    });
                    ui.horizontal(|ui| {
                        let half = ((ui.available_width() - 10.0) / 2.0).max(100.0);
                        field_cell(ui, half, "FAILURE THRESHOLD", &format!("{:.1}%", ring.threshold));
                        ui.add_space(10.0);
                        field_cell(ui, half, "TOTAL PATCHES", &ring.total.to_string());
                    });
                    field_full(ui, "MAINTENANCE WINDOW", &ring.window);
                    ui.add_space(8.0);
                    let rule = ui.available_rect_before_wrap();
                    ui.painter().line_segment(
                        [Pos2::new(rule.left(), rule.top()), Pos2::new(rule.right(), rule.top())],
                        Stroke::new(1.0, theme::c().border_soft),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let label = match ring.state {
                            RingState::InProgress => "Pause rollout",
                            RingState::Paused => "Resume rollout",
                            RingState::Complete => "Run again",
                            RingState::Scheduled => "Start now",
                            RingState::RolledBack => "Reapply ring",
                        };
                        if widgets::button(
                            ui,
                            label,
                            if ring.state == RingState::InProgress {
                                widgets::BtnKind::Warning
                            } else {
                                widgets::BtnKind::Primary
                            },
                        )
                        .clicked()
                        {
                            toggles.push(i);
                        }
                        if widgets::button(ui, "Rollback", widgets::BtnKind::Ghost).clicked() {
                            rollback = Some(i);
                        }
                        if widgets::button(ui, "Log", widgets::BtnKind::Ghost).clicked() {
                            select = Some(i);
                        }
                    });
                });
            }
        });
        ui.add_space(12.0);
    }
    for idx in toggles {
        app.selected_ring = idx;
        app.toggle_ring(ui.ctx(), idx);
    }
    if let Some(idx) = rollback {
        app.selected_ring = idx;
        app.modal = Modal::RollbackRing(idx);
    }
    if let Some(idx) = select {
        app.selected_ring = idx;
    }

    ui.add_space(2.0);
    widgets::panel(ui, Vec2::new(page_w, 320.0), |ui| {
        logs(app, ui);
    });
        });
}

fn metric(ui: &mut Ui, width: f32, label: &str, value: &str, note: &str, color: Color32, icon: Icon) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 76.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(10), theme::c().panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, theme::c().border_soft),
        StrokeKind::Inside,
    );
    let icon_rect = Rect::from_min_size(Pos2::new(rect.left() + 14.0, rect.top() + 14.0), Vec2::splat(18.0));
    ui.painter().rect_filled(
        icon_rect,
        CornerRadius::same(5),
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26),
    );
    widgets::paint_icon(ui.painter(), icon_rect.shrink(3.5), icon, color);
    ui.painter().text(
        Pos2::new(rect.left() + 39.0, rect.top() + 23.0),
        Align2::LEFT_CENTER,
        label,
        theme::regular_font(9.3),
        theme::c().muted,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 14.0, rect.top() + 51.0),
        Align2::LEFT_CENTER,
        value,
        theme::bold_font(20.0),
        theme::c().text,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 14.0, rect.top() + 66.0),
        Align2::LEFT_CENTER,
        note,
        theme::regular_font(8.0),
        theme::c().dim,
    );
}

fn field_cell(ui: &mut Ui, width: f32, label: &str, value: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::hover());
    let mut cell = ui.new_child(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::Min)),
    );
    cell.set_clip_rect(rect.intersect(ui.clip_rect()));
    cell.spacing_mut().item_spacing.y = 0.0;
    cell.label(theme::bold(label, 7.2, theme::c().dim));
    cell.add(
        egui::Label::new(theme::text(value, 8.8, theme::c().text_soft))
            .truncate()
            .sense(Sense::hover()),
    );
}

fn field_full(ui: &mut Ui, label: &str, value: &str) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::hover());
    let mut cell = ui.new_child(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::Min)),
    );
    cell.set_clip_rect(rect.intersect(ui.clip_rect()));
    cell.spacing_mut().item_spacing.y = 0.0;
    cell.label(theme::bold(label, 7.2, theme::c().dim));
    cell.add(
        egui::Label::new(theme::text(value, 8.8, theme::c().text_soft)).truncate(),
    );
}

fn ring_color(state: RingState) -> Color32 {
    match state {
        RingState::Complete => theme::c().accent,
        RingState::InProgress => theme::c().blue,
        RingState::Scheduled => theme::c().muted,
        RingState::Paused => theme::c().amber,
        RingState::RolledBack => theme::c().red,
    }
}

fn ring_badge(state: RingState) -> (Color32, Color32) {
    match state {
        RingState::Complete => (theme::c().accent, theme::c().accent_dark),
        RingState::InProgress => (theme::c().blue, theme::c().blue_dark),
        RingState::Scheduled => (theme::c().muted, theme::c().panel_alt),
        RingState::Paused => (theme::c().amber, theme::c().amber_dark),
        RingState::RolledBack => (theme::c().red, theme::c().red_dark),
    }
}

fn logs(app: &mut App, ui: &mut Ui) {
    let ring = app.data.rings[app.selected_ring].clone();
    let running = ring.state == RingState::InProgress;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.spacing_mut().item_spacing.y = 6.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 3.2, theme::c().accent);
        ui.add(egui::Label::new(theme::bold("Live job stream", 13.5, theme::c().text)).truncate());
        widgets::badge(ui, "SSE", theme::c().accent, theme::c().accent_dark);
        ui.add(
            egui::Label::new(theme::text(
                "Streaming orchestrator events · tokens never leave the control plane",
                9.2,
                theme::c().muted,
            ))
            .truncate(),
        );
        ui.add_space(8.0);
        for (i, r) in app.data.rings.iter().enumerate() {
            let selected = app.selected_ring == i;
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(62.0, 26.0), Sense::click());
            ui.painter().rect_filled(
                rect,
                CornerRadius::same(6),
                if selected { theme::c().selected } else { theme::c().panel_alt },
            );
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                r.name.clone(),
                theme::bold_font(8.5),
                if selected { theme::c().accent } else { theme::c().muted },
            );
            if resp.clicked() {
                app.selected_ring = i;
            }
        }
        if cs_button(
            ui,
            if running { "Pause rollout" } else { "Start rollout" },
            if running { theme::c().amber } else { theme::c().accent },
        )
        .clicked()
        {
            let idx = app.selected_ring;
            app.toggle_ring(ui.ctx(), idx);
        }
        if cs_button(ui, "Rollback ring", theme::c().red).clicked() {
            app.modal = Modal::RollbackRing(app.selected_ring);
        }
    });
    ui.add_space(10.0);
    let (rule, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rule, CornerRadius::ZERO, theme::c().border_soft);
    ui.add_space(8.0);

    ScrollArea::both()
        .id_salt("ring-log")
        .auto_shrink([false, false])
        .max_height((ui.available_height() - 34.0).max(90.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width().max(820.0));
            for (i, line) in ring.logs.iter().enumerate() {
                let color = if line.contains("fail") || line.contains("error") {
                    theme::c().red
                } else if line.contains("complete") || line.contains("installed") {
                    theme::c().accent
                } else if line.contains("pause") || line.contains("Rollback") || line.contains("ROLLBACK") {
                    theme::c().amber
                } else {
                    theme::c().text_soft
                };
                let (rect, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), 25.0),
                    Sense::hover(),
                );
                if i % 2 == 0 {
                    ui.painter().rect_filled(
                        rect,
                        CornerRadius::same(4),
                        Color32::from_rgba_unmultiplied(255, 255, 255, 3),
                    );
                }
                let (dot, _) = ui.allocate_exact_size(Vec2::ZERO, Sense::hover());
                let _ = dot;
                let p = Pos2::new(rect.left() + 12.0, rect.center().y);
                ui.painter().circle_filled(p, 2.6, color);
                ui.painter().text(
                    Pos2::new(rect.left() + 24.0, rect.center().y),
                    Align2::LEFT_CENTER,
                    line.clone(),
                    egui::FontId::new(10.2, egui::FontFamily::Monospace),
                    color,
                );
            }
            // A live tail that shows what the worker is doing right now.
            let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 25.0), Sense::hover());
            let p = Pos2::new(rect.left() + 12.0, rect.center().y);
            ui.painter().circle_filled(p, 2.6, theme::c().blue);
            ui.painter().text(
                Pos2::new(rect.left() + 24.0, rect.center().y),
                Align2::LEFT_CENTER,
                "worker-3  verifying sha256 for chrome_enterprise_131.msi · 58%",
                egui::FontId::new(10.2, egui::FontFamily::Monospace),
                theme::c().muted,
            );
        });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(theme::text("6 workers", 9.0, theme::c().muted));
        ui.add_space(12.0);
        ui.label(theme::text("148 tasks queued", 9.0, theme::c().muted));
        ui.add_space(12.0);
        ui.label(theme::text("next window · Sat 00:00 UTC", 9.0, theme::c().muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text(
                format!("quote: ring {} · failure guard {:.1}%", ring.priority, ring.threshold),
                8.8,
                theme::c().dim,
            ));
        });
    });
}

fn cs_button(ui: &mut Ui, label: &str, color: Color32) -> egui::Response {
    let width = 22.0 + label.len() as f32 * 5.9;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 27.0), Sense::click());
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(7),
        if resp.hovered() { theme::c().hover } else { theme::c().panel_alt },
    );
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(7),
        Stroke::new(1.0, theme::c().border),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        theme::bold_font(8.6),
        color,
    );
    resp
}
