use crate::app::{App, Modal};
use crate::theme;
use crate::views::overview::truncate;
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, ScrollArea, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};

pub fn show(app: &mut App, ui: &mut Ui) {
    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("cache-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            storage_card(app, ui);
            ui.add_space(12.0);

            let mid_h = 400.0;
            if page_w >= 1100.0 {
                let left_w = (page_w * 0.66).floor();
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    widgets::panel(ui, Vec2::new(left_w, mid_h), |ui| {
                        cache_table(app, ui);
                    });
                    ui.add_space(12.0);
                    let right_w = ui.available_width();
                    widgets::panel(ui, Vec2::new(right_w, mid_h), |ui| {
                        upstreams(app, ui);
                    });
                });
            } else {
                widgets::panel(ui, Vec2::new(page_w, mid_h), |ui| {
                    cache_table(app, ui);
                });
                ui.add_space(12.0);
                widgets::panel(ui, Vec2::new(page_w, 310.0), |ui| {
                    upstreams(app, ui);
                });
            }

            ui.add_space(12.0);
            widgets::panel(ui, Vec2::new(page_w, 260.0), |ui| {
                bundles(app, ui);
            });
        });
}

fn storage_card(app: &mut App, ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), 152.0),
        Sense::hover(),
    );
    ui.painter()
        .rect_filled(rect, CornerRadius::same(12), theme::c().panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(12),
        Stroke::new(1.0, theme::c().border),
        StrokeKind::Inside,
    );
    let mut inner = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink(18.0))
            .layout(Layout::top_down(Align::Min)),
    );
    inner.set_clip_rect(rect.intersect(ui.clip_rect()));
    inner.spacing_mut().item_spacing.y = 2.0;
    inner.horizontal(|ui| {
        ui.add(egui::Label::new(theme::bold("Local patch cache", 14.5, theme::c().text)).truncate());
        ui.add(
            egui::Label::new(theme::text("Local disk · SHA-256 verified", 9.6, theme::c().muted))
                .truncate(),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::button(ui, "Run eviction", widgets::BtnKind::Ghost).clicked() {
                app.modal = Modal::EvictCache;
            }
            ui.add_space(4.0);
            let syncing = app.sync_started.is_some();
            if widgets::button(
                ui,
                if syncing { "Syncing…" } else { "Sync now" },
                widgets::BtnKind::Secondary,
            )
            .clicked()
                && !syncing
            {
                app.sync_upstream(ui.ctx());
            }
            ui.add_space(4.0);
            widgets::badge(ui, "68% USED", theme::c().amber, theme::c().amber_dark);
        });
    });
    inner.add_space(6.0);
    inner.horizontal(|ui| {
        ui.label(theme::bold("1.36 TB", 21.0, theme::c().text));
        ui.add_space(5.0);
        ui.label(theme::text("of 2.0 TB cached", 9.0, theme::c().muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text("640 GB free", 9.5, theme::c().muted));
        });
    });
    inner.add_space(4.0);
    let (bar, _) = inner.allocate_exact_size(Vec2::new(inner.available_width(), 11.0), Sense::hover());
    inner.painter()
        .rect_filled(bar, CornerRadius::same(6), theme::c().border);
    let mut x = bar.left();
    for (share, color) in [
        (0.32, theme::c().blue),
        (0.11, theme::c().accent),
        (0.20, theme::c().purple),
    ] {
        let w = bar.width() * share;
        inner.painter().rect_filled(
            Rect::from_min_size(Pos2::new(x, bar.top()), Vec2::new(w, bar.height())),
            CornerRadius::same(0),
            color,
        );
        x += w;
    }
    inner.add_space(6.0);
    inner.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        label_dot(ui, "Windows 642 GB", theme::c().blue);
        label_dot(ui, "Linux 214 GB", theme::c().accent);
        label_dot(ui, "macOS 408 GB", theme::c().purple);
        label_dot(ui, "Free 640 GB", theme::c().border);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_sized(
                [132.0, 18.0],
                egui::Slider::new(&mut app.lru_threshold, 50.0..=95.0)
                    .suffix("%")
                    .show_value(true),
            );
            ui.label(theme::text("LRU threshold", 8.8, theme::c().muted));
        });
    });
}

fn label_dot(ui: &mut Ui, label: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 2.5, color);
        ui.label(theme::text(label, 8.7, theme::c().muted));
    });
}

fn cache_table(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Cached artifacts", 13.5, theme::c().text));
            ui.label(theme::text("SHA-256 verified before any endpoint download", 9.2, theme::c().muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::search_field(ui, &mut app.cache_search, "Filter artifacts", 180.0);
            ui.add_space(4.0);
            widgets::badge(
                ui,
                &format!("{} objects", app.data.cache.len()),
                theme::c().text_soft,
                theme::c().panel_alt,
            );
        });
    });
    ui.add_space(8.0);

    let q = app.cache_search.to_lowercase();
    let items: Vec<&crate::model::CacheItem> = app
        .data
        .cache
        .iter()
        .filter(|item| {
            q.is_empty()
                || item.name.to_lowercase().contains(&q)
                || item.platform.to_lowercase().contains(&q)
                || item.version.to_lowercase().contains(&q)
        })
        .collect();
    if items.is_empty() {
        widgets::empty_state(ui, "No cached artifacts match this filter");
        return;
    }
    let min_table_w = 860.0;
    let table_outer = ui.available_width();
    ScrollArea::horizontal()
                        .scroll_bar_visibility(if table_outer - 30.0 < min_table_w { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded } else { egui::scroll_area::ScrollBarVisibility::AlwaysHidden })
.id_salt("cache-h")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let w = (table_outer - 30.0).max(min_table_w);
            ui.set_min_width(min_table_w);
            let row_w = w - 14.0;
            let cols = [row_w * 0.28, row_w * 0.10, row_w * 0.15, row_w * 0.10, row_w * 0.12, row_w * 0.14, row_w * 0.11];
            widgets::table_header(
                ui,
                &[
                    ("ARTIFACT", cols[0]),
                    ("PLATFORM", cols[1]),
                    ("VERSION", cols[2]),
                    ("SIZE", cols[3]),
                    ("SHA-256", cols[4]),
                    ("STATUS", cols[5]),
                    ("LAST USE", cols[6]),
                ],
            );
            let body_h = 210.0;
            ScrollArea::vertical()
                .id_salt("cache-v")
                .auto_shrink([false, true])
                .max_height(body_h)
                .show_rows(ui, 40.0, items.len(), |ui, range| {
                    ui.set_max_width(row_w);
                    for row_index in range {
                        let item = items[row_index];
                        widgets::row(ui, ("cache", &item.name), 40.0, false, |ui| {
                            widgets::cell(ui, cols[0], |ui| {
                                widgets::ellipsis(ui, item.name.clone(), 9.8, theme::c().text);
                            });
                            widgets::cell(ui, cols[1], |ui| {
                                let color = match item.platform.as_str() {
                                    "Windows" => theme::c().blue,
                                    "Linux" => theme::c().accent,
                                    _ => theme::c().purple,
                                };
                                widgets::ellipsis(ui, item.platform.clone(), 9.0, color);
                            });
                            widgets::cell_text(ui, cols[2], item.version.clone(), 9.0, theme::c().muted);
                            widgets::cell_text(ui, cols[3], item.size.clone(), 9.0, theme::c().text_soft);
                            widgets::cell_text(
                                ui,
                                cols[4],
                                format!("{}…", &item.sha[..8.min(item.sha.len())]),
                                8.8,
                                theme::c().dim,
                            );
                            widgets::cell(ui, cols[5], |ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    let (fg, bg) = cache_status(&item.status);
                                    widgets::badge(ui, &item.status.to_uppercase(), fg, bg);
                                    if item.status == "Downloading" {
                                        widgets::progress(ui, item.progress, theme::c().blue, 3.0, theme::c().border);
                                    }
                                });
                            });
                            widgets::cell_text(ui, cols[6], item.last_access.clone(), 8.8, theme::c().dim);
                        });
                    }
                });
        });
}

fn cache_status(status: &str) -> (Color32, Color32) {
    match status {
        "Cached" => (theme::c().accent, theme::c().accent_dark),
        "Downloading" => (theme::c().blue, theme::c().blue_dark),
        "Queued" => (theme::c().amber, theme::c().amber_dark),
        "Failed" => (theme::c().red, theme::c().red_dark),
        _ => (theme::c().muted, theme::c().panel_alt),
    }
}

fn upstreams(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Upstream sources", 13.5, theme::c().text));
            ui.label(theme::text("Fetched by the server · never by endpoints", 9.2, theme::c().muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "ONLINE", theme::c().accent, theme::c().accent_dark);
        });
    });
    ui.add_space(7.0);
    let syncing = app.sync_started.is_some();
    for up in &app.data.upstreams {
        let (rect, _) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 41.0),
            Sense::hover(),
        );
        ui.painter().line_segment(
            [
                Pos2::new(rect.left(), rect.bottom()),
                Pos2::new(rect.right(), rect.bottom()),
            ],
            Stroke::new(1.0, theme::c().border_soft),
        );
        let (r, _) = ui.allocate_exact_size(Vec2::ZERO, Sense::hover());
        let _ = r;
        let dot = Pos2::new(rect.left() + 5.0, rect.top() + 17.0);
        ui.painter().circle_filled(
            dot,
            3.0,
            if up.ok { theme::c().accent } else { theme::c().amber },
        );
        ui.painter().text(
            Pos2::new(rect.left() + 15.0, rect.top() + 14.0),
            Align2::LEFT_CENTER,
            truncate(&up.name, 30),
            theme::bold_font(9.2),
            theme::c().text,
        );
        ui.painter().text(
            Pos2::new(rect.left() + 15.0, rect.top() + 28.0),
            Align2::LEFT_CENTER,
            truncate(&up.detail, 30),
            theme::regular_font(8.0),
            theme::c().dim,
        );
        ui.painter().text(
            Pos2::new(rect.right() - 4.0, rect.top() + 13.0),
            Align2::RIGHT_CENTER,
            up.last_sync.clone(),
            theme::regular_font(8.2),
            theme::c().muted,
        );
        ui.painter().text(
            Pos2::new(rect.right() - 4.0, rect.top() + 27.0),
            Align2::RIGHT_CENTER,
            up.item_count.clone(),
            theme::regular_font(8.0),
            theme::c().dim,
        );
    }
    ui.add_space(9.0);
    if syncing {
        let pct = ((ui.input(|i| i.time) - app.sync_started.unwrap_or(0.0)) / 2.8).clamp(0.0, 1.0) as f32;
        ui.label(theme::text("Pulling signed metadata and missing binaries…", 8.8, theme::c().text_soft));
        ui.add_space(4.0);
        widgets::progress(ui, pct, theme::c().accent, 5.0, theme::c().border);
    } else {
        if widgets::button(ui, "Sync all upstreams", widgets::BtnKind::Primary).clicked() {
            app.sync_upstream(ui.ctx());
        }
        ui.add_space(4.0);
        ui.label(theme::text(
            "Homebrew API retry scheduled · 05:30 UTC",
            8.4,
            theme::c().dim,
        ));
    }
}

fn bundles(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(theme::bold("Air-gap transfer", 13.5, theme::c().text));
            ui.label(theme::text(
                "Signed delta .tar.zst bundles move between staging and isolated servers",
                9.2,
                theme::c().muted,
            ));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::button(ui, "Import bundle", widgets::BtnKind::Secondary).clicked() {
                app.modal = Modal::ImportBundle;
            }
            ui.add_space(4.0);
            if widgets::button(ui, "Export bundle", widgets::BtnKind::Primary).clicked() {
                app.modal = Modal::ExportBundle;
            }
        });
    });
    ui.add_space(8.0);
    let w = ui.available_width() - 24.0;
    let cols = [w * 0.43, w * 0.13, w * 0.15, w * 0.12, w * 0.17];
    widgets::table_header(
        ui,
        &[
            ("BUNDLE", cols[0]),
            ("DIRECTION", cols[1]),
            ("SIZE", cols[2]),
            ("CREATED", cols[3]),
            ("VERIFICATION", cols[4]),
        ],
    );
    for (i, b) in app.data.bundles.iter().take(3).enumerate() {
        widgets::row(ui, ("bundle", i), 32.0, false, |ui| {
            widgets::cell(ui, cols[0], |ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                widgets::paint_icon(ui.painter(), r, Icon::Folder, theme::c().muted);
                ui.add_space(5.0);
                ui.label(theme::text(truncate(&b.name, 46), 9.4, theme::c().text));
            });
            widgets::cell(ui, cols[1], |ui| {
                let (fg, bg) = if b.direction == "Export" {
                    (theme::c().blue, theme::c().blue_dark)
                } else {
                    (theme::c().accent, theme::c().accent_dark)
                };
                widgets::badge(ui, &b.direction.to_uppercase(), fg, bg);
            });
            widgets::cell_text(ui, cols[2], b.size.clone(), 9.0, theme::c().text_soft);
            widgets::cell_text(ui, cols[3], b.created.clone(), 8.8, theme::c().muted);
            widgets::cell(ui, cols[4], |ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                if b.signed {
                    widgets::paint_icon(ui.painter(), r, Icon::Key, theme::c().accent);
                    ui.add_space(4.0);
                    ui.label(theme::text("Signature verified", 8.6, theme::c().accent));
                } else {
                    widgets::paint_icon(ui.painter(), r, Icon::Warning, theme::c().amber);
                    ui.add_space(4.0);
                    ui.label(theme::text("Transfer failed", 8.6, theme::c().amber));
                }
            });
        });
    }
    ui.add_space(5.0);
    ui.horizontal(|ui| {
        ui.label(theme::text(
            "Export includes wsusscn2.cab, CVE feeds and approved binaries. Import verifies the root key and every SHA-256.",
            8.2,
            theme::c().dim,
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(theme::text("Root CA fingerprint 7F:3C:9A:2E", 8.0, theme::c().faint));
        });
    });
}
