use crate::theme;
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Layout, Pos2, Rect, Response, RichText, Sense,
    Shape, Stroke, StrokeKind, Ui, UiBuilder, Vec2,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Grid,
    Monitor,
    Shield,
    Layers,
    Database,
    Rocket,
    Clipboard,
    Search,
    Bell,
    ChevronRight,
    ChevronDown,
    Check,
    Close,
    Warning,
    Refresh,
    Download,
    Upload,
    Lock,
    Plus,
    Filter,
    Cpu,
    Server,
    Globe,
    Clock,
    User,
    Terminal,
    Spark,
    ArrowRight,
    Menu,
    Folder,
    Key,
    Sun,
    Moon,
    Compass,
}

pub fn icon(ui: &mut Ui, kind: Icon, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_icon(ui.painter(), rect, kind, color);
    resp
}

pub fn paint_icon(p: &egui::Painter, rect: Rect, kind: Icon, color: Color32) {
    let s = rect.width() / 18.0;
    let pt = |x: f32, y: f32| Pos2::new(rect.left() + x * s, rect.top() + y * s);
    let stroke = Stroke::new(1.55 * s.max(0.8), color);
    let thin = Stroke::new(1.2 * s.max(0.8), color);
    match kind {
        Icon::Grid => {
            for (x, y) in [(2.0, 2.0), (10.0, 2.0), (2.0, 10.0), (10.0, 10.0)] {
                p.rect_stroke(
                    Rect::from_min_size(pt(x, y), Vec2::splat(6.0 * s)),
                    CornerRadius::same(2),
                    stroke,
                    StrokeKind::Inside,
                );
            }
        }
        Icon::Monitor => {
            p.rect_stroke(
                Rect::from_min_max(pt(2.0, 3.0), pt(16.0, 12.5)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            p.line_segment([pt(9.0, 12.5), pt(9.0, 15.0)], thin);
            p.line_segment([pt(5.5, 15.5), pt(12.5, 15.5)], thin);
        }
        Icon::Shield => {
            let pts = vec![
                pt(9.0, 1.4),
                pt(15.6, 4.0),
                pt(15.6, 8.9),
                pt(9.0, 16.6),
                pt(2.4, 8.9),
                pt(2.4, 4.0),
            ];
            p.add(Shape::convex_polygon(
                pts.clone(),
                Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 18),
                stroke,
            ));
            let mut closed = pts;
            closed.push(pt(9.0, 1.4));
            p.add(Shape::line(closed, thin));
        }
        Icon::Layers => {
            p.add(Shape::line(
                vec![pt(9.0, 2.0), pt(16.0, 6.0), pt(9.0, 10.0), pt(2.0, 6.0), pt(9.0, 2.0)],
                stroke,
            ));
            p.add(Shape::line(vec![pt(2.5, 9.0), pt(9.0, 12.6), pt(15.5, 9.0)], thin));
            p.add(Shape::line(vec![pt(2.5, 12.0), pt(9.0, 15.6), pt(15.5, 12.0)], thin));
        }
        Icon::Database => {
            p.add(Shape::line(
                vec![pt(3.0, 4.5), pt(9.0, 2.2), pt(15.0, 4.5), pt(15.0, 13.0), pt(9.0, 15.4), pt(3.0, 13.0), pt(3.0, 4.5)],
                stroke,
            ));
            p.add(Shape::line(vec![pt(3.0, 4.5), pt(9.0, 6.8), pt(15.0, 4.5)], thin));
            p.add(Shape::line(vec![pt(9.0, 6.8), pt(9.0, 15.4)], thin));
        }
        Icon::Rocket => {
            p.add(Shape::line(
                vec![pt(9.0, 1.8), pt(13.4, 7.2), pt(13.4, 12.4), pt(9.0, 15.8), pt(4.6, 12.4), pt(4.6, 7.2), pt(9.0, 1.8)],
                stroke,
            ));
            p.circle_filled(pt(9.0, 7.4), 1.5 * s, color);
            p.add(Shape::line(vec![pt(4.6, 10.8), pt(2.0, 14.6)], thin));
            p.add(Shape::line(vec![pt(13.4, 10.8), pt(16.0, 14.6)], thin));
        }
        Icon::Clipboard => {
            p.rect_stroke(
                Rect::from_min_max(pt(3.2, 3.2), pt(14.8, 16.0)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            p.rect_filled(
                Rect::from_min_max(pt(6.0, 1.8), pt(12.0, 4.6)),
                CornerRadius::same(1),
                color,
            );
            for y in [7.5, 10.3, 13.1] {
                p.line_segment([pt(6.0, y), pt(12.0, y)], thin);
            }
        }
        Icon::Search => {
            p.circle_stroke(pt(7.8, 7.8), 5.0 * s, stroke);
            p.line_segment([pt(11.5, 11.5), pt(16.0, 16.0)], stroke);
        }
        Icon::Bell => {
            p.add(Shape::line(
                vec![pt(4.0, 13.0), pt(4.8, 11.2), pt(4.8, 7.6), pt(6.0, 5.0), pt(9.0, 3.6), pt(12.0, 5.0), pt(13.2, 7.6), pt(13.2, 11.2), pt(14.0, 13.0), pt(4.0, 13.0)],
                stroke,
            ));
            p.add(Shape::line(vec![pt(7.3, 15.2), pt(8.1, 16.4), pt(9.9, 16.4), pt(10.7, 15.2)], thin));
        }
        Icon::ChevronRight => {
            p.add(Shape::line(vec![pt(6.5, 4.0), pt(11.5, 9.0), pt(6.5, 14.0)], stroke));
        }
        Icon::ChevronDown => {
            p.add(Shape::line(vec![pt(4.0, 6.5), pt(9.0, 11.5), pt(14.0, 6.5)], stroke));
        }
        Icon::Check => {
            p.add(Shape::line(vec![pt(3.5, 9.4), pt(7.0, 13.0), pt(14.6, 5.0)], stroke));
        }
        Icon::Close => {
            p.line_segment([pt(4.5, 4.5), pt(13.5, 13.5)], stroke);
            p.line_segment([pt(13.5, 4.5), pt(4.5, 13.5)], stroke);
        }
        Icon::Warning => {
            p.add(Shape::line(
                vec![pt(9.0, 2.2), pt(16.2, 15.2), pt(1.8, 15.2), pt(9.0, 2.2)],
                stroke,
            ));
            p.line_segment([pt(9.0, 6.8), pt(9.0, 10.8)], thin);
            p.circle_filled(pt(9.0, 13.0), 0.8 * s.max(0.8), color);
        }
        Icon::Refresh => {
            arc(p, pt(9.0, 9.0), 6.2 * s, 6.2 * s, -0.4, 4.9, stroke, 16);
            p.add(Shape::line(vec![pt(13.8, 3.5), pt(14.4, 6.3), pt(11.5, 6.0)], thin));
        }
        Icon::Download => {
            p.line_segment([pt(9.0, 2.4), pt(9.0, 11.2)], stroke);
            p.add(Shape::line(vec![pt(5.0, 7.4), pt(9.0, 11.4), pt(13.0, 7.4)], stroke));
            p.add(Shape::line(vec![pt(3.4, 13.4), pt(3.4, 15.6), pt(14.6, 15.6), pt(14.6, 13.4)], thin));
        }
        Icon::Upload => {
            p.line_segment([pt(9.0, 11.6), pt(9.0, 2.8)], stroke);
            p.add(Shape::line(vec![pt(5.0, 6.8), pt(9.0, 2.8), pt(13.0, 6.8)], stroke));
            p.add(Shape::line(vec![pt(3.4, 13.4), pt(3.4, 15.6), pt(14.6, 15.6), pt(14.6, 13.4)], thin));
        }
        Icon::Lock => {
            p.rect_stroke(
                Rect::from_min_max(pt(3.4, 8.0), pt(14.6, 15.8)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            arc(p, pt(9.0, 7.8), 3.8 * s, 4.2 * s, 3.14, 6.28, stroke, 12);
            p.circle_filled(pt(9.0, 11.7), 1.1 * s, color);
        }
        Icon::Plus => {
            p.line_segment([pt(9.0, 3.5), pt(9.0, 14.5)], stroke);
            p.line_segment([pt(3.5, 9.0), pt(14.5, 9.0)], stroke);
        }
        Icon::Filter => {
            p.line_segment([pt(2.5, 3.5), pt(15.5, 3.5)], stroke);
            p.line_segment([pt(5.0, 8.0), pt(13.0, 8.0)], thin);
            p.line_segment([pt(7.4, 12.4), pt(10.6, 12.4)], thin);
            p.circle_filled(pt(9.0, 15.2), 0.8 * s, color);
        }
        Icon::Cpu => {
            p.rect_stroke(
                Rect::from_min_max(pt(4.2, 4.2), pt(13.8, 13.8)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            p.rect_stroke(
                Rect::from_min_max(pt(7.0, 7.0), pt(11.0, 11.0)),
                CornerRadius::same(1),
                thin,
                StrokeKind::Inside,
            );
            for v in [6.0, 9.0, 12.0] {
                p.line_segment([pt(v, 1.7), pt(v, 4.2)], thin);
                p.line_segment([pt(v, 13.8), pt(v, 16.3)], thin);
            }
            for v in [6.0, 9.0, 12.0] {
                p.line_segment([pt(1.7, v), pt(4.2, v)], thin);
                p.line_segment([pt(13.8, v), pt(16.3, v)], thin);
            }
        }
        Icon::Server => {
            for y in [3.0, 10.0] {
                p.rect_stroke(
                    Rect::from_min_max(pt(2.5, y), pt(15.5, y + 5.0)),
                    CornerRadius::same(1),
                    thin,
                    StrokeKind::Inside,
                );
                p.circle_filled(pt(5.2, y + 2.5), 0.8 * s, color);
                p.line_segment([pt(8.0, y + 2.5), pt(13.0, y + 2.5)], thin);
            }
        }
        Icon::Globe => {
            p.circle_stroke(pt(9.0, 9.0), 6.8 * s, stroke);
            p.add(Shape::line(vec![pt(2.2, 9.0), pt(15.8, 9.0)], thin));
            arc(p, pt(9.0, 9.0), 3.1 * s, 6.8 * s, 0.0, 6.283, thin, 20);
        }
        Icon::Clock => {
            p.circle_stroke(pt(9.0, 9.0), 6.7 * s, stroke);
            p.line_segment([pt(9.0, 4.9), pt(9.0, 9.2)], thin);
            p.line_segment([pt(9.0, 9.2), pt(12.1, 10.9)], thin);
        }
        Icon::User => {
            p.circle_stroke(pt(9.0, 6.0), 3.0 * s, stroke);
            arc(p, pt(9.0, 15.8), 5.7 * s, 4.8 * s, 3.34, 6.08, thin, 14);
        }
        Icon::Terminal => {
            p.rect_stroke(
                Rect::from_min_max(pt(2.0, 3.2), pt(16.0, 14.8)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            p.add(Shape::line(vec![pt(5.2, 7.0), pt(8.2, 9.1), pt(5.2, 11.2)], thin));
            p.line_segment([pt(9.8, 11.4), pt(13.0, 11.4)], thin);
        }
        Icon::Spark => {
            p.add(Shape::line(
                vec![pt(9.0, 1.8), pt(10.4, 6.4), pt(15.4, 7.8), pt(10.4, 9.2), pt(9.0, 14.2), pt(7.6, 9.2), pt(2.6, 7.8), pt(7.6, 6.4), pt(9.0, 1.8)],
                stroke,
            ));
        }
        Icon::ArrowRight => {
            p.line_segment([pt(3.0, 9.0), pt(15.0, 9.0)], stroke);
            p.add(Shape::line(vec![pt(10.5, 4.5), pt(15.0, 9.0), pt(10.5, 13.5)], stroke));
        }
        Icon::Menu => {
            for y in [4.0, 9.0, 14.0] {
                p.line_segment([pt(2.8, y), pt(15.2, y)], stroke);
            }
        }
        Icon::Folder => {
            p.add(Shape::line(
                vec![pt(2.2, 5.2), pt(7.2, 5.2), pt(8.6, 7.0), pt(15.8, 7.0), pt(15.8, 14.8), pt(2.2, 14.8), pt(2.2, 5.2)],
                stroke,
            ));
        }
        Icon::Key => {
            p.circle_stroke(pt(6.2, 6.2), 3.5 * s, stroke);
            p.add(Shape::line(vec![pt(8.8, 8.8), pt(15.2, 15.2)], stroke));
            p.line_segment([pt(12.2, 12.2), pt(14.2, 10.2)], thin);
            p.line_segment([pt(14.2, 14.2), pt(16.0, 12.4)], thin);
        }
        Icon::Sun => {
            p.circle_stroke(pt(9.0, 9.0), 3.4 * s, stroke);
            for i in 0..8 {
                let angle = std::f32::consts::TAU * (i as f32) / 8.0;
                let inner = 5.8;
                let outer = 7.9;
                p.line_segment(
                    [
                        pt(9.0 + inner * angle.cos(), 9.0 + inner * angle.sin()),
                        pt(9.0 + outer * angle.cos(), 9.0 + outer * angle.sin()),
                    ],
                    thin,
                );
            }
        }
        Icon::Moon => {
            arc(p, pt(9.5, 9.0), 6.4 * s, 6.4 * s, 0.55, 5.55, stroke, 18);
            arc(p, pt(11.4, 7.2), 4.7 * s, 4.7 * s, 0.9, 5.9, thin, 16);
        }
        Icon::Compass => {
            p.circle_stroke(pt(9.0, 9.0), 6.6 * s, stroke);
            p.add(Shape::line(
                vec![pt(12.5, 5.5), pt(10.3, 10.3), pt(5.5, 12.5), pt(7.7, 7.7), pt(12.5, 5.5)],
                stroke,
            ));
            p.circle_filled(pt(9.0, 9.0), 0.9 * s, color);
        }
    }
}

fn arc(
    p: &egui::Painter,
    center: Pos2,
    rx: f32,
    ry: f32,
    start: f32,
    end: f32,
    stroke: Stroke,
    steps: usize,
) {
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = start + (end - start) * (i as f32 / steps as f32);
        pts.push(Pos2::new(center.x + rx * t.cos(), center.y + ry * t.sin()));
    }
    p.add(Shape::line(pts, stroke));
}

pub fn badge(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) -> Response {
    let font = FontId::new(10.5, theme::bold_family());
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font, fg);
    let size = Vec2::new(galley.size().x + 16.0, 19.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
    let text_pos = Pos2::new(
        rect.center().x - galley.size().x / 2.0,
        rect.center().y - galley.size().y / 2.0,
    );
    ui.painter().galley(text_pos, galley, fg);
    resp
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
    Warning,
}

pub fn button(ui: &mut Ui, label: &str, kind: BtnKind) -> Response {
    let (bg, fg, border) = match kind {
        BtnKind::Primary => (theme::c().accent, theme::c().on_accent, theme::c().accent),
        BtnKind::Secondary => (theme::c().panel_alt, theme::c().text, theme::c().border),
        BtnKind::Ghost => (Color32::TRANSPARENT, theme::c().muted, Color32::TRANSPARENT),
        BtnKind::Danger => (theme::c().red_dark, theme::c().red, theme::c().red),
        BtnKind::Warning => (theme::c().amber_dark, theme::c().amber, theme::c().amber),
    };
    let b = egui::Button::new(theme::bold(label, 11.5, fg))
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(7))
        .min_size(Vec2::new(0.0, 30.0));
    ui.add(b)
}

pub fn icon_button(ui: &mut Ui, kind: Icon, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = resp.hovered();
    ui.painter()
        .rect_filled(rect, CornerRadius::same(7), if hovered { theme::c().hover } else { theme::c().panel_alt });
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(7),
        Stroke::new(1.0, theme::c().border),
        StrokeKind::Inside,
    );
    paint_icon(ui.painter(), rect.shrink(6.0), kind, theme::c().text_soft);
    resp
}

/// Allocate a fixed-size card and give the closure its padded contents area.
/// Content is clipped to the card so a long row can never paint over the
/// neighbouring card or the page header.
pub fn panel(ui: &mut Ui, size: Vec2, add: impl FnOnce(&mut Ui)) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let parent_clip = ui.clip_rect();
    let mut inner = theme::panel_rect(ui, rect, 18.0);
    // Dense dashboards: labels should take their font height, not the
    // taller minimum size used by editable widgets. Buttons still set
    // their own 30pt height.
    inner.spacing_mut().interact_size.y = 18.0;
    // Clip to the panel *and* the visible viewport. Clipping only to the
    // panel rect let a panel taller than the page viewport paint its content
    // over the fixed header when the page was scrolled.
    inner.set_clip_rect(rect.shrink(1.0).intersect(parent_clip));
    add(&mut inner);
}

/// A card that grows with its contents instead of a fixed dashboard height.
/// Used by the scrolling pages so nothing is silently cut off at 1280x800.
pub fn card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    let mut inner = egui::Frame::new()
        .fill(theme::c().panel)
        .stroke(Stroke::new(1.0, theme::c().border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(18))
        .show(ui, |ui| {
            ui.spacing_mut().interact_size.y = 18.0;
            add(ui);
        })
        .inner;
    let _ = &mut inner;
}

/// A single-line label that ends in an ellipsis instead of wrapping into the
/// next table row or drawer column.
pub fn ellipsis(ui: &mut Ui, text: impl Into<String>, size: f32, color: Color32) -> Response {
    ui.add(egui::Label::new(theme::text(text, size, color)).truncate())
}

pub fn card_header(ui: &mut Ui, title: &str, subtitle: Option<&str>) {
    ui.horizontal(|ui| {
        ui.label(theme::bold(title, 14.5, theme::c().text));
        if let Some(sub) = subtitle {
            ui.add_space(4.0);
            ui.label(theme::text(sub, 11.0, theme::c().muted));
        }
    });
}

pub fn section_rule(ui: &mut Ui) {
    ui.add_space(9.0);
    let rect = ui.available_rect_before_wrap();
    let y = rect.top();
    ui.painter().line_segment(
        [
            Pos2::new(rect.left(), y),
            Pos2::new(rect.right(), y),
        ],
        Stroke::new(1.0, theme::c().border_soft),
    );
    ui.add_space(9.0);
}

pub fn progress(
    ui: &mut Ui,
    pct: f32,
    color: Color32,
    height: f32,
    track: Color32,
) -> Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same((height * 0.5) as u8), track);
    let fill_w = (width * pct.clamp(0.0, 1.0)).max(height);
    let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, height));
    ui.painter()
        .rect_filled(fill_rect, CornerRadius::same((height * 0.5) as u8), color);
    resp
}

pub fn ring_score(
    ui: &mut Ui,
    size: f32,
    pct: f32,
    color: Color32,
    label: &str,
    sub: &str,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let center = rect.center();
    let radius = size * 0.40;
    let track = theme::c().border;
    let painter = ui.painter();
    painter.circle_stroke(center, radius, Stroke::new(7.0, track));
    let steps = 60;
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = -std::f32::consts::FRAC_PI_2
            + std::f32::consts::TAU * pct.clamp(0.0, 1.0) * (i as f32 / steps as f32);
        pts.push(Pos2::new(center.x + radius * t.cos(), center.y + radius * t.sin()));
    }
    painter.add(Shape::line(pts, Stroke::new(7.0, color)));
    painter.text(
        center - Vec2::new(0.0, 7.0),
        egui::Align2::CENTER_CENTER,
        label,
        theme::bold_font(size * 0.21),
        theme::c().text,
    );
    painter.text(
        center + Vec2::new(0.0, 12.0),
        egui::Align2::CENTER_CENTER,
        sub,
        theme::regular_font(size * 0.085),
        theme::c().muted,
    );
}

pub fn sparkline(ui: &mut Ui, values: &[f32], color: Color32, size: Vec2, fill: bool) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    if values.len() < 2 {
        return;
    }
    let min = values.iter().cloned().fold(f32::INFINITY, f32::min);
    let max = values.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    let span = (max - min).max(0.001);
    let points: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = rect.left() + rect.width() * (i as f32 / (values.len() - 1) as f32);
            let y = rect.bottom() - 3.0 - (rect.height() - 6.0) * ((v - min) / span);
            Pos2::new(x, y)
        })
        .collect();
    if fill {
        let mut poly = points.clone();
        poly.push(Pos2::new(rect.right(), rect.bottom()));
        poly.push(Pos2::new(rect.left(), rect.bottom()));
        ui.painter().add(Shape::convex_polygon(
            poly,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26),
            Stroke::NONE,
        ));
    }
    ui.painter().add(Shape::line(points, Stroke::new(1.6, color)));
}

pub fn row(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    height: f32,
    selected: bool,
    add: impl FnOnce(&mut Ui),
) -> Response {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let hovered = ui.rect_contains_pointer(rect);
    if selected {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(7), theme::c().selected);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(7),
            Stroke::new(1.0, theme::c().accent_soft),
            StrokeKind::Inside,
        );
    } else if hovered {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(7), theme::c().hover);
    }
    let mut child = ui.new_child(
        UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(12.0, 0.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    child.spacing_mut().item_spacing.x = 0.0;
    add(&mut child);
    ui.interact(rect, ui.scope_id().with(id_salt), Sense::click())
}

pub fn cell(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) {
    // Allocate the full column width up front. `allocate_ui_with_layout`
    // shrinks back to the child's used width, which made table columns
    // collapse on top of each other.
    let height = ui.available_height().max(1.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let clip = rect.intersect(ui.clip_rect());
    let mut child = ui.new_child(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    child.set_clip_rect(clip);
    child.spacing_mut().item_spacing.x = 0.0;
    add(&mut child);
}

pub fn cell_text(ui: &mut Ui, width: f32, text: impl Into<String>, size: f32, color: Color32) {
    cell(ui, width, |ui| {
        ellipsis(ui, text, size, color);
    });
}

pub fn table_header(ui: &mut Ui, columns: &[(&str, f32)]) {
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (label, width) in columns {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(*width, 22.0), Sense::hover());
            let clip = rect.intersect(ui.clip_rect());
            let mut child = ui.new_child(
                UiBuilder::new()
                    .max_rect(rect)
                    .layout(Layout::left_to_right(Align::Center)),
            );
            child.set_clip_rect(clip);
            child.spacing_mut().item_spacing.x = 0.0;
            child.add(egui::Label::new(theme::text(*label, 10.2, theme::c().dim)).truncate());
        }
    });
    ui.add_space(4.0);
}

pub fn dot(ui: &mut Ui, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().circle_filled(rect.center(), size * 0.32, color);
}

pub fn key_value(ui: &mut Ui, key: &str, value: &str, value_color: Color32) {
    ui.vertical(|ui| {
        ui.label(theme::text(key, 10.5, theme::c().dim));
        ui.add_space(1.0);
        ui.label(theme::text(value, 12.0, value_color));
    });
}

pub fn empty_state(ui: &mut Ui, text_str: &str) {
    ui.add_space(24.0);
    ui.vertical_centered(|ui| {
        icon(ui, Icon::Search, 24.0, theme::c().faint);
        ui.add_space(8.0);
        ui.label(theme::text(text_str, 12.0, theme::c().muted));
    });
    ui.add_space(24.0);
}

pub fn code_block(ui: &mut Ui, code: &str, height: f32) {
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), height),
        Sense::hover(),
    );
    ui.painter()
        .rect_filled(rect, CornerRadius::same(8), theme::c().input);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0, theme::c().border_soft),
        StrokeKind::Inside,
    );
    let mut child = ui.new_child(
        UiBuilder::new()
            .max_rect(rect.shrink(12.0))
            .layout(Layout::top_down(Align::Min)),
    );
    // Long install one-liners scroll sideways instead of wrapping into a
    // clipped pile of three-line fragments.
    egui::ScrollArea::both()
        .id_salt(("code", code.len(), rect.top() as i32))
        .auto_shrink([false, false])
        .show(&mut child, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(code)
                        .font(FontId::new(10.5, egui::FontFamily::Monospace))
                        .color(theme::c().text_soft),
                )
                .extend(),
            );
        });
}

pub fn search_field(ui: &mut Ui, text: &mut String, hint: &str, width: f32) -> Response {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 32.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(8), theme::c().input);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0, theme::c().border),
        StrokeKind::Inside,
    );
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 16.0, rect.center().y),
        Vec2::splat(14.0),
    );
    paint_icon(ui.painter(), icon_rect, Icon::Search, theme::c().dim);
    let edit_rect = Rect::from_min_max(
        Pos2::new(rect.left() + 29.0, rect.top() + 5.0),
        Pos2::new(rect.right() - 7.0, rect.bottom() - 5.0),
    );
    let mut child = ui.new_child(
        UiBuilder::new()
            .max_rect(edit_rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    child.add(
        egui::TextEdit::singleline(text)
            .frame(egui::Frame::NONE)
            .hint_text(theme::text(hint, 10.5, theme::c().dim))
            .text_color(theme::c().text)
            .font(theme::regular_font(10.8))
            .desired_width(edit_rect.width()),
    )
}

pub fn combo(
    ui: &mut Ui,
    id: &str,
    current: &mut String,
    options: &[&str],
    width: f32,
) -> Response {
    let mut changed = false;
    let response = egui::ComboBox::from_id_salt(id)
        .selected_text(theme::text(current.clone(), 10.8, theme::c().text))
        .width(width)
        .show_ui(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            for option in options {
                if ui
                    .selectable_label(current == option, theme::text(*option, 11.0, theme::c().text))
                    .clicked()
                {
                    *current = (*option).to_string();
                    changed = true;
                    ui.close();
                }
            }
        })
        .response;
    if changed {
        response.clone()
    } else {
        response
    }
}
