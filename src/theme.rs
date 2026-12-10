use eframe::egui::{
    self, Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin,
    RichText, Stroke, TextStyle, Vec2, Visuals,
};
use std::cell::RefCell;

/// Every screen reads colours through `theme::c()` so switching the mode is a
/// single assignment. The palette lives on the UI thread; egui drawing is
/// single-threaded, and worker threads never touch colours.
#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub panel: Color32,
    pub panel_alt: Color32,
    pub input: Color32,
    pub border: Color32,
    pub border_soft: Color32,
    pub hover: Color32,
    pub selected: Color32,

    pub text: Color32,
    pub text_soft: Color32,
    pub muted: Color32,
    pub dim: Color32,
    pub faint: Color32,

    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_dark: Color32,
    pub on_accent: Color32,
    pub blue: Color32,
    pub blue_dark: Color32,
    pub amber: Color32,
    pub amber_dark: Color32,
    pub red: Color32,
    pub red_dark: Color32,
    pub purple: Color32,
    pub purple_dark: Color32,
    pub cyan: Color32,
}

pub const DARK: Palette = Palette {
    // Modern ink-blue console: deep, calm surfaces with a mint signal colour.
    bg: Color32::from_rgb(10, 15, 23),
    sidebar: Color32::from_rgb(12, 18, 27),
    panel: Color32::from_rgb(18, 25, 36),
    panel_alt: Color32::from_rgb(23, 32, 45),
    input: Color32::from_rgb(14, 21, 31),
    border: Color32::from_rgb(36, 48, 64),
    border_soft: Color32::from_rgb(27, 37, 51),
    hover: Color32::from_rgb(27, 38, 52),
    selected: Color32::from_rgb(16, 56, 47),

    text: Color32::from_rgb(235, 242, 249),
    text_soft: Color32::from_rgb(183, 196, 212),
    muted: Color32::from_rgb(138, 154, 173),
    dim: Color32::from_rgb(100, 116, 139),
    faint: Color32::from_rgb(71, 84, 103),

    accent: Color32::from_rgb(45, 224, 166),
    accent_soft: Color32::from_rgb(29, 122, 99),
    accent_dark: Color32::from_rgb(15, 54, 45),
    on_accent: Color32::from_rgb(5, 28, 21),
    blue: Color32::from_rgb(96, 165, 250),
    blue_dark: Color32::from_rgb(22, 48, 79),
    amber: Color32::from_rgb(245, 185, 85),
    amber_dark: Color32::from_rgb(64, 45, 17),
    red: Color32::from_rgb(255, 107, 107),
    red_dark: Color32::from_rgb(69, 30, 35),
    purple: Color32::from_rgb(180, 156, 255),
    purple_dark: Color32::from_rgb(44, 36, 71),
    cyan: Color32::from_rgb(92, 211, 222),
};

pub const LIGHT: Palette = Palette {
    // Warm-neutral paper with ink text: high legibility in offices and
    // projectors, still recognisably the same product.
    bg: Color32::from_rgb(244, 246, 250),
    sidebar: Color32::from_rgb(255, 255, 255),
    panel: Color32::from_rgb(255, 255, 255),
    panel_alt: Color32::from_rgb(247, 249, 252),
    input: Color32::from_rgb(255, 255, 255),
    border: Color32::from_rgb(219, 226, 236),
    border_soft: Color32::from_rgb(232, 237, 243),
    hover: Color32::from_rgb(240, 244, 249),
    selected: Color32::from_rgb(226, 247, 240),

    text: Color32::from_rgb(16, 24, 40),
    text_soft: Color32::from_rgb(52, 64, 84),
    muted: Color32::from_rgb(102, 112, 133),
    dim: Color32::from_rgb(152, 162, 179),
    faint: Color32::from_rgb(192, 200, 212),

    accent: Color32::from_rgb(11, 138, 104),
    accent_soft: Color32::from_rgb(52, 179, 147),
    accent_dark: Color32::from_rgb(215, 245, 234),
    on_accent: Color32::from_rgb(255, 255, 255),
    blue: Color32::from_rgb(37, 99, 235),
    blue_dark: Color32::from_rgb(227, 237, 255),
    amber: Color32::from_rgb(180, 83, 9),
    amber_dark: Color32::from_rgb(254, 240, 214),
    red: Color32::from_rgb(217, 45, 32),
    red_dark: Color32::from_rgb(254, 228, 226),
    purple: Color32::from_rgb(122, 90, 248),
    purple_dark: Color32::from_rgb(237, 233, 254),
    cyan: Color32::from_rgb(14, 116, 144),
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemeMode {
    Dark,
    Light,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::Dark => "Dark",
            ThemeMode::Light => "Light",
        }
    }
    pub fn toggled(self) -> Self {
        match self {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
        }
    }
}

thread_local! {
    static PALETTE: RefCell<Palette> = const { RefCell::new(DARK) };
    static MODE: RefCell<ThemeMode> = const { RefCell::new(ThemeMode::Dark) };
}

pub fn c() -> Palette {
    PALETTE.with(|palette| *palette.borrow())
}

pub fn mode() -> ThemeMode {
    MODE.with(|mode| *mode.borrow())
}

/// Install the bundled fonts once. Colours are applied separately so a theme
/// switch never re-uploads fonts or resets the window.
pub fn install(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "sans-regular".into(),
        FontData::from_static(include_bytes!("../assets/LiberationSans-Regular.ttf")).into(),
    );
    fonts.font_data.insert(
        "sans-bold".into(),
        FontData::from_static(include_bytes!("../assets/LiberationSans-Bold.ttf")).into(),
    );
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "sans-regular".into());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .push("sans-regular".into());
    fonts.families.insert(
        FontFamily::Name("bold".into()),
        vec!["sans-bold".into(), "sans-regular".into()],
    );
    ctx.set_fonts(fonts);
    apply(ctx, ThemeMode::Dark);
}

/// Switch palette and egui visuals in one call. The next frame repaints with
/// the new colours; no restart and no re-layout.
pub fn apply(ctx: &Context, next: ThemeMode) {
    let palette = match next {
        ThemeMode::Dark => DARK,
        ThemeMode::Light => LIGHT,
    };
    PALETTE.with(|slot| *slot.borrow_mut() = palette);
    MODE.with(|slot| *slot.borrow_mut() = next);

    ctx.all_styles_mut(|style| {
        style.visuals = match next {
            ThemeMode::Dark => Visuals::dark(),
            ThemeMode::Light => Visuals::light(),
        };
        style.visuals.panel_fill = palette.bg;
        style.visuals.window_fill = palette.panel;
        style.visuals.faint_bg_color = palette.panel_alt;
        style.visuals.extreme_bg_color = palette.input;
        style.visuals.code_bg_color = palette.input;
        style.visuals.override_text_color = Some(palette.text);
        style.visuals.hyperlink_color = palette.accent;
        style.visuals.selection.bg_fill = palette.accent_dark;
        style.visuals.selection.stroke = Stroke::new(1.0, palette.accent);
        style.visuals.widgets.noninteractive.bg_fill = palette.panel;
        style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, palette.border);
        style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, palette.text_soft);
        style.visuals.widgets.inactive.bg_fill = palette.panel_alt;
        style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, palette.border);
        style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, palette.text_soft);
        style.visuals.widgets.hovered.bg_fill = palette.hover;
        style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, palette.accent_soft);
        style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, palette.text);
        style.visuals.widgets.active.bg_fill = palette.selected;
        style.visuals.widgets.active.bg_stroke = Stroke::new(1.0, palette.accent);
        style.visuals.widgets.active.fg_stroke = Stroke::new(1.0, palette.text);
        style.visuals.widgets.open.bg_fill = palette.panel_alt;
        style.visuals.widgets.open.bg_stroke = Stroke::new(1.0, palette.border);
        style.visuals.window_stroke = Stroke::new(1.0, palette.border);
        style.visuals.window_corner_radius = CornerRadius::same(14);
        style.visuals.menu_corner_radius = CornerRadius::same(10);
        style.visuals.window_shadow = match next {
            ThemeMode::Dark => egui::epaint::Shadow {
                offset: [0, 12],
                blur: 30,
                spread: 0,
                color: Color32::from_black_alpha(90),
            },
            ThemeMode::Light => egui::epaint::Shadow {
                offset: [0, 10],
                blur: 28,
                spread: 0,
                color: Color32::from_black_alpha(26),
            },
        };
        style.visuals.popup_shadow = style.visuals.window_shadow;

        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size.y = 30.0;
        // Always-visible, easy-to-grab scroll bars. Floating bars look cleaner
        // but disappear over panels and are hard to find on a laptop trackpad.
        style.spacing.scroll.floating = false;
        style.spacing.scroll.bar_width = 10.0;
        style.spacing.scroll.handle_min_length = 24.0;
        style.spacing.scroll.bar_inner_margin = 4.0;
        style.spacing.scroll.bar_outer_margin = 2.0;
        style.spacing.scroll.content_margin = Margin::same(0);
        style.spacing.scroll.foreground_color = true;

        style.text_styles = [
            (TextStyle::Small, FontId::new(10.5, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(13.0, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(12.5, FontFamily::Proportional)),
            (TextStyle::Heading, FontId::new(20.0, bold_family())),
            (TextStyle::Monospace, FontId::new(11.5, FontFamily::Monospace)),
        ]
        .into_iter()
        .collect();
    });
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub fn regular_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn bold_font(size: f32) -> FontId {
    FontId::new(size, bold_family())
}

pub fn text(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text.into())
        .font(regular_font(size))
        .color(color)
}

pub fn bold(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text.into()).font(bold_font(size)).color(color)
}

pub fn card_frame() -> egui::Frame {
    let p = c();
    egui::Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(18))
}

/// Paint a panel with an exact rectangle and return a child ui inside its padding.
pub fn panel_rect(ui: &mut egui::Ui, rect: egui::Rect, padding: f32) -> egui::Ui {
    let p = c();
    ui.painter()
        .rect_filled(rect, CornerRadius::same(14), p.panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(14),
        Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink(padding))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    )
}

pub fn stagger(ui: &mut egui::Ui, amount: f32) {
    ui.add_space(amount);
}
