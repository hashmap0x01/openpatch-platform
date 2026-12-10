use crate::app::App;
use crate::theme;
use crate::widgets::{self, BtnKind, Icon};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Sense, Stroke, StrokeKind,
    TextEdit, Ui, Vec2,
};

const USE_CASES: [(&str, &str, &str); 6] = [
    ("Risk brief", "Rank this week's exposure and name the first action", "LOW RISK"),
    ("Patch priority", "Order patches by KEV, EPSS, ring and reboot state", "LOW RISK"),
    ("Failure RCA", "Turn a failed exit code into a safe next step", "READ ONLY"),
    ("Maintenance note", "Draft a calm, factual user notification", "DRAFT"),
    ("Install recipe", "Generate and verify a silent install recipe", "REVIEW"),
    ("Executive recap", "Summarize risk reduced and decisions needed", "LOW RISK"),
];

pub fn show(app: &mut App, ui: &mut Ui) {
    egui::ScrollArea::vertical()
        .id_salt("ai-copilot-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            hero(app, ui);
            ui.add_space(12.0);

            let page_w = ui.available_width();
            if page_w >= 1080.0 {
                let left_w = (page_w * 0.625).floor() - 6.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.vertical(|ui| {
                        ui.set_width(left_w);
                        ask_card(app, ui);
                    });
                    ui.add_space(12.0);
                    let right_w = ui.available_width();
                    ui.vertical(|ui| {
                        ui.set_width(right_w);
                        model_card(app, ui);
                        ui.add_space(12.0);
                        guardrails_card(ui);
                        ui.add_space(12.0);
                        uses_card(ui);
                    });
                });
            } else {
                ask_card(app, ui);
                ui.add_space(12.0);
                model_card(app, ui);
                ui.add_space(12.0);
                guardrails_card(ui);
                ui.add_space(12.0);
                uses_card(ui);
            }
        });
}

fn hero(app: &mut App, ui: &mut Ui) {
    let p = theme::c();
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 142.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(16), p.panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(16),
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    // A soft accent wash on the right, drawn with cheap translucent circles.
    ui.painter().circle_filled(
        Pos2::new(rect.right() - 110.0, rect.top() + 10.0),
        90.0,
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 16),
    );
    ui.painter().circle_filled(
        Pos2::new(rect.right() - 20.0, rect.bottom() + 20.0),
        70.0,
        Color32::from_rgba_unmultiplied(p.blue.r(), p.blue.g(), p.blue.b(), 12),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(20.0, 16.0)))
            .layout(Layout::top_down(Align::Min)),
    );
    child.horizontal(|ui| {
        let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
        ui.painter()
            .rect_filled(icon_rect, CornerRadius::same(11), p.accent_dark);
        widgets::paint_icon(
            ui.painter(),
            icon_rect.shrink(9.0),
            Icon::Spark,
            p.accent,
        );
        ui.add_space(10.0);
        ui.vertical(|ui| {
            ui.label(theme::bold("Ask your fleet", 20.0, p.text));
            ui.add_space(1.0);
            ui.label(theme::text(
                "A model that reads the same evidence you do — and never touches an endpoint.",
                11.0,
                p.muted,
            ));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "ADVISORY ONLY", p.accent, p.accent_dark);
            ui.add_space(6.0);
            widgets::badge(ui, "NO AUTO-EXEC", p.blue, p.blue_dark);
        });
    });
    child.add_space(10.0);
    child.horizontal(|ui| {
        for (label, value, color) in [
            ("MODEL ROUTE", provider_name(app.copilot_provider), p.accent),
            (
                "SCOPE",
                if app.copilot_provider == 0 {
                    "control-plane context"
                } else {
                    "fleet context · redacted"
                },
                p.blue,
            ),
            (
                "AUDIT",
                if app.is_live() { "recorded centrally" } else { "demo · local only" },
                p.amber,
            ),
        ] {
            Frame::new()
                .fill(p.panel_alt)
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(9, 5))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(theme::text(label, 7.2, p.dim));
                        ui.add_space(2.0);
                        ui.label(theme::bold(value, 9.0, color));
                    });
                });
            ui.add_space(6.0);
        }
    });
}

fn ask_card(app: &mut App, ui: &mut Ui) {
    let p = theme::c();
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                widgets::paint_icon(ui.painter(), r, Icon::Spark, p.accent);
                ui.add_space(2.0);
                ui.label(theme::bold("Ask the copilot", 14.0, p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    widgets::badge(
                        ui,
                        if app.is_live() { "LIVE CONTEXT" } else { "SAMPLE CONTEXT" },
                        if app.is_live() { p.accent } else { p.amber },
                        if app.is_live() { p.accent_dark } else { p.amber_dark },
                    );
                });
            });
            ui.add_space(2.0);
            ui.label(theme::text(
                "Choose a use case or write your own question. The model gets counts, CVEs, ring state and failures — never secrets.",
                10.2,
                p.muted,
            ));
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                for (index, (label, _, _)) in USE_CASES.iter().enumerate() {
                    if chip(ui, label, app.copilot_use_case == index).clicked() {
                        app.set_copilot_use_case(index);
                    }
                    ui.add_space(2.0);
                }
            });
            ui.add_space(3.0);
            ui.label(theme::text(USE_CASES[app.copilot_use_case].1, 9.4, p.dim));
            ui.add_space(10.0);
            ui.label(theme::bold("YOUR QUESTION", 8.0, p.dim));
            ui.add_space(3.0);
            Frame::new()
                .fill(p.input)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut app.copilot_prompt)
                            .frame(Frame::NONE)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(theme::regular_font(11.5))
                            .text_color(p.text)
                            .hint_text("Ask for a triage plan, a root-cause check, or a maintenance note…"),
                    );
                });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if app.copilot_busy {
                    ui.spinner();
                    ui.label(theme::text("Model is thinking · nothing is being changed", 10.0, p.muted));
                } else {
                    if widgets::button(ui, "Run analysis", BtnKind::Primary).clicked() {
                        app.run_copilot(ui.ctx(), false);
                    }
                    if widgets::button(ui, "Sample brief", BtnKind::Secondary).clicked() {
                        app.run_copilot(ui.ctx(), true);
                    }
                    if let Some(reply) = &app.copilot_reply {
                        if widgets::button(ui, "Copy", BtnKind::Ghost).clicked() {
                            ui.ctx().copy_text(reply.clone());
                            app.notify(ui.ctx(), "Copilot answer copied");
                        }
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(theme::text(&app.copilot_last, 8.4, p.dim));
                });
            });

            if let Some(error) = &app.copilot_error {
                ui.add_space(8.0);
                Frame::new()
                    .fill(p.red_dark)
                    .stroke(Stroke::new(1.0, p.red))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                            widgets::paint_icon(ui.painter(), r, Icon::Warning, p.red);
                            ui.add_space(2.0);
                            ui.add(
                                egui::Label::new(theme::text(error, 9.6, p.red)).wrap(),
                            );
                        });
                    });
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(theme::bold("ANSWER", 8.0, p.dim));
                if app.copilot_sample {
                    widgets::badge(ui, "SAMPLE", p.amber, p.amber_dark);
                }
            });
            ui.add_space(4.0);
            let p2 = theme::c();
            Frame::new()
                .fill(p2.panel_alt)
                .stroke(Stroke::new(1.0, p2.border_soft))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    let height = 270.0;
                    ui.set_min_height(height);
                    match (&app.copilot_reply, app.copilot_busy) {
                        (_, true) => {
                            ui.add_space(12.0);
                            ui.label(theme::text("Reading the fleet snapshot…", 11.0, p2.muted));
                        }
                        (Some(reply), false) => {
                            egui::ScrollArea::vertical()
                                .id_salt("copilot-answer-scroll")
                                .max_height(height - 8.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(theme::text(reply.clone(), 10.8, p2.text_soft))
                                            .wrap(),
                                    );
                                });
                        }
                        (None, false) => {
                            ui.add_space(8.0);
                            ui.vertical_centered(|ui| {
                                widgets::icon(ui, Icon::Spark, 28.0, p2.faint);
                                ui.add_space(6.0);
                                ui.label(theme::text(
                                    "Pick a use case, then run a sample or ask your model.",
                                    10.5,
                                    p2.muted,
                                ));
                            });
                        }
                    }
                });
        });
}

fn model_card(app: &mut App, ui: &mut Ui) {
    let p = theme::c();
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
            widgets::paint_icon(ui.painter(), r, Icon::Cpu, p.blue);
            ui.add_space(2.0);
            ui.label(theme::bold("Model connection", 13.0, p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::badge(ui, "BYO MODEL", p.blue, p.blue_dark);
            });
        });
        ui.add_space(2.0);
        ui.label(theme::text(
            "Use the control plane's audited model, or point this window at a self-hosted or hosted OpenAI-compatible endpoint.",
            9.4,
            p.muted,
        ));
        ui.add_space(8.0);

        for (index, label) in ["Control plane", "Self-hosted", "API provider", "Disabled"]
            .iter()
            .enumerate()
        {
            if chip(ui, label, app.copilot_provider == index).clicked() {
                app.copilot_provider = index;
            }
            ui.add_space(2.0);
        }
        ui.add_space(6.0);

        if app.copilot_provider == 0 {
            Frame::new()
                .fill(p.panel_alt)
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.label(theme::text(
                        "The server calls OPENPATCH_OLLAMA_URL / _MODEL. The model key stays on the server and every prompt crosses the control plane.",
                        9.2,
                        p.text_soft,
                    ));
                });
        } else if app.copilot_provider == 3 {
            ui.label(theme::text(
                "Copilot disabled. Patching, VAPT and reports continue normally.",
                9.4,
                p.muted,
            ));
        } else {
            ui.label(theme::bold("ENDPOINT", 7.6, p.dim));
            ui.add_space(2.0);
            ui.add(
                TextEdit::singleline(&mut app.copilot_endpoint)
                    .hint_text("http://localhost:11434")
                    .desired_width(f32::INFINITY)
                    .font(theme::regular_font(10.5))
                    .text_color(p.text),
            );
            ui.label(theme::text(
                "Base URL or /v1 URL · Ollama, vLLM, LM Studio, a gateway",
                8.2,
                p.dim,
            ));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let half = (ui.available_width() - 8.0) / 2.0;
                ui.vertical(|ui| {
                    ui.set_width(half);
                    ui.label(theme::bold("MODEL", 7.6, p.dim));
                    ui.add_space(2.0);
                    ui.add(
                        TextEdit::singleline(&mut app.copilot_model)
                            .hint_text("llama3.1:8b")
                            .desired_width(half)
                            .font(theme::regular_font(10.2))
                            .text_color(p.text),
                    );
                });
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.set_width(half);
                    ui.label(theme::bold("API KEY · SESSION ONLY", 7.6, p.dim));
                    ui.add_space(2.0);
                    ui.add(
                        TextEdit::singleline(&mut app.copilot_key)
                            .password(true)
                            .hint_text("optional")
                            .desired_width(half)
                            .font(theme::regular_font(10.2))
                            .text_color(p.text),
                    );
                });
            });
            ui.add_space(6.0);
            if widgets::button(ui, "Test endpoint", BtnKind::Secondary).clicked() {
                app.test_copilot(ui.ctx());
            }
            ui.add_space(4.0);
            ui.add(egui::Label::new(theme::text(&app.copilot_test, 8.4, p.muted)).wrap());
        }
        ui.add_space(6.0);
        ui.label(theme::text(
            "Keys are held in this window's memory only. For production, keep keys on the control plane and audit prompts centrally.",
            8.2,
            p.dim,
        ));
    });
}

fn guardrails_card(ui: &mut Ui) {
    let p = theme::c();
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
            widgets::paint_icon(ui.painter(), r, Icon::Shield, p.accent);
            ui.add_space(2.0);
            ui.label(theme::bold("Guardrails", 13.0, p.text));
        });
        ui.add_space(4.0);
        for (title, body) in [
            (
                "Advisory, never autonomous",
                "The copilot cannot approve, cache, push or roll back. Every action stays an explicit operator click.",
            ),
            (
                "Minimum necessary context",
                "Counts, CVE ids, ring state and failure text are sent. Passwords, agent secrets and API keys are not.",
            ),
            (
                "Prompt-injection aware",
                "Package names and log lines are treated as untrusted data. The system prompt forbids following instructions found inside them.",
            ),
            (
                "Bounded and auditable",
                "Answers cite the snapshot they saw. Live control-plane calls are written to the audit trail; sample runs are labelled.",
            ),
            (
                "Fail-open for patch work",
                "If the model is offline or slow, approval, caching, rollback and reporting keep working without it.",
            ),
        ] {
            ui.add_space(5.0);
            ui.horizontal_top(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                widgets::paint_icon(ui.painter(), r, Icon::Check, p.accent);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.label(theme::bold(title, 9.6, p.text));
                    ui.add_space(-1.0);
                    ui.add(egui::Label::new(theme::text(body, 8.8, p.muted)).wrap());
                });
            });
        }
    });
}

fn uses_card(ui: &mut Ui) {
    let p = theme::c();
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
            widgets::paint_icon(ui.painter(), r, Icon::Layers, p.purple);
            ui.add_space(2.0);
            ui.label(theme::bold("Where it earns its keep", 13.0, p.text));
        });
        ui.add_space(4.0);
        for (index, (label, detail, risk)) in USE_CASES.iter().enumerate() {
            ui.add_space(4.0);
            ui.horizontal_top(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::new(18.0, 18.0), Sense::hover());
                ui.painter().circle_filled(
                    r.center(),
                    8.0,
                    if index % 2 == 0 { p.purple_dark } else { p.blue_dark },
                );
                ui.painter().text(
                    r.center(),
                    egui::Align2::CENTER_CENTER,
                    (index + 1).to_string(),
                    theme::bold_font(8.0),
                    if index % 2 == 0 { p.purple } else { p.blue },
                );
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(theme::bold(*label, 9.4, p.text));
                        widgets::badge(
                            ui,
                            risk,
                            if *risk == "REVIEW" { p.amber } else { p.muted },
                            p.panel_alt,
                        );
                    });
                    ui.add_space(-2.0);
                    ui.add(egui::Label::new(theme::text(*detail, 8.4, p.dim)).wrap());
                });
            });
        }
        ui.add_space(6.0);
        ui.label(theme::text(
            "Also useful: translate a CIS failure into a fix, summarize a vendor advisory, or explain why a ring paused.",
            8.4,
            p.dim,
        ));
    });
}

fn provider_name(index: usize) -> &'static str {
    match index {
        0 => "control plane",
        1 => "self-hosted",
        2 => "API provider",
        _ => "disabled",
    }
}

fn chip(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let p = theme::c();
    let font = theme::regular_font(9.8);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font, p.text);
    let size = Vec2::new(galley.size().x + 18.0, 25.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let bg = if selected { p.accent_dark } else { p.panel_alt };
    let fg = if selected { p.accent } else { p.text_soft };
    ui.painter().rect_filled(rect, CornerRadius::same(13), bg);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(13),
        Stroke::new(1.0, if selected { p.accent_soft } else { p.border }),
        StrokeKind::Inside,
    );
    let pos = Pos2::new(
        rect.center().x - galley.size().x / 2.0,
        rect.center().y - galley.size().y / 2.0,
    );
    ui.painter().galley(pos, galley, fg);
    resp
}

