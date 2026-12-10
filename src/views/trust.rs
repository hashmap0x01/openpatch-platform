use crate::app::App;
use crate::theme;
use crate::widgets::{self, Icon};
use eframe::egui::{
    self, Align, CornerRadius, Layout, Sense, Stroke, StrokeKind, Ui, Vec2,
};

const TABS: [&str; 4] = ["Hardening", "Market", "Sustainability", "Roadmap"];

pub fn show(app: &mut App, ui: &mut Ui) {
    let page_w = ui.available_width();
    egui::ScrollArea::vertical()
        .id_salt("trust-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            hero(ui);
            ui.add_space(10.0);
            tab_strip(app, ui);
            ui.add_space(12.0);
            match app.trust_tab {
                0 => hardening(app, ui, page_w),
                1 => market(ui, page_w),
                2 => sustainability(ui, page_w),
                _ => roadmap(ui, page_w),
            }
        });
}

fn hero(ui: &mut Ui) {
    let p = theme::c();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 96.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(16), p.panel);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(16),
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(18.0, 12.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    child.horizontal(|ui| {
        let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(42.0), Sense::hover());
        ui.painter()
            .rect_filled(icon_rect, CornerRadius::same(12), p.blue_dark);
        widgets::paint_icon(ui.painter(), icon_rect.shrink(10.0), Icon::Lock, p.blue);
        ui.add_space(10.0);
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                ui.label(theme::bold("Trust is the product", 18.0, p.text));
                widgets::badge(ui, "OPEN SOURCE · SELF-HOSTED", p.accent, p.accent_dark);
            });
            ui.add_space(1.0);
            ui.label(theme::text(
                "A patch tool earns trust by what it refuses to do: no hidden cloud, no per-endpoint tax, no model with write access.",
                10.2,
                p.muted,
            ));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "LAN BY DEFAULT", p.blue, p.blue_dark);
            ui.add_space(4.0);
            widgets::badge(ui, "0 VENDOR LICENSES", p.purple, p.purple_dark);
            ui.add_space(4.0);
            widgets::badge(ui, "APACHE-2.0 CORE", p.accent, p.accent_dark);
        });
    });
}

fn tab_strip(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (index, label) in TABS.iter().enumerate() {
            let active = app.trust_tab == index;
            let p = theme::c();
            let (fg, bg) = if active {
                (p.on_accent, p.accent)
            } else {
                (p.text_soft, p.panel_alt)
            };
            if ui
                .add(
                    egui::Button::new(theme::bold(*label, 10.8, fg))
                        .fill(bg)
                        .stroke(Stroke::new(1.0, if active { p.accent } else { p.border }))
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(0.0, 30.0)),
                )
                .clicked()
            {
                app.trust_tab = index;
            }
        }
    });
}

fn hardening(app: &mut App, ui: &mut Ui, page_w: f32) {
    let p = theme::c();
    if page_w >= 1020.0 {
        let left = (page_w * 0.60).floor();
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            widgets::panel(ui, Vec2::new(left, 740.0), |ui| {
                controls_card(ui);
            });
            ui.add_space(12.0);
            let right = ui.available_width();
            ui.vertical(|ui| {
                widgets::panel(ui, Vec2::new(right, 360.0), |ui| {
                    threat_card(ui);
                });
                ui.add_space(12.0);
                widgets::panel(ui, Vec2::new(right, 368.0), |ui| {
                    next_steps(ui);
                });
            });
        });
    } else {
        widgets::card(ui, |ui| controls_card(ui));
        ui.add_space(12.0);
        widgets::card(ui, |ui| threat_card(ui));
        ui.add_space(12.0);
        widgets::card(ui, |ui| next_steps(ui));
    }
    let _ = app;
    ui.add_space(12.0);
    let meta = theme::c();
    ui.label(theme::text(
        "This view is a design and assurance index, not a certification. A real deployment still needs an independent threat model, backup restore test and penetration test.",
        8.6,
        meta.dim,
    ));
    let _ = p;
}

fn controls_card(ui: &mut Ui) {
    let p = theme::c();
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Shield, p.accent);
        ui.add_space(2.0);
        ui.label(theme::bold("Hardening controls", 13.5, p.text));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            widgets::badge(ui, "THREAT-DRIVEN", p.accent, p.accent_dark);
        });
    });
    ui.add_space(3.0);
    ui.label(theme::text(
        "Grouped by the asset an attacker would want. Status is deliberately honest: shipped, next or design.",
        9.0,
        p.muted,
    ));
    ui.add_space(7.0);
    let groups: [(&str, &[(&str, &str, &str)]); 4] = [
        (
            "Identity & access",
            &[
                ("Per-agent mTLS with short-lived client certificates", "SHIPPED", "Agent identity is not a shared token. Renewal is automatic; revocation is a signed CRL."),
                ("Single-use enrollment tokens with expiry", "SHIPPED", "A leaked installer cannot enroll an unbounded fleet."),
                ("RBAC: super admin, patch operator, security auditor", "SHIPPED", "Every route names a permission; operator actions are audited."),
                ("SSO/OIDC and SCIM provisioning", "NEXT", "Removes local accounts as the long-term source of truth."),
            ],
        ),
        (
            "Supply chain",
            &[
                ("SHA-256 verification for every cached artifact", "SHIPPED", "A corrupted or swapped package is rejected before it reaches an endpoint."),
                ("Signed air-gap bundles with detached ECDSA signature", "SHIPPED", "The isolated server verifies the manifest and every member before import."),
                ("Reproducible builds and signed release SBOM", "NEXT", "Lets a customer rebuild the agent and compare the published digest."),
                ("Vendor advisory provenance and key pinning", "NEXT", "Records which upstream key or feed produced each advisory."),
            ],
        ),
        (
            "Data & audit",
            &[
                ("Secrets sealed with AES-256-GCM under a master key", "SHIPPED", "AD bind passwords never sit in plaintext in PostgreSQL."),
                ("Append-only audit trail with actor, target and IP", "SHIPPED", "Operator, system and model actions are distinguishable."),
                ("WORM/off-box audit retention", "DESIGN", "A compromised server must not be able to erase its own history."),
                ("Backup, restore and disaster-recovery drill", "DESIGN", "An untested backup is a hope, not a control."),
            ],
        ),
        (
            "Operations & AI",
            &[
                ("Maintenance windows and automatic failure-budget pause", "SHIPPED", "A bad batch stops widening before it reaches Production."),
                ("Two-person approval for Production pushes", "NEXT", "Separates the person who prepares a change from the person who releases it."),
                ("Rate limiting, lockout and session expiry", "SHIPPED", "Reduces credential stuffing and token replay."),
                ("AI guardrails: advisory-only, redacted context, audited prompts", "SHIPPED", "The model cannot approve, cache, push or roll back; it never receives credentials."),
            ],
        ),
    ];
    for (group, rows) in groups {
        ui.add_space(4.0);
        ui.label(theme::bold(group.to_uppercase(), 8.0, p.dim));
        ui.add_space(2.0);
        for (title, status, detail) in rows {
            ui.horizontal_top(|ui| {
                let (fg, bg) = match *status {
                    "SHIPPED" => (p.accent, p.accent_dark),
                    "NEXT" => (p.amber, p.amber_dark),
                    _ => (p.blue, p.blue_dark),
                };
                widgets::badge(ui, status, fg, bg);
                ui.add_space(3.0);
                ui.vertical(|ui| {
                    ui.label(theme::bold(*title, 9.2, p.text));
                    ui.add_space(-1.0);
                    ui.add(egui::Label::new(theme::text(*detail, 8.3, p.muted)).wrap());
                });
            });
            ui.add_space(3.0);
        }
    }
}

fn threat_card(ui: &mut Ui) {
    let p = theme::c();
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Warning, p.amber);
        ui.add_space(2.0);
        ui.label(theme::bold("Threat model", 13.0, p.text));
    });
    ui.add_space(3.0);
    for (attack, control) in [
        ("Stolen enrollment token", "One-use, short expiry, bound to a ring; revoke the token and its certificate."),
        ("Malicious upstream package", "Hash pinning, signed manifest, staging-server review before air-gap export."),
        ("Compromised control plane", "mTLS, least-privilege DB role, off-box audit, master key outside the database."),
        ("Rogue operator", "RBAC, audit trail, next: dual approval and session recording for Production."),
        ("Prompt injection in a package name", "Treat package text as data, allow-list tools, advisory-only model, no secrets in context."),
        ("Ransomware on the cache disk", "Immutable/off-box backup, restore drill, cache rebuild from upstream, signed manifests."),
    ] {
        ui.add_space(3.0);
        ui.label(theme::bold(attack, 9.0, p.text));
        ui.add(egui::Label::new(theme::text(control, 8.2, p.muted)).wrap());
    }
}

fn next_steps(ui: &mut Ui) {
    let p = theme::c();
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
        widgets::paint_icon(ui.painter(), r, Icon::Check, p.accent);
        ui.add_space(2.0);
        ui.label(theme::bold("A 30-day trust plan", 13.0, p.text));
    });
    ui.add_space(3.0);
    for (index, step) in [
        "Run a restore drill and record the recovery time.",
        "Publish the agent SBOM and sign the release artifacts.",
        "Add dual approval for Production pushes.",
        "Export audit logs to a write-once store.",
        "Pen-test enrollment, bundle import and the AI endpoint.",
        "Write a one-page shared-responsibility model for customers.",
    ]
    .iter()
    .enumerate()
    {
        ui.horizontal_top(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::new(16.0, 16.0), Sense::hover());
            ui.painter()
                .circle_filled(r.center(), 7.0, if index == 0 { p.accent } else { p.panel_alt });
            ui.painter().text(
                r.center(),
                egui::Align2::CENTER_CENTER,
                (index + 1).to_string(),
                theme::bold_font(7.4),
                if index == 0 { p.on_accent } else { p.muted },
            );
            ui.add_space(2.0);
            ui.add(egui::Label::new(theme::text(*step, 8.7, p.text_soft)).wrap());
        });
        ui.add_space(4.0);
    }
}

fn market(ui: &mut Ui, page_w: f32) {
    let p = theme::c();
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(theme::bold("Who else is in this market", 13.5, p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::badge(ui, "PUBLIC INFO · VERIFY TERMS", p.amber, p.amber_dark);
            });
        });
        ui.add_space(2.0);
        ui.label(theme::text(
            "The pattern is clear: security scanning and OS patching are already free or bundled; the paid market sells convenience, cloud hosting and enterprise controls. A self-hosted, cross-platform, air-gap-ready console with no endpoint tax is a real gap.",
            9.2,
            p.muted,
        ));
        ui.add_space(8.0);
        let rows: [(&str, &str, &str, &str, &str); 12] = [
            ("WSUS", "Bundled", "On-prem Windows", "Windows OS/.NET patching, no Linux/macOS", "Cross-OS, VAPT, ring orchestration, air-gap bundles"),
            ("Wazuh", "Open source + paid", "Self-host / cloud", "SIEM, XDR, file integrity, SCA", "Patch execution depth and maintenance windows"),
            ("Fleet", "Open source + paid", "Self-host / cloud", "osquery inventory, policy, vulnerability", "Cross-platform patch install/rollback"),
            ("Tactical RMM", "Open source + paid", "Self-host / hosted", "Remote management, scripts, alerts", "Verified patch cache and VAPT depth"),
            ("Action1", "Commercial free tier", "Cloud", "Patch + vulnerability, 200 free endpoints", "No self-host, no air-gap"),
            ("NinjaOne", "Commercial", "Cloud", "RMM + patching + backup", "Self-host, no per-endpoint lock-in"),
            ("Automox", "Commercial", "Cloud", "Patch automation and policy", "Air-gapped / offline-first operation"),
            ("ManageEngine", "Commercial", "Cloud/on-prem", "Broad OS patching, third-party apps", "Open source and no vendor licence"),
            ("Ivanti", "Commercial", "Cloud/on-prem", "Enterprise patch + exposure", "Transparent pricing and community edition"),
            ("Landscape", "Free with Ubuntu Pro", "Self-host/cloud", "Ubuntu estate management", "Windows/macOS and mixed fleets"),
            ("Munki", "Open source", "Self-host", "macOS software deployment", "OS patching and cross-platform orchestration"),
            ("unattended-upgrades", "Open source", "Endpoint-local", "Debian/Ubuntu security updates", "Fleet visibility, approval and rollback"),
        ];
        egui::ScrollArea::horizontal()
            .id_salt("market-table-h")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let min_w = 900.0_f32.max(page_w - 40.0);
                ui.set_min_width(min_w);
                let cols = [min_w * 0.15, min_w * 0.16, min_w * 0.15, min_w * 0.25, min_w * 0.29];
                widgets::table_header(
                    ui,
                    &[
                        ("PRODUCT", cols[0]),
                        ("MODEL", cols[1]),
                        ("HOSTING", cols[2]),
                        ("STRONG AT", cols[3]),
                        ("WHERE OPENPATCH DIFFERS", cols[4]),
                    ],
                );
                for (i, (product, model, hosting, strong, differs)) in rows.iter().enumerate() {
                    widgets::row(ui, ("market", i), 31.0, false, |ui| {
                        widgets::cell_text(ui, cols[0], *product, 9.0, p.text);
                        widgets::cell_text(ui, cols[1], *model, 8.5, p.text_soft);
                        widgets::cell_text(ui, cols[2], *hosting, 8.5, p.muted);
                        widgets::cell_text(ui, cols[3], *strong, 8.5, p.muted);
                        widgets::cell_text(ui, cols[4], *differs, 8.5, p.accent);
                    });
                }
            });
        ui.add_space(6.0);
        ui.label(theme::text(
            "Directionally accurate as of this build; licensing and free-tier limits change. Use this as a starting point for a procurement conversation, not as legal advice.",
            8.0,
            p.dim,
        ));
    });
}

fn sustainability(ui: &mut Ui, page_w: f32) {
    let p = theme::c();
    let cards: [(&str, &str, &[&str]); 4] = [
        (
            "What stays free",
            "The safety core is never paywalled.",
            &[
                "Server, agent and desktop console",
                "mTLS, RBAC, audit and air-gap bundles",
                "Patch approval, cache, rollout and rollback",
                "VAPT feeds, CIS checks and CSV reports",
                "Security fixes and schema migrations",
                "No endpoint count limit",
            ],
        ),
        (
            "How to fund it",
            "Sell convenience, not safety.",
            &[
                "Support and response-time SLAs",
                "Managed hosting or private-cloud operations",
                "Training, certification and runbooks",
                "Sponsored features and public roadmap votes",
                "Integration and migration services",
                "Compliance evidence packages",
            ],
        ),
        (
            "Open-core boundary",
            "Draw the line where enterprises need scale.",
            &[
                "Never: agent, patching, rollback, audit export",
                "Never: security fixes or CVE data",
                "Optional: SSO/OIDC and SCIM",
                "Optional: HA orchestration and WORM retention",
                "Optional: vendor/SIEM connectors",
                "Optional: 24/7 support and named engineers",
            ],
        ),
        (
            "For enterprises",
            "Self-host first, no surprise egress.",
            &[
                "Reference architecture and hardening guide",
                "SBOM, signed releases and provenance",
                "Backup/restore and DR runbook",
                "Air-gap import verification procedure",
                "Shared-responsibility and data-flow map",
                "Paid pilot with a measurable exit criteria",
            ],
        ),
    ];
    let two_col = page_w >= 940.0;
    if two_col {
        for pair in cards.chunks(2) {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (index, (title, subtitle, items)) in pair.iter().enumerate() {
                    let width = if index == 0 {
                        (page_w * 0.5).floor() - 6.0
                    } else {
                        ui.available_width()
                    };
                    widgets::panel(ui, Vec2::new(width, 246.0), |ui| {
                        value_card(ui, title, subtitle, items);
                    });
                    if index == 0 {
                        ui.add_space(12.0);
                    }
                }
            });
            ui.add_space(12.0);
        }
    } else {
        for (title, subtitle, items) in cards {
            widgets::card(ui, |ui| value_card(ui, title, subtitle, items));
            ui.add_space(12.0);
        }
    }
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
            widgets::paint_icon(ui.painter(), r, Icon::Globe, p.blue);
            ui.add_space(2.0);
            ui.label(theme::bold("A simple covenant", 13.0, p.text));
        });
        ui.add_space(3.0);
        ui.label(theme::text(
            "If a feature is required to patch safely, it is in the open core. If a feature helps a large organisation operate at scale, it can be a paid service. That keeps a solo admin and a 50,000-endpoint enterprise on the same security baseline.",
            9.4,
            p.text_soft,
        ));
    });
}

fn value_card(ui: &mut Ui, title: &str, subtitle: &str, items: &[&str]) {
    let p = theme::c();
    ui.label(theme::bold(title, 12.5, p.text));
    ui.add_space(1.0);
    ui.label(theme::text(subtitle, 8.8, p.muted));
    ui.add_space(6.0);
    for item in items {
        ui.horizontal_top(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
            widgets::paint_icon(ui.painter(), r, Icon::Check, p.accent);
            ui.add_space(1.0);
            ui.add(egui::Label::new(theme::text(*item, 8.8, p.text_soft)).wrap());
        });
        ui.add_space(2.0);
    }
}

fn roadmap(ui: &mut Ui, page_w: f32) {
    let p = theme::c();
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(theme::bold("Roadmap, in public", 13.5, p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::badge(ui, "NO DATES PROMISED", p.amber, p.amber_dark);
            });
        });
        ui.add_space(2.0);
        ui.label(theme::text(
            "The order is deliberate: make the current promise provable before adding surface area. Every item names the risk it retires.",
            9.0,
            p.muted,
        ));
    });
    ui.add_space(12.0);
    let columns: [(&str, &str, &[(&str, &str)]); 3] = [
        (
            "Now",
            "Available in this build",
            &[
                ("Instant light/dark console", "Operator comfort without a restart."),
                ("AI copilot with local/API routing", "Triage and drafting without write access."),
                ("mTLS, RBAC and append-only audit", "Identity and accountability."),
                ("Signed air-gap export/import", "Offline operation you can verify."),
                ("Ring rollout, pause and rollback", "Contain a bad batch early."),
                ("Trust & market view", "Makes the security posture inspectable."),
            ],
        ),
        (
            "Next",
            "Next 1–2 quarters",
            &[
                ("Signed releases + SBOM", "Supply-chain provenance."),
                ("SSO/OIDC + SCIM", "Remove local accounts as the root of trust."),
                ("Dual approval for Production", "Insider-risk and mistake containment."),
                ("Backup/restore + DR drill", "Recoverability, not just backups."),
                ("WORM audit export", "A compromised server cannot rewrite history."),
                ("Prompt-injection regression suite", "Keep model features from weakening policy."),
            ],
        ),
        (
            "Later",
            "Design work needed",
            &[
                ("HA control plane and Postgres RLS", "Scale without a single point of failure."),
                ("Signed Windows/macOS installers", "Installer trust at the OS boundary."),
                ("SBOM ingest (CycloneDX/SPDX)", "Match vulnerabilities to real components."),
                ("CIS benchmark packs per OS", "Deeper hardening coverage."),
                ("SIEM and ticketing connectors", "Fit existing operations."),
                ("Policy-as-code and drift detection", "Make configuration review continuous."),
            ],
        ),
    ];
    if page_w >= 960.0 {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for (index, (title, subtitle, items)) in columns.iter().enumerate() {
                let width = if index < 2 {
                    (page_w / 3.0).floor() - 8.0
                } else {
                    ui.available_width()
                };
                let (fg, bg) = match index {
                    0 => (p.accent, p.accent_dark),
                    1 => (p.blue, p.blue_dark),
                    _ => (p.purple, p.purple_dark),
                };
                widgets::panel(ui, Vec2::new(width, 388.0), |ui| {
                    ui.horizontal(|ui| {
                        ui.label(theme::bold(*title, 12.5, p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            widgets::badge(ui, &subtitle.to_uppercase(), fg, bg);
                        });
                    });
                    ui.add_space(5.0);
                    for (item, risk) in items.iter() {
                        ui.horizontal_top(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 2.5, fg);
                            ui.add_space(1.0);
                            ui.vertical(|ui| {
                                ui.label(theme::bold(item.to_string(), 9.2, p.text));
                                ui.add_space(-1.0);
                                ui.add(egui::Label::new(theme::text(risk.to_string(), 8.2, p.muted)).wrap());
                            });
                        });
                        ui.add_space(5.0);
                    }
                });
                if index < 2 {
                    ui.add_space(12.0);
                }
            }
        });
    } else {
        for (title, subtitle, items) in columns {
            widgets::card(ui, |ui| {
                ui.label(theme::bold(title, 12.5, p.text));
                ui.label(theme::text(subtitle, 8.6, p.muted));
                ui.add_space(4.0);
                for &(item, risk) in items {
                    ui.label(theme::bold(item.to_string(), 9.2, p.text));
                    ui.label(theme::text(risk.to_string(), 8.2, p.muted));
                    ui.add_space(3.0);
                }
            });
            ui.add_space(12.0);
        }
    }
}
