mod api;
mod app;
mod ldap;
mod localenv;
mod model;
mod stack;
mod theme;
mod views;
mod widgets;

use app::App;
use eframe::egui::ViewportBuilder;
use std::path::PathBuf;

fn main() -> eframe::Result<()> {
    let mut screenshot: Option<PathBuf> = None;
    let mut start_tab: Option<String> = None;
    let mut start_node: Option<usize> = None;
    let mut api_url: Option<String> = None;
    let mut api_token: Option<String> = None;
    let mut auto_discover = false;
    let mut size: Option<[f32; 2]> = None;
    let mut zoom: Option<f32> = None;
    let mut demo_nodes: Option<usize> = None;
    let mut scroll_bottom = false;
    let mut open_notifications = false;
    let mut deploy_preview = false;
    let mut deploy_tab: Option<usize> = None;
    let mut initial_search: Option<String> = None;
    let mut start_node_tab: Option<String> = None;
    let mut dark_theme = true;
    let mut trust_tab: Option<usize> = None;
    let mut ai_sample = false;
    let mut api_panel = false;
    let mut api_help = false;
    let mut api_note = false;
    let mut empty = false;
    let mut direct_test = false;
    let mut ad_fill = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--screenshot" {
            if let Some(path) = args.next() {
                screenshot = Some(PathBuf::from(path));
            }
        } else if arg == "--size" {
            if let Some(value) = args.next() {
                if let Some((w, h)) = value.split_once('x').or_else(|| value.split_once('X')) {
                    if let (Ok(w), Ok(h)) = (w.parse::<f32>(), h.parse::<f32>()) {
                        size = Some([w.max(960.0), h.max(640.0)]);
                    }
                }
            }
        } else if arg == "--zoom" {
            zoom = args
                .next()
                .and_then(|value| value.parse::<f32>().ok())
                .filter(|value| *value >= 0.5 && *value <= 3.0);
        } else if arg == "--demo-nodes" {
            demo_nodes = args.next().and_then(|value| value.parse::<usize>().ok());
        } else if arg == "--scroll-bottom" {
            scroll_bottom = true;
        } else if arg == "--notifications" {
            open_notifications = true;
        } else if arg == "--deploy-preview" {
            // Verification helper: load sample AD rows, select the hosts that
            // still need an agent, and generate a demo deployment plan.
            deploy_preview = true;
        } else if arg == "--deploy-tab" {
            deploy_tab = args.next().and_then(|value| value.parse().ok());
        } else if arg == "--search" {
            initial_search = args.next();
        } else if arg == "--node-tab" {
            start_node_tab = args.next();
        } else if arg == "--tab" {
            start_tab = args.next();
        } else if arg == "--node" {
            start_node = args.next().and_then(|value| value.parse().ok());
        } else if arg == "--api" {
            api_url = Some(args.next().unwrap_or_default());
        } else if arg == "--api-token" {
            api_token = args.next();
        } else if arg == "--discover" {
            // Optional: after the first live snapshot, run one AD computer
            // discovery with whatever bind account/password is in the panel.
            auto_discover = true;
        } else if arg == "--theme" {
            if let Some(value) = args.next() {
                dark_theme = !value.eq_ignore_ascii_case("light");
            }
        } else if arg == "--trust-tab" {
            trust_tab = args.next().and_then(|value| value.parse::<usize>().ok());
        } else if arg == "--ai-sample" {
            ai_sample = true;
        } else if arg == "--api-panel" {
            // Verification helper: open the connect panel on launch.
            api_panel = true;
        } else if arg == "--api-help" {
            // Verification helper: open the "where do I get the token" card.
            api_help = true;
        } else if arg == "--api-note" {
            // Verification helper: preview the post-Generate guidance box.
            api_note = true;
        } else if arg == "--empty" {
            // Verification helper: clear the sample fleet.
            empty = true;
        } else if arg == "--direct-test" {
            // Verification helper: test the directory directly from the app
            // with an anonymous bind (no credential is ever embedded here).
            direct_test = true;
        } else if arg == "--ad-fill" {
            // Verification helper: press the quick-start "fill" action and
            // scroll to the directory form, exactly as a first-time operator
            // would, without needing to click during a capture.
            ad_fill = true;
        }
    }
    let capture = screenshot.is_some();

    let mut viewport = ViewportBuilder::default()
        .with_title("OpenPatch — Patch & Vulnerability Console")
        .with_inner_size(size.unwrap_or([1440.0, 900.0]))
        .with_min_inner_size([1180.0, 760.0]);
    if capture {
        // Draw without stealing focus from whatever the person is doing.
        // A requested size (used by layout verification) is honoured exactly;
        // otherwise the capture fills the display like the shipped checks.
        viewport = viewport.with_active(false);
        if size.is_none() {
            viewport = viewport.with_fullscreen(true);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if capture {
            viewport = viewport.with_window_level(eframe::egui::WindowLevel::AlwaysOnBottom);
        }
    }

    #[allow(unused_mut)]
    let mut native = eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Glow,
        centered: true,
        ..Default::default()
    };

    #[cfg(target_os = "macos")]
    if capture {
        native.event_loop_builder = Some(Box::new(|builder| {
            use winit::platform::macos::EventLoopBuilderExtMacOS;
            builder.with_activate_ignoring_other_apps(false);
        }));
    }

    eframe::run_native(
        "OpenPatch",
        native,
        Box::new(move |cc| {
            let mut app = App::new(
                cc,
                screenshot.clone(),
                start_tab.as_deref(),
                start_node,
                api_url.clone(),
                api_token.clone(),
                auto_discover,
                demo_nodes,
                zoom,
                scroll_bottom,
                initial_search,
                start_node_tab,
                open_notifications,
                deploy_preview,
                deploy_tab,
                dark_theme,
            );
            if let Some(tab) = trust_tab {
                app.trust_tab = tab.min(3);
            }
            if ai_sample {
                app.run_copilot(&cc.egui_ctx, true);
            }
            if api_panel {
                app.api_panel_open = true;
            }
            if api_help {
                app.api_help_open = true;
                app.api_panel_open = true;
            }
            if api_note {
                app.api_help_open = true;
                app.api_panel_open = true;
                app.api_token_note = Some(
                    "Saved OPENPATCH_ADMIN_TOKEN to app/.env and copied it. Restart the server so it reads the new value, then press Connect. The variable is now in the file — no manual paste is needed."
                        .into(),
                );
            }
            if empty {
                app.go_empty(&cc.egui_ctx);
            }
            if direct_test {
                // An anonymous RootDSE read proves connectivity without
                // putting any account or password in the build.
                app.data.directory.bind_dn.clear();
                app.tab = app::Tab::Deploy;
                app.test_directory(&cc.egui_ctx);
            }
            if ad_fill {
                app.data.directory.host = "192.0.2.10".into();
                app.data.directory.port = 389;
                app.data.directory.use_tls = false;
                app.data.directory.bind_dn = "svc-openpatch@example.com".into();
                app.data.directory.base_dn = "DC=example,DC=com".into();
                app.data.directory.computer_filter = "(objectCategory=computer)".into();
                app.tab = app::Tab::Deploy;
                app.focus_directory = true;
            }
            Ok(Box::new(app))
        }),
    )
}
