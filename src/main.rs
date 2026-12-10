//! Automated check entry point for OpenPatch.
//!
//! OpenPatch is a web application: the dashboard and API are served by the Go
//! server on :3000. This binary is not a desktop client. It exists so CI and
//! screenshot tooling that expect a native program can start the project and
//! take its picture. With `--screenshot <file.png>` it asks the real server to
//! render the dashboard; otherwise it opens the dashboard in the browser.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn server_path() -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        // target/debug/openpatch-check -> target/debug -> target -> app
        if let Some(app) = exe.parent().and_then(Path::parent).and_then(Path::parent) {
            candidates.push(app.join("openpatch-server"));
        }
    }
    candidates.push(PathBuf::from("openpatch-server"));
    candidates.push(PathBuf::from("../openpatch-server"));
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("openpatch-server"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let server = server_path();

    if args.iter().any(|arg| arg == "--screenshot" || arg.starts_with("--screenshot=")) {
        let mut forwarded = Vec::new();
        for arg in &args {
            if let Some(path) = arg.strip_prefix("--screenshot=") {
                forwarded.push("--screenshot".to_string());
                forwarded.push(path.to_string());
            } else {
                forwarded.push(arg.clone());
            }
        }
        return match Command::new(&server).args(&forwarded).status() {
            Ok(status) if status.success() => ExitCode::SUCCESS,
            Ok(status) => {
                eprintln!(
                    "openpatch-check: {} exited with {}",
                    server.display(),
                    status
                );
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!(
                    "openpatch-check: cannot start {} ({}); run `make` first",
                    server.display(),
                    error
                );
                ExitCode::FAILURE
            }
        };
    }

    let url = env::var("OPENPATCH_URL").unwrap_or_else(|_| "http://localhost:3000".to_string());
    println!("OpenPatch dashboard: {url}");
    let _ = Command::new("xdg-open").arg(&url).status();
    ExitCode::SUCCESS
}
