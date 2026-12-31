//! Minimal, single-purpose UAC helper binary (`dclutr-elevated`).
//! Communicates exclusively over a user-SID DACL-secured Windows Named Pipe and exits promptly.

mod pipe;
mod protocol;

use std::process::ExitCode;

use dclutr_safety::is_protected_path;

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
    }
    None
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().map(String::as_str) == Some("--serve") {
        let Some(pipe_name) = parse_arg(&args, "--pipe") else {
            eprintln!("missing --pipe <\\\\.\\pipe\\dclutr-...>");
            return ExitCode::FAILURE;
        };
        let Some(parent_pid) = parse_arg(&args, "--parent-pid").and_then(|s| s.parse::<u32>().ok())
        else {
            eprintln!("missing or invalid --parent-pid <pid>");
            return ExitCode::FAILURE;
        };
        let Some(user_sid) = parse_arg(&args, "--user-sid") else {
            eprintln!("missing --user-sid <S-1-5-...>");
            return ExitCode::FAILURE;
        };

        #[cfg(windows)]
        {
            return match pipe::serve_single_session(&pipe_name, parent_pid, &user_sid) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("dclutr-elevated error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(not(windows))]
        {
            let _ = (pipe_name, parent_pid, user_sid);
            eprintln!("dclutr-elevated requires Windows");
            return ExitCode::FAILURE;
        }
    }

    let sample_blocked = is_protected_path(r"C:\Windows\System32");
    println!(
        "dclutr-elevated v{} (protocol v{}; safety denylist active={sample_blocked})",
        env!("CARGO_PKG_VERSION"),
        protocol::IPC_PROTOCOL_VERSION
    );
    println!(
        "Note: launched on demand by Dclutr.exe with --serve --pipe <name> --parent-pid <pid> --user-sid <sid>."
    );
    ExitCode::SUCCESS
}
