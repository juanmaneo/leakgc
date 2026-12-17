//! The command line: options for the run, then the command to supervise (P7).
//!
//! ```text
//! leakgc [--report-only] [--collect-every N] [--] <command> [args...]
//! ```
//!
//! Options stop at the first argument that does not start with `-`, or at
//! `--`. Everything after that belongs to the command, so `leakgc wine game.exe
//! --report-only` passes `--report-only` to Wine. The parser is pure: it reads
//! no environment and prints nothing.

use std::ffi::OsString;

use crate::monitor::Settings;

/// The usage text, one line per entry.
pub const USAGE: [&str; 6] = [
    "usage: leakgc [options] [--] <command> [args...]",
    "example: leakgc wine game.exe",
    "options:",
    "  --report-only        check and report, but never free anything",
    "  --collect-every N    check for leaks every N allocations (default 64, 0 checks at every trapped call)",
    "  -h, --help           print this text",
];

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cli {
    /// Supervise `command` (its first item is the program) with `settings`.
    Run {
        settings: Settings,
        command: Vec<OsString>,
    },
    /// Print the usage text and exit with 0.
    Help,
    /// The command line is wrong. The text says why. The caller prints it with
    /// the usage text and exits with 2.
    Invalid(String),
}

/// Reads the arguments after the program name.
pub fn parse(args: &[OsString]) -> Cli {
    let mut settings = Settings::default();
    let mut rest = args.iter();
    let mut command = Vec::new();
    while let Some(arg) = rest.next() {
        // An argument that is not UTF-8 cannot be an option, so it starts the command.
        let Some(text) = arg.to_str().filter(|text| text.starts_with('-')) else {
            command.push(arg.clone());
            break;
        };
        match text {
            "--" => {
                command.extend(rest.next().cloned());
                break;
            }
            "-h" | "--help" => return Cli::Help,
            "--report-only" => settings.free = false,
            "--collect-every" => {
                let Some(value) = rest.next() else {
                    return Cli::Invalid("--collect-every needs a number".to_string());
                };
                match count(&value.to_string_lossy()) {
                    Ok(every) => settings.collect_every = every,
                    Err(message) => return Cli::Invalid(message),
                }
            }
            _ => match text.strip_prefix("--collect-every=") {
                Some(value) => match count(value) {
                    Ok(every) => settings.collect_every = every,
                    Err(message) => return Cli::Invalid(message),
                },
                None => return Cli::Invalid(format!("unknown option {text}")),
            },
        }
    }
    if command.is_empty() {
        return Cli::Invalid("no command given".to_string());
    }
    command.extend(rest.cloned());
    Cli::Run { settings, command }
}

/// A `--collect-every` value.
fn count(text: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("--collect-every needs a whole number, not {text:?}"))
}
