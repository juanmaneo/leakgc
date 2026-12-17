//! leakgc: a Valgrind-style leak launcher. `leakgc wine game.exe` runs the
//! command under supervision. The supervisor traces the memory system calls
//! and passes everything else through to the real kernel. Wine is an argument,
//! not a dependency, so the real Wine and the Rust port both work.
//!
//! The supervisor starts the target through a stub (`leakgc __stub ...`) that
//! installs the trap filter before the target runs. See PLAN.md.

use std::ffi::OsString;

use leakgc::cli::{self, Cli, USAGE};
use leakgc::{stub, supervisor};

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = match args.split_first() {
        Some((first, rest)) if first == "__stub" => stub::run_stub(rest),
        _ => match cli::parse(&args) {
            Cli::Run { settings, command } => supervisor::supervise(&command, settings),
            Cli::Help => {
                println!("{}", USAGE.join("\n"));
                0
            }
            Cli::Invalid(message) => {
                if !args.is_empty() {
                    eprintln!("leakgc: {message}");
                }
                eprintln!("{}", USAGE.join("\n"));
                2
            }
        },
    };
    std::process::exit(code);
}
