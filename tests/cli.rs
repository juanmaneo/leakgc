//! The command-line parser: options before the command, the command untouched.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

use leakgc::cli::{Cli, parse};
use leakgc::monitor::Settings;

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn run(settings: Settings, command: &[&str]) -> Cli {
    Cli::Run {
        settings,
        command: args(command),
    }
}

fn invalid(list: &[&str]) -> String {
    match parse(&args(list)) {
        Cli::Invalid(message) => message,
        other => panic!("expected an invalid command line, got {other:?}"),
    }
}

#[test]
fn a_bare_command_runs_with_the_default_settings() {
    assert_eq!(
        parse(&args(&["wine", "game.exe"])),
        run(Settings::default(), &["wine", "game.exe"])
    );
}

#[test]
fn report_only_turns_freeing_off() {
    let settings = Settings {
        free: false,
        ..Settings::default()
    };
    assert_eq!(
        parse(&args(&["--report-only", "wine", "game.exe"])),
        run(settings, &["wine", "game.exe"])
    );
}

#[test]
fn collect_every_takes_a_separate_value() {
    let settings = Settings {
        collect_every: 7,
        ..Settings::default()
    };
    assert_eq!(
        parse(&args(&["--collect-every", "7", "prog"])),
        run(settings, &["prog"])
    );
}

#[test]
fn collect_every_takes_an_equals_value() {
    let settings = Settings {
        collect_every: 0,
        ..Settings::default()
    };
    assert_eq!(
        parse(&args(&["--collect-every=0", "prog"])),
        run(settings, &["prog"])
    );
}

#[test]
fn options_combine_in_any_order() {
    let settings = Settings {
        collect_every: 9,
        free: false,
    };
    assert_eq!(
        parse(&args(&["--collect-every=9", "--report-only", "prog"])),
        run(settings, &["prog"])
    );
}

#[test]
fn options_after_the_command_belong_to_the_command() {
    assert_eq!(
        parse(&args(&["wine", "game.exe", "--report-only", "-h"])),
        run(
            Settings::default(),
            &["wine", "game.exe", "--report-only", "-h"]
        )
    );
}

#[test]
fn a_double_dash_starts_a_command_that_looks_like_an_option() {
    assert_eq!(
        parse(&args(&["--report-only", "--", "--odd", "x"])),
        run(
            Settings {
                free: false,
                ..Settings::default()
            },
            &["--odd", "x"]
        )
    );
}

#[test]
fn a_double_dash_alone_is_not_a_command() {
    assert_eq!(invalid(&["--"]), "no command given");
}

#[test]
fn a_command_that_is_not_utf8_starts_the_command() {
    let raw = OsString::from_vec(b"-\xff".to_vec());

    assert_eq!(
        parse(&[raw.clone(), OsString::from("a")]),
        Cli::Run {
            settings: Settings::default(),
            command: vec![raw, OsString::from("a")],
        }
    );
}

#[test]
fn help_is_recognised_in_both_spellings() {
    assert_eq!(parse(&args(&["-h"])), Cli::Help);
    assert_eq!(parse(&args(&["--report-only", "--help"])), Cli::Help);
}

#[test]
fn no_arguments_and_options_only_are_missing_a_command() {
    assert_eq!(invalid(&[]), "no command given");
    assert_eq!(invalid(&["--report-only"]), "no command given");
}

#[test]
fn an_unknown_option_is_refused() {
    assert_eq!(invalid(&["--bogus", "prog"]), "unknown option --bogus");
    assert_eq!(invalid(&["-x", "prog"]), "unknown option -x");
}

#[test]
fn collect_every_without_a_value_is_refused() {
    assert_eq!(
        invalid(&["--collect-every"]),
        "--collect-every needs a number"
    );
}

#[test]
fn collect_every_that_is_not_a_whole_number_is_refused() {
    let expected = "--collect-every needs a whole number, not \"many\"";
    assert_eq!(invalid(&["--collect-every", "many", "prog"]), expected);
    assert_eq!(invalid(&["--collect-every=many", "prog"]), expected);
    assert!(invalid(&["--collect-every=-1", "prog"]).contains("whole number"));
    assert!(invalid(&["--collect-every=", "prog"]).contains("whole number"));
    assert!(invalid(&["--collect-every=1.5", "prog"]).contains("whole number"));
    assert!(invalid(&["--collect-every=18446744073709551616", "prog"]).contains("whole number"));
}

#[test]
fn collect_every_rejects_a_non_utf8_value_without_panicking() {
    let raw = OsString::from_vec(vec![0xff]);
    let result = parse(&[
        OsString::from("--collect-every"),
        raw,
        OsString::from("prog"),
    ]);
    assert!(matches!(result, Cli::Invalid(message) if message.contains("whole number")));
}
