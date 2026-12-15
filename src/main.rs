#![forbid(unsafe_code)]

use std::env;
use std::io::Read;
#[cfg(unix)]
use std::path::Path;
use std::process::ExitCode;

use auracube_pqc::{
    execute_v5_pqc_cli, format_cli_error_json, BINARY_COPYRIGHT, CRATE_VERSION, PQC_ALG_ID,
    PQC_ARCHIVE_ALG_ID, PQC_BUILD_PROVENANCE_STAMP, PQC_RELEASE_LABEL, PQC_SIG_ID,
};

fn print_usage() {
    println!(
        "\
{CRATE_VERSION} ({PQC_RELEASE_LABEL}) - Mandatory NIST FIPS 203/204/205 Pure-Rust Post-Quantum Cryptography CLI
{BINARY_COPYRIGHT}
Algorithms: {PQC_ALG_ID} | {PQC_SIG_ID} | {PQC_ARCHIVE_ALG_ID}
Build Provenance: {PQC_BUILD_PROVENANCE_STAMP}

USAGE:
  auracube-pqc <keygen-kem | hybrid-seal | hybrid-open | keygen-sign | hybrid-sign | hybrid-verify | keygen-slh | sign-slh | verify-slh>
  auracube-pqc serve-unix --socket <PATH>
  auracube-pqc --health
  auracube-pqc --run-acvp-selftest [--out <PATH>]
  auracube-pqc --version
  auracube-pqc --help"
    );
}

fn parse_optional_out_flag(rest: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--out" {
            if let Some(val) = rest.get(i + 1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                return Some(val.to_string());
            }
        } else if let Some(val) = arg.strip_prefix("--out=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        i += 1;
    }
    None
}

fn parse_socket_flag(rest: &[String]) -> Result<String, String> {
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--socket" {
            i += 1;
            let val = rest
                .get(i)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing value for --socket <PATH>".to_string())?;
            return Ok(val.to_string());
        }
        if let Some(val) = arg.strip_prefix("--socket=") {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err("empty value for --socket=<PATH>".to_string());
            }
            return Ok(trimmed.to_string());
        }
        i += 1;
    }
    Err("missing required --socket <PATH> argument for serve-unix".to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(first) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    if matches!(first, "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if matches!(first, "-V" | "--version") {
        println!("{CRATE_VERSION}");
        return ExitCode::SUCCESS;
    }
    if matches!(first, "--health" | "health") {
        return match auracube_pqc::selftest::health_report_json() {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                println!("{}", format_cli_error_json("health", &err));
                ExitCode::FAILURE
            }
        };
    }
    if matches!(first, "--run-acvp-selftest" | "run-acvp-selftest") {
        return match auracube_pqc::selftest::run_acvp_selftest_transcript_json() {
            Ok(json) => {
                if let Some(out_path) = parse_optional_out_flag(&args[1..]) {
                    if let Some(parent) = std::path::Path::new(&out_path).parent() {
                        if !parent.as_os_str().is_empty() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                    }
                    if let Err(err) = std::fs::write(&out_path, format!("{json}\n")) {
                        println!(
                            "{}",
                            format_cli_error_json(
                                "run-acvp-selftest",
                                &format!("failed writing ACVP transcript to {out_path}: {err}"),
                            )
                        );
                        return ExitCode::FAILURE;
                    }
                }
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                println!("{}", format_cli_error_json("run-acvp-selftest", &err));
                ExitCode::FAILURE
            }
        };
    }

    // Allow both `auracube-pqc <subcmd>` and `auracube-pqc pqc <subcmd>` seamlessly.
    let (subcmd, rest_args) = if first == "pqc" {
        match args.get(1).map(String::as_str) {
            Some("-h" | "--help" | "help") => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            Some(s) => (s, &args[2..]),
            None => {
                print_usage();
                return ExitCode::from(2);
            }
        }
    } else {
        (first, &args[1..])
    };

    if subcmd == "serve-unix" {
        let socket_path = match parse_socket_flag(rest_args) {
            Ok(p) => p,
            Err(err) => {
                println!("{}", format_cli_error_json("serve-unix", &err));
                return ExitCode::from(2);
            }
        };
        #[cfg(unix)]
        {
            return match auracube_pqc::unix_ipc::serve_unix_socket(Path::new(&socket_path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    println!("{}", format_cli_error_json("serve-unix", &err));
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(not(unix))]
        {
            let _ = socket_path;
            println!(
                "{}",
                format_cli_error_json(
                    "serve-unix",
                    "serve-unix persistent Unix-socket IPC is supported on Unix platforms only",
                )
            );
            return ExitCode::FAILURE;
        }
    }

    let mut stdin_buf = String::new();
    let should_read_stdin = !matches!(subcmd, "keygen-kem" | "keygen-sign" | "keygen-slh")
        || !std::io::IsTerminal::is_terminal(&std::io::stdin());
    if should_read_stdin {
        let _ = std::io::stdin().read_to_string(&mut stdin_buf);
    }

    match execute_v5_pqc_cli(subcmd, &stdin_buf) {
        Ok(out_json) => {
            println!("{out_json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!("{}", format_cli_error_json(subcmd, &err));
            ExitCode::FAILURE
        }
    }
}
