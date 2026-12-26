//! `david-browser JOB.json`: runs a [`david_browser::Job`] and prints its report.

use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: david-browser JOB.json");
        return ExitCode::from(2);
    };
    if path == "--version" {
        println!("david-browser {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let job: david_browser::Job = match std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(job) => job,
        Err(e) => {
            eprintln!("the job could not be read: {e}");
            return ExitCode::from(2);
        }
    };
    let report = david_browser::run(&job);
    println!("{}", report.to_json());
    if report.error.is_none() && report.steps.iter().all(|s| s.ok) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
