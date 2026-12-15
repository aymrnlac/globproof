use std::env;
use std::fs;
use std::process::ExitCode;

use globproof::automata::DEFAULT_STATE_CAP;
use globproof::glob::Format;
use globproof::rules::{check_content, diff_content, CheckReport, DiffReport, HazardKind};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(ExitCode::SUCCESS);
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("globproof {}", env!("CARGO_PKG_VERSION"));
        return Ok(ExitCode::SUCCESS);
    }

    let cmd = args[0].as_str();
    let mut format_opt: Option<Format> = None;
    let mut json = false;
    let mut max_states = DEFAULT_STATE_CAP;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(ExitCode::SUCCESS);
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--format" | "-f" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --format".to_string())?;
                format_opt = Format::parse_flag(val)?;
                i += 2;
            }
            "--max-states" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --max-states".to_string())?;
                max_states = val
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| format!("invalid --max-states value '{val}'"))?;
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag '{flag}' (run with --help)"));
            }
            arg => {
                positional.push(arg.to_string());
                i += 1;
            }
        }
    }

    match cmd {
        "check" => {
            if positional.len() != 1 {
                return Err("usage: globproof check [--format auto|gitignore|dockerignore|codeowners] [--json] <file>".to_string());
            }
            let path = &positional[0];
            let content = fs::read_to_string(path)
                .map_err(|e| format!("failed to read '{path}': {e}"))?;
            let format = format_opt.unwrap_or_else(|| Format::detect(path));
            let report =
                check_content(&content, format, max_states).map_err(|e| e.to_string())?;

            if json {
                println!("{}", format_check_json(path, &report));
            } else {
                print_check_human(path, &report);
            }

            if report.hazards.is_empty() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        "diff" => {
            if positional.len() != 2 {
                return Err("usage: globproof diff [--format auto|gitignore|dockerignore|codeowners] [--json] <fileA> <fileB>".to_string());
            }
            let path_a = &positional[0];
            let path_b = &positional[1];
            let content_a = fs::read_to_string(path_a)
                .map_err(|e| format!("failed to read '{path_a}': {e}"))?;
            let content_b = fs::read_to_string(path_b)
                .map_err(|e| format!("failed to read '{path_b}': {e}"))?;
            let format = format_opt.unwrap_or_else(|| Format::detect(path_a));
            let report = diff_content(&content_a, &content_b, format, max_states)
                .map_err(|e| e.to_string())?;

            if json {
                println!("{}", format_diff_json(path_a, path_b, &report));
            } else {
                print_diff_human(path_a, path_b, &report);
            }

            if report.equivalent {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        other => Err(format!(
            "unknown subcommand '{other}' (expected: check, diff)"
        )),
    }
}

fn print_usage() {
    println!(
        "\
globproof - formal automata prover for .gitignore, .dockerignore, and CODEOWNERS

USAGE:
    globproof check [--format auto|gitignore|dockerignore|codeowners] [--json] <file>
    globproof diff  [--format auto|gitignore|dockerignore|codeowners] [--json] <fileA> <fileB>

OPTIONS:
    -f, --format <fmt>     Rule format: auto (default), gitignore, dockerignore, codeowners
        --json             Emit machine-readable JSON output
        --max-states <N>   DFA state cap per operation (default: {DEFAULT_STATE_CAP})
    -h, --help             Show this help message
    -V, --version          Show version

EXIT CODES:
    0  clean (check) or equivalent (diff)
    1  hazards detected (check) or behavioral difference found (diff)
    2  invalid arguments, IO error, or state cap exceeded"
    );
}

fn print_check_human(path: &str, report: &CheckReport) {
    println!(
        "globproof check: {} ({}, {} rules)",
        path,
        report.format.as_str(),
        report.rule_count
    );
    if report.hazards.is_empty() {
        println!("ok: no shadowed, unreachable, or redundant rules");
        return;
    }

    println!();
    let mut shadowed = 0usize;
    let mut unreachable = 0usize;
    let mut redundant = 0usize;
    let mut empty = 0usize;

    for h in &report.hazards {
        match h.kind {
            HazardKind::Shadowed => shadowed += 1,
            HazardKind::UnreachableNegation => unreachable += 1,
            HazardKind::Redundant => redundant += 1,
            HazardKind::EmptyPattern => empty += 1,
        }
        println!("[{}] line {}: {}", h.kind.as_str(), h.line, h.rule);
        println!("  reason:  {}", h.reason);
        if let Some(ref w) = h.witness {
            println!("  witness: {w}");
        }
        println!();
    }

    let mut summary = format!(
        "found {} hazard(s) ({shadowed} shadowed, {unreachable} unreachable_negation, {redundant} redundant",
        report.hazards.len()
    );
    if empty > 0 {
        summary.push_str(&format!(", {empty} empty_pattern"));
    }
    summary.push(')');
    println!("{summary}");
}

fn print_diff_human(path_a: &str, path_b: &str, report: &DiffReport) {
    println!(
        "globproof diff: {} vs {} ({})",
        path_a,
        path_b,
        report.format.as_str()
    );
    if report.equivalent {
        println!("EQUIVALENT");
        return;
    }
    println!("NOT EQUIVALENT");
    println!();
    for d in &report.differences {
        println!("witness: {}", d.path);
        println!("  A ({path_a}): {}", d.side_a);
        println!("  B ({path_b}): {}", d.side_b);
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_check_json(path: &str, report: &CheckReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"file\": {},\n", json_escape(path)));
    out.push_str(&format!(
        "  \"format\": {},\n",
        json_escape(report.format.as_str())
    ));
    out.push_str(&format!("  \"rule_count\": {},\n", report.rule_count));
    out.push_str(&format!("  \"clean\": {},\n", report.hazards.is_empty()));
    out.push_str("  \"hazards\": [");
    for (i, h) in report.hazards.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("\n    {\n");
        out.push_str(&format!(
            "      \"kind\": {},\n",
            json_escape(h.kind.as_str())
        ));
        out.push_str(&format!("      \"line\": {},\n", h.line));
        out.push_str(&format!("      \"rule\": {},\n", json_escape(&h.rule)));
        out.push_str(&format!("      \"reason\": {},\n", json_escape(&h.reason)));
        let lines_json: Vec<String> = h.related_lines.iter().map(usize::to_string).collect();
        out.push_str(&format!(
            "      \"related_lines\": [{}],\n",
            lines_json.join(", ")
        ));
        match &h.witness {
            Some(w) => out.push_str(&format!("      \"witness\": {}\n", json_escape(w))),
            None => out.push_str("      \"witness\": null\n"),
        }
        out.push_str("    }");
    }
    if !report.hazards.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}");
    out
}

fn format_diff_json(path_a: &str, path_b: &str, report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"file_a\": {},\n", json_escape(path_a)));
    out.push_str(&format!("  \"file_b\": {},\n", json_escape(path_b)));
    out.push_str(&format!(
        "  \"format\": {},\n",
        json_escape(report.format.as_str())
    ));
    out.push_str(&format!("  \"equivalent\": {},\n", report.equivalent));
    out.push_str("  \"differences\": [");
    for (i, d) in report.differences.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("\n    {\n");
        out.push_str(&format!("      \"path\": {},\n", json_escape(&d.path)));
        out.push_str(&format!("      \"side_a\": {},\n", json_escape(&d.side_a)));
        out.push_str(&format!("      \"side_b\": {}\n", json_escape(&d.side_b)));
        out.push_str("    }");
    }
    if !report.differences.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}");
    out
}
