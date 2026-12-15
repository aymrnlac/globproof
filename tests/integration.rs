use std::process::Command;

use globproof::automata::{Alphabet, AutomataError, Dfa, DEFAULT_STATE_CAP};
use globproof::glob::{collect_charsets, compile_rule_dfa, parse_rules, Format, Rule, Segment, Tok};
use globproof::rules::{check_content, diff_content, HazardKind};

// ============================================================================
// Independent brute-force backtracking oracle (zero shared automata logic)
// ============================================================================

fn oracle_match_tokens(toks: &[Tok], bytes: &[u8]) -> bool {
    match toks.first() {
        None => bytes.is_empty(),
        Some(Tok::Star) => {
            // Try matching 0..=bytes.len() non-slash bytes
            for skip in 0..=bytes.len() {
                if skip > 0 && bytes[skip - 1] == b'/' {
                    break;
                }
                if oracle_match_tokens(&toks[1..], &bytes[skip..]) {
                    return true;
                }
            }
            false
        }
        Some(Tok::Any) => {
            !bytes.is_empty() && bytes[0] != b'/' && oracle_match_tokens(&toks[1..], &bytes[1..])
        }
        Some(Tok::Class { set, negated }) => {
            if bytes.is_empty() || bytes[0] == b'/' {
                return false;
            }
            let in_set = set.contains(bytes[0]);
            let ok = if *negated { !in_set } else { in_set };
            ok && oracle_match_tokens(&toks[1..], &bytes[1..])
        }
    }
}

fn oracle_match_segments(segs: &[Segment], path_parts: &[&str]) -> bool {
    match segs.first() {
        None => path_parts.is_empty(),
        Some(Segment::GlobStar) => {
            // Trailing `/**` requires at least one segment when preceded by another segment;
            // here we handle trailing GlobStar separately in oracle_match_rule.
            for skip in 0..=path_parts.len() {
                if oracle_match_segments(&segs[1..], &path_parts[skip..]) {
                    return true;
                }
            }
            false
        }
        Some(Segment::Tokens(toks)) => {
            !path_parts.is_empty()
                && oracle_match_tokens(toks, path_parts[0].as_bytes())
                && oracle_match_segments(&segs[1..], &path_parts[1..])
        }
    }
}

fn oracle_match_rule(rule: &Rule, path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') || path.contains("//") {
        return false;
    }
    let parts: Vec<&str> = path.split('/').collect();
    if rule.segments.len() == 1 && matches!(rule.segments[0], Segment::GlobStar) {
        return !parts.is_empty();
    }

    // Handle trailing `/**` (`prefix/**` requires >=1 segment after prefix).
    let trailing_globstar = rule.segments.len() > 1
        && matches!(rule.segments.last(), Some(Segment::GlobStar));

    let match_from = |sub_parts: &[&str]| -> bool {
        if trailing_globstar {
            let prefix = &rule.segments[..rule.segments.len() - 1];
            // Must leave at least 1 segment for trailing `**`.
            for split in 0..sub_parts.len() {
                if oracle_match_segments(prefix, &sub_parts[..split]) {
                    return true;
                }
            }
            false
        } else {
            oracle_match_segments(&rule.segments, sub_parts)
        }
    };

    if rule.anchored {
        match_from(&parts)
    } else {
        (0..parts.len()).any(|start| match_from(&parts[start..]))
    }
}

fn oracle_eval_gitignore(content: &str, path: &str) -> bool {
    let rules = parse_rules(content, Format::Gitignore);
    let parts: Vec<&str> = path.split('/').collect();

    // 1. Check strict ancestor directories top-down (git prunes ignored dirs).
    for depth in 1..parts.len() {
        let dir = parts[..depth].join("/");
        let mut dir_ignored = false;
        for r in &rules {
            if oracle_match_rule(r, &dir) {
                dir_ignored = !r.negated;
            }
        }
        if dir_ignored {
            return true;
        }
    }

    // 2. Check the file itself (dir_only rules do not directly match regular files).
    let mut file_ignored = false;
    for r in &rules {
        if r.dir_only {
            continue;
        }
        if oracle_match_rule(r, path) {
            file_ignored = !r.negated;
        }
    }
    file_ignored
}

fn oracle_eval_dockerignore(content: &str, path: &str) -> bool {
    let rules = parse_rules(content, Format::Dockerignore);
    let parts: Vec<&str> = path.split('/').collect();
    let mut ignored = false;
    for r in &rules {
        let matched = oracle_match_rule(r, path)
            || (1..parts.len()).any(|d| oracle_match_rule(r, &parts[..d].join("/")));
        if matched {
            ignored = !r.negated;
        }
    }
    ignored
}

fn oracle_eval_codeowners(content: &str, path: &str) -> Option<(usize, String)> {
    let rules = parse_rules(content, Format::Codeowners);
    let parts: Vec<&str> = path.split('/').collect();
    let mut winner: Option<(usize, String)> = None;
    for r in &rules {
        let matched = if r.dir_only {
            (1..parts.len()).any(|d| oracle_match_rule(r, &parts[..d].join("/")))
        } else {
            oracle_match_rule(r, path)
        };
        if matched {
            let label = if r.owners.is_empty() {
                "<unowned>".to_string()
            } else {
                r.owners.join(" ")
            };
            winner = Some((r.line, label));
        }
    }
    winner
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn codeowners_shadowing_single_and_multi_rule() {
    let content = "\
* @core
/docs/*.md @docs-team
/services/payments/ @payments
*.md @writers
/services/** @platform
";
    let report = check_content(content, Format::Codeowners, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(report.hazards.len(), 2);

    assert_eq!(report.hazards[0].kind, HazardKind::Shadowed);
    assert_eq!(report.hazards[0].line, 2);
    assert_eq!(report.hazards[0].related_lines, vec![4]);
    let w0 = report.hazards[0].witness.as_deref().unwrap();
    let (win_line, win_owner) = oracle_eval_codeowners(content, w0).unwrap();
    assert_eq!(win_line, 4);
    assert_eq!(win_owner, "@writers");

    assert_eq!(report.hazards[1].kind, HazardKind::Shadowed);
    assert_eq!(report.hazards[1].line, 3);
    assert_eq!(report.hazards[1].related_lines, vec![5]);
    let w1 = report.hazards[1].witness.as_deref().unwrap();
    let (win_line1, win_owner1) = oracle_eval_codeowners(content, w1).unwrap();
    assert_eq!(win_line1, 5);
    assert_eq!(win_owner1, "@platform");
}

#[test]
fn codeowners_clean_rules_and_direct_children_vs_dir() {
    // `docs/*` only matches direct files in docs/, while `docs/` matches nested files too.
    let content = "\
* @core
docs/ @docs-all
docs/* @docs-top
";
    let report = check_content(content, Format::Codeowners, DEFAULT_STATE_CAP).unwrap();
    assert!(report.hazards.is_empty(), "expected clean, got {:?}", report.hazards);

    // Reverse order: `docs/*` BEFORE `docs/` IS completely shadowed by `docs/`!
    let shadowed = "\
* @core
docs/* @docs-top
docs/ @docs-all
";
    let report2 = check_content(shadowed, Format::Codeowners, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(report2.hazards.len(), 1);
    assert_eq!(report2.hazards[0].line, 2);
    assert_eq!(report2.hazards[0].kind, HazardKind::Shadowed);
    let w = report2.hazards[0].witness.as_deref().unwrap();
    assert_eq!(oracle_eval_codeowners(shadowed, w).unwrap().0, 3);
}

#[test]
fn codeowners_diff_equivalent_and_mismatch() {
    let a = "\
* @core
/docs/*.md @docs
*.md @writers
";
    let b = "\
* @core
*.md @writers
";
    let eq = diff_content(a, b, Format::Codeowners, DEFAULT_STATE_CAP).unwrap();
    assert!(eq.equivalent);
    assert!(eq.differences.is_empty());

    let c = "\
* @core
/docs/*.md @docs
";
    let neq = diff_content(b, c, Format::Codeowners, DEFAULT_STATE_CAP).unwrap();
    assert!(!neq.equivalent);
    assert!(!neq.differences.is_empty());
    for d in &neq.differences {
        let oa = oracle_eval_codeowners(b, &d.path)
            .map(|(_, o)| o)
            .unwrap_or_else(|| "<unowned>".to_string());
        let ob = oracle_eval_codeowners(c, &d.path)
            .map(|(_, o)| o)
            .unwrap_or_else(|| "<unowned>".to_string());
        assert_ne!(oa, ob, "witness {} did not differ in oracle", d.path);
        assert_eq!(oa, d.side_a);
        assert_eq!(ob, d.side_b);
    }
}

#[test]
fn gitignore_unreachable_negation_under_ignored_dir() {
    let content = "\
build/
!build/keep.txt
";
    let report = check_content(content, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(report.hazards.len(), 1);
    let h = &report.hazards[0];
    assert_eq!(h.kind, HazardKind::UnreachableNegation);
    assert_eq!(h.line, 2);
    assert_eq!(h.related_lines, vec![1]);
    let w = h.witness.as_deref().unwrap();
    assert_eq!(w, "build/keep.txt");
    // Oracle proves witness is STILL ignored despite `!build/keep.txt`.
    assert!(oracle_eval_gitignore(content, w));
}

#[test]
fn gitignore_reachable_negation_with_wildcard_children() {
    let content = "\
build/*
!build/keep.txt
";
    let report = check_content(content, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert!(report.hazards.is_empty(), "expected clean, got {:?}", report.hazards);
    assert!(!oracle_eval_gitignore(content, "build/keep.txt"));
    assert!(oracle_eval_gitignore(content, "build/other.txt"));
}

#[test]
fn gitignore_allowlist_pattern_reachable_vs_unreachable() {
    let reachable = "\
*
!src/
!src/main.rs
";
    let r_ok = check_content(reachable, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert!(r_ok.hazards.is_empty(), "got {:?}", r_ok.hazards);
    assert!(!oracle_eval_gitignore(reachable, "src/main.rs"));
    assert!(oracle_eval_gitignore(reachable, "src/other.rs"));

    // Missing `!src/sub/` makes `!src/sub/deep.rs` unreachable!
    let unreachable = "\
*
!src/
!src/main.rs
!src/sub/deep.rs
";
    let r_bad = check_content(unreachable, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(r_bad.hazards.len(), 1);
    assert_eq!(r_bad.hazards[0].kind, HazardKind::UnreachableNegation);
    assert_eq!(r_bad.hazards[0].line, 4);
    let w = r_bad.hazards[0].witness.as_deref().unwrap();
    assert_eq!(w, "src/sub/deep.rs");
    assert!(oracle_eval_gitignore(unreachable, w));
}

#[test]
fn gitignore_redundant_positive_and_duplicate_rules() {
    let content = "\
*.log
debug.log
";
    let report = check_content(content, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(report.hazards.len(), 1);
    assert_eq!(report.hazards[0].kind, HazardKind::Redundant);
    assert_eq!(report.hazards[0].line, 2);
    assert_eq!(report.hazards[0].witness.as_deref(), Some("debug.log"));

    // Exact duplicate: only the second occurrence should be flagged as redundant.
    let dup = "\
*.log
*.log
";
    let report_dup = check_content(dup, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(report_dup.hazards.len(), 1);
    assert_eq!(report_dup.hazards[0].line, 2);
    assert_eq!(report_dup.hazards[0].kind, HazardKind::Redundant);
}

#[test]
fn gitignore_negation_shadowed_by_later_positive() {
    let content = "\
*.log
!app.log
*.log
";
    let report = check_content(content, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert!(report.hazards.iter().any(|h| h.line == 2
        && h.kind == HazardKind::Shadowed
        && h.witness.as_deref() == Some("app.log")));
    assert!(oracle_eval_gitignore(content, "app.log"));
}

#[test]
fn gitignore_diff_equivalent_refactors() {
    // `/build/` and `build/*` (both anchored to root) ignore the exact same set of files;
    // whereas unanchored `build/` vs anchored `build/*` differ on nested `a/build/a`!
    let a = "/build/\n*.log\ndebug.log\n";
    let b = "build/*\n*.log\n";
    let report = diff_content(a, b, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert!(report.equivalent, "expected equivalent, got {:?}", report.differences);

    let unanchored_diff = diff_content("build/\n", "build/*\n", Format::Gitignore, DEFAULT_STATE_CAP)
        .unwrap();
    assert!(!unanchored_diff.equivalent);
    let w = &unanchored_diff.differences[0].path;
    assert!(oracle_eval_gitignore("build/\n", w));
    assert!(!oracle_eval_gitignore("build/*\n", w));
}

#[test]
fn gitignore_diff_non_equivalent_both_directions() {
    let a = "build/\n!build/keep.txt\n*.tmp\n";
    let b = "build/*\n!build/keep.txt\n*.bak\n";
    let report = diff_content(a, b, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert!(!report.equivalent);
    assert_eq!(report.differences.len(), 2);

    for d in &report.differences {
        let in_a = oracle_eval_gitignore(a, &d.path);
        let in_b = oracle_eval_gitignore(b, &d.path);
        assert_ne!(in_a, in_b, "witness {} did not differ in oracle", d.path);
        assert_eq!(if in_a { "ignored" } else { "kept" }, d.side_a);
        assert_eq!(if in_b { "ignored" } else { "kept" }, d.side_b);
    }
}

#[test]
fn dockerignore_parent_dir_exception_is_reachable() {
    // Unlike .gitignore, Docker BuildKit allows re-including files inside excluded dirs.
    let content = "\
build/
!build/keep.txt
";
    let report = check_content(content, Format::Dockerignore, DEFAULT_STATE_CAP).unwrap();
    assert!(report.hazards.is_empty(), "got {:?}", report.hazards);
    assert!(!oracle_eval_dockerignore(content, "build/keep.txt"));
    assert!(oracle_eval_dockerignore(content, "build/other.txt"));
}

#[test]
fn dockerignore_shadowed_negation_and_diff() {
    let a = "\
*
!README.md
**
";
    let report = check_content(a, Format::Dockerignore, DEFAULT_STATE_CAP).unwrap();
    assert!(report
        .hazards
        .iter()
        .any(|h| h.line == 2 && h.kind == HazardKind::Shadowed));

    // In .dockerignore, `*.log` is anchored to root, whereas `**/*.log` matches nested logs too.
    let d = diff_content("*.log\n", "**/*.log\n", Format::Dockerignore, DEFAULT_STATE_CAP)
        .unwrap();
    assert!(!d.equivalent);
    assert_eq!(d.differences.len(), 1);
    let w = &d.differences[0].path;
    assert!(!oracle_eval_dockerignore("*.log\n", w));
    assert!(oracle_eval_dockerignore("**/*.log\n", w));
}

#[test]
fn glob_character_classes_and_escapes() {
    let content = "\
temp_[0-9]?.log
[!a-z]*.tmp
\\#literal.txt
\\!bang.txt
trailing_space\\ 
";
    let rules = parse_rules(content, Format::Gitignore);
    assert_eq!(rules.len(), 5);
    assert!(!rules[2].negated);
    assert!(!rules[3].negated);

    let alpha = Alphabet::from_charsets(&collect_charsets(&[&rules]));
    let u = Dfa::valid_paths(&alpha);
    let dfas: Vec<Dfa> = rules
        .iter()
        .map(|r| compile_rule_dfa(r, &alpha, &u, DEFAULT_STATE_CAP).unwrap())
        .collect();

    assert!(dfas[0].accepts(&alpha, "temp_4x.log"));
    assert!(!dfas[0].accepts(&alpha, "temp_ax.log"));
    assert!(dfas[1].accepts(&alpha, "9foo.tmp"));
    assert!(!dfas[1].accepts(&alpha, "afoo.tmp"));
    assert!(dfas[2].accepts(&alpha, "#literal.txt"));
    assert!(dfas[3].accepts(&alpha, "!bang.txt"));
    assert!(dfas[4].accepts(&alpha, "trailing_space "));
}

#[test]
fn empty_pattern_hazard_detected() {
    let content = "[z-a].log\n";
    let report = check_content(content, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(report.hazards.len(), 1);
    assert_eq!(report.hazards[0].kind, HazardKind::EmptyPattern);
    assert!(report.hazards[0].witness.is_none());
}

#[test]
fn state_cap_guard_triggers_cleanly() {
    // Pattern `*a??????????` requires tracking the last 11 chars -> >= 2^11 = 2048 DFA states.
    let pathological = "*a???????????\n";
    let err = check_content(pathological, Format::Gitignore, 64).unwrap_err();
    assert_eq!(err, AutomataError::StateCapExceeded { limit: 64 });
}

#[test]
fn oracle_cross_check_patterns_and_paths() {
    let patterns = [
        "*.log",
        "/*.log",
        "docs/*.md",
        "docs/**/*.md",
        "**/target",
        "a/**/b",
        "abc/**",
        "**",
        "*",
        "file?.txt",
        "[a-c][0-9].dat",
        "[!a-z].bin",
        "a**b",
        "src/foo/bar.rs",
    ];
    let paths = [
        "a",
        "a.log",
        "dir/a.log",
        "a/b/c.log",
        "docs/a.md",
        "docs/sub/a.md",
        "docs/sub/deep/a.md",
        "x/docs/a.md",
        "target",
        "a/target",
        "a/b/target",
        "a/b",
        "a/x/b",
        "a/x/y/b",
        "a/b/c",
        "abc",
        "abc/x",
        "abc/x/y",
        "file1.txt",
        "file12.txt",
        "a0.dat",
        "d0.dat",
        "9.bin",
        "a.bin",
        "ab",
        "axxxb",
        "a/b.txt",
        "src/foo/bar.rs",
        "x/src/foo/bar.rs",
    ];

    let joined = patterns.join("\n");
    let rules = parse_rules(&joined, Format::Gitignore);
    let alpha = Alphabet::from_charsets(&collect_charsets(&[&rules]));
    let u = Dfa::valid_paths(&alpha);

    for r in &rules {
        let dfa = compile_rule_dfa(r, &alpha, &u, DEFAULT_STATE_CAP).unwrap();
        for &p in &paths {
            let got = dfa.accepts(&alpha, p);
            let want = oracle_match_rule(r, p);
            assert_eq!(
                got, want,
                "DFA vs oracle mismatch for pattern '{}' on path '{}'",
                r.raw_line, p
            );
        }
    }
}

#[test]
fn oracle_cross_check_all_witnesses_on_examples() {
    let co = include_str!("../examples/CODEOWNERS.sample");
    let co_rep = check_content(co, Format::Codeowners, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(co_rep.hazards.len(), 2);
    for h in &co_rep.hazards {
        let w = h.witness.as_deref().expect("expected witness");
        let (winner_line, _) = oracle_eval_codeowners(co, w).expect("witness must match");
        assert!(
            winner_line > h.line,
            "witness '{w}' matched line {winner_line}, expected > {}",
            h.line
        );
    }

    let old_gi = include_str!("../examples/old.gitignore");
    let new_gi = include_str!("../examples/new.gitignore");

    let old_rep = check_content(old_gi, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert_eq!(old_rep.hazards.len(), 2);
    assert_eq!(old_rep.hazards[0].kind, HazardKind::UnreachableNegation);
    assert_eq!(old_rep.hazards[1].kind, HazardKind::Redundant);
    for h in &old_rep.hazards {
        let w = h.witness.as_deref().expect("expected witness");
        assert!(
            oracle_eval_gitignore(old_gi, w),
            "expected witness '{w}' to be ignored in old.gitignore"
        );
    }

    let new_rep = check_content(new_gi, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert!(new_rep.hazards.is_empty());

    let diff_rep = diff_content(old_gi, new_gi, Format::Gitignore, DEFAULT_STATE_CAP).unwrap();
    assert!(!diff_rep.equivalent);
    assert_eq!(diff_rep.differences.len(), 2);
    for d in &diff_rep.differences {
        let in_old = oracle_eval_gitignore(old_gi, &d.path);
        let in_new = oracle_eval_gitignore(new_gi, &d.path);
        assert_ne!(in_old, in_new, "diff witness '{}' did not diverge", d.path);
    }
}

#[test]
fn cli_exit_codes_and_json_output() {
    let bin = env!("CARGO_BIN_EXE_globproof");

    // 1. Hazards -> exit 1 + valid JSON keys
    let out1 = Command::new(bin)
        .args(["check", "--json", "examples/CODEOWNERS.sample"])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(1));
    let s1 = String::from_utf8(out1.stdout).unwrap();
    assert!(s1.contains("\"format\": \"codeowners\""));
    assert!(s1.contains("\"clean\": false"));
    assert!(s1.contains("\"kind\": \"shadowed\""));

    // 2. Clean file -> exit 0
    let out2 = Command::new(bin)
        .args(["check", "examples/new.gitignore"])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    let s2 = String::from_utf8(out2.stdout).unwrap();
    assert!(s2.contains("ok: no shadowed, unreachable, or redundant rules"));

    // 3. Diff non-equivalent -> exit 1
    let out3 = Command::new(bin)
        .args([
            "diff",
            "--json",
            "examples/old.gitignore",
            "examples/new.gitignore",
        ])
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(1));
    let s3 = String::from_utf8(out3.stdout).unwrap();
    assert!(s3.contains("\"equivalent\": false"));
    assert!(s3.contains("build/release.manifest"));

    // 4. Diff same file -> exit 0
    let out4 = Command::new(bin)
        .args(["diff", "examples/new.gitignore", "examples/new.gitignore"])
        .output()
        .unwrap();
    assert_eq!(out4.status.code(), Some(0));
    let s4 = String::from_utf8(out4.stdout).unwrap();
    assert!(s4.contains("EQUIVALENT"));

    // 5. Missing file / bad usage -> exit 2
    let out5 = Command::new(bin)
        .args(["check", "examples/does-not-exist.gitignore"])
        .output()
        .unwrap();
    assert_eq!(out5.status.code(), Some(2));

    let out6 = Command::new(bin).args(["unknown-cmd"]).output().unwrap();
    assert_eq!(out6.status.code(), Some(2));
}
