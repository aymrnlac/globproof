use std::collections::BTreeMap;

use crate::automata::{Alphabet, AutomataError, Dfa};
use crate::glob::{collect_charsets, compile_rule_dfa, parse_rules, Format, Rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HazardKind {
    Shadowed,
    UnreachableNegation,
    Redundant,
    EmptyPattern,
}

impl HazardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HazardKind::Shadowed => "shadowed",
            HazardKind::UnreachableNegation => "unreachable_negation",
            HazardKind::Redundant => "redundant",
            HazardKind::EmptyPattern => "empty_pattern",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hazard {
    pub kind: HazardKind,
    pub line: usize,
    pub rule: String,
    pub reason: String,
    pub related_lines: Vec<usize>,
    pub witness: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub format: Format,
    pub rule_count: usize,
    pub hazards: Vec<Hazard>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffWitness {
    pub path: String,
    pub side_a: String,
    pub side_b: String,
}

#[derive(Debug, Clone)]
pub struct DiffReport {
    pub format: Format,
    pub equivalent: bool,
    pub differences: Vec<DiffWitness>,
}

/// Analyze a single rule file for shadowed rules, unreachable negations, and redundant entries.
pub fn check_content(
    content: &str,
    format: Format,
    max_states: usize,
) -> Result<CheckReport, AutomataError> {
    let rules = parse_rules(content, format);
    let charsets = collect_charsets(&[&rules]);
    let alpha = Alphabet::from_charsets(&charsets);
    let valid_paths = Dfa::valid_paths(&alpha);

    let hazards = match format {
        Format::Codeowners => check_codeowners(&rules, &alpha, &valid_paths, max_states)?,
        Format::Gitignore => check_gitignore(&rules, &alpha, &valid_paths, max_states)?,
        Format::Dockerignore => check_dockerignore(&rules, &alpha, &valid_paths, max_states)?,
    };

    Ok(CheckReport {
        format,
        rule_count: rules.len(),
        hazards,
    })
}

/// Prove behavioral equivalence between two rule files or synthesize shortest witness paths.
pub fn diff_content(
    content_a: &str,
    content_b: &str,
    format: Format,
    max_states: usize,
) -> Result<DiffReport, AutomataError> {
    let rules_a = parse_rules(content_a, format);
    let rules_b = parse_rules(content_b, format);
    let charsets = collect_charsets(&[&rules_a, &rules_b]);
    let alpha = Alphabet::from_charsets(&charsets);
    let valid_paths = Dfa::valid_paths(&alpha);

    let differences = match format {
        Format::Codeowners => {
            diff_codeowners(&rules_a, &rules_b, &alpha, &valid_paths, max_states)?
        }
        Format::Gitignore => {
            let fa = eval_gitignore_final(&rules_a, &alpha, &valid_paths, max_states)?;
            let fb = eval_gitignore_final(&rules_b, &alpha, &valid_paths, max_states)?;
            diff_ignore_dfas(&fa, &fb, &alpha, max_states)?
        }
        Format::Dockerignore => {
            let fa = eval_dockerignore_final(&rules_a, &alpha, &valid_paths, max_states)?;
            let fb = eval_dockerignore_final(&rules_b, &alpha, &valid_paths, max_states)?;
            diff_ignore_dfas(&fa, &fb, &alpha, max_states)?
        }
    };

    Ok(DiffReport {
        format,
        equivalent: differences.is_empty(),
        differences,
    })
}

fn compile_codeowners_langs(
    rules: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Vec<Dfa>, AutomataError> {
    let mut langs = Vec::with_capacity(rules.len());
    for r in rules {
        let direct = compile_rule_dfa(r, alpha, valid_paths, max_states)?;
        let lang = if r.dir_only {
            direct.descendants(alpha.slash_class)
        } else {
            direct
        };
        langs.push(lang);
    }
    Ok(langs)
}

fn effective_codeowners_langs(
    langs: &[Dfa],
    num_classes: usize,
    max_states: usize,
) -> Result<(Vec<Dfa>, Dfa), AutomataError> {
    let n = langs.len();
    let mut eff = vec![Dfa::empty(num_classes); n];
    let mut covered = Dfa::empty(num_classes);
    for i in (0..n).rev() {
        eff[i] = langs[i].diff(&covered, max_states)?;
        covered = covered.union(&langs[i], max_states)?;
    }
    Ok((eff, covered))
}

fn check_codeowners(
    rules: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Vec<Hazard>, AutomataError> {
    let langs = compile_codeowners_langs(rules, alpha, valid_paths, max_states)?;
    let (eff, _) = effective_codeowners_langs(&langs, alpha.num_classes(), max_states)?;

    let mut hazards = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        if langs[i].is_empty() {
            hazards.push(Hazard {
                kind: HazardKind::EmptyPattern,
                line: rule.line,
                rule: rule.raw_line.clone(),
                reason: "pattern matches no valid file paths".to_string(),
                related_lines: Vec::new(),
                witness: None,
            });
            continue;
        }
        if eff[i].is_empty() {
            let witness = langs[i].shortest_witness(alpha);
            let mut overriding = Vec::new();
            for (j, eff_j) in eff.iter().enumerate().skip(i + 1) {
                if !langs[i].intersect(eff_j, max_states)?.is_empty() {
                    overriding.push(j);
                }
            }
            let related_lines: Vec<usize> = overriding.iter().map(|&j| rules[j].line).collect();
            let reason = if let Some(ref w) = witness {
                let winner = ((i + 1)..rules.len())
                    .rev()
                    .find(|&j| langs[j].accepts(alpha, w));
                match (overriding.len(), winner) {
                    (1, Some(k)) => format!("overridden by line {} ({})", rules[k].line, rules[k].raw_line),
                    (_, Some(k)) => format!(
                        "overridden by lines {}; witness matched by line {} ({})",
                        join_lines(&related_lines),
                        rules[k].line,
                        rules[k].raw_line
                    ),
                    _ => format!("overridden by lines {}", join_lines(&related_lines)),
                }
            } else {
                format!("overridden by lines {}", join_lines(&related_lines))
            };
            hazards.push(Hazard {
                kind: HazardKind::Shadowed,
                line: rule.line,
                rule: rule.raw_line.clone(),
                reason,
                related_lines,
                witness,
            });
        }
    }
    Ok(hazards)
}

fn owners_label(owners: &[String]) -> String {
    if owners.is_empty() {
        "<unowned>".to_string()
    } else {
        owners.join(" ")
    }
}

fn diff_codeowners(
    rules_a: &[Rule],
    rules_b: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Vec<DiffWitness>, AutomataError> {
    let k = alpha.num_classes();
    let langs_a = compile_codeowners_langs(rules_a, alpha, valid_paths, max_states)?;
    let langs_b = compile_codeowners_langs(rules_b, alpha, valid_paths, max_states)?;
    let (eff_a, cov_a) = effective_codeowners_langs(&langs_a, k, max_states)?;
    let (eff_b, cov_b) = effective_codeowners_langs(&langs_b, k, max_states)?;

    let mut map_a: BTreeMap<String, Dfa> = BTreeMap::new();
    for (r, d) in rules_a.iter().zip(&eff_a) {
        if !d.is_empty() {
            let label = owners_label(&r.owners);
            let entry = map_a.entry(label).or_insert_with(|| Dfa::empty(k));
            *entry = entry.union(d, max_states)?;
        }
    }
    let unowned_a = valid_paths.diff(&cov_a, max_states)?;
    if !unowned_a.is_empty() {
        let entry = map_a
            .entry("<unowned>".to_string())
            .or_insert_with(|| Dfa::empty(k));
        *entry = entry.union(&unowned_a, max_states)?;
    }

    let mut map_b: BTreeMap<String, Dfa> = BTreeMap::new();
    for (r, d) in rules_b.iter().zip(&eff_b) {
        if !d.is_empty() {
            let label = owners_label(&r.owners);
            let entry = map_b.entry(label).or_insert_with(|| Dfa::empty(k));
            *entry = entry.union(d, max_states)?;
        }
    }
    let unowned_b = valid_paths.diff(&cov_b, max_states)?;
    if !unowned_b.is_empty() {
        let entry = map_b
            .entry("<unowned>".to_string())
            .or_insert_with(|| Dfa::empty(k));
        *entry = entry.union(&unowned_b, max_states)?;
    }

    let empty = Dfa::empty(k);
    let mut diffs = Vec::new();
    for (label_a, dfa_a) in &map_a {
        let dfa_b = map_b.get(label_a).unwrap_or(&empty);
        let mismatch = dfa_a.diff(dfa_b, max_states)?;
        if let Some(w) = mismatch.shortest_witness(alpha) {
            let label_b = rules_b
                .iter()
                .zip(&langs_b)
                .rev()
                .find(|(_, d)| d.accepts(alpha, &w))
                .map(|(r, _)| owners_label(&r.owners))
                .unwrap_or_else(|| "<unowned>".to_string());
            diffs.push(DiffWitness {
                path: w,
                side_a: label_a.clone(),
                side_b: label_b,
            });
        }
    }

    diffs.sort_by(|x, y| x.path.len().cmp(&y.path.len()).then(x.path.cmp(&y.path)));
    Ok(diffs)
}

fn eval_gitignore_subset(
    rules: &[Rule],
    direct: &[Dfa],
    alpha: &Alphabet,
    skip: &[bool],
    max_states: usize,
) -> Result<Dfa, AutomataError> {
    let k = alpha.num_classes();
    let mut f_raw = Dfa::empty(k);
    let mut d_raw = Dfa::empty(k);

    for (i, r) in rules.iter().enumerate() {
        if skip[i] {
            continue;
        }
        if !r.negated {
            d_raw = d_raw.union(&direct[i], max_states)?;
            if !r.dir_only {
                f_raw = f_raw.union(&direct[i], max_states)?;
            }
        } else {
            d_raw = d_raw.diff(&direct[i], max_states)?;
            if !r.dir_only {
                f_raw = f_raw.diff(&direct[i], max_states)?;
            }
        }
    }

    let p_blocked = d_raw.descendants(alpha.slash_class);
    f_raw.union(&p_blocked, max_states)
}

fn eval_gitignore_final(
    rules: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Dfa, AutomataError> {
    let direct: Vec<Dfa> = rules
        .iter()
        .map(|r| compile_rule_dfa(r, alpha, valid_paths, max_states))
        .collect::<Result<_, _>>()?;
    let skip = vec![false; rules.len()];
    eval_gitignore_subset(rules, &direct, alpha, &skip, max_states)
}

fn check_gitignore(
    rules: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Vec<Hazard>, AutomataError> {
    let n = rules.len();
    let k = alpha.num_classes();
    let direct: Vec<Dfa> = rules
        .iter()
        .map(|r| compile_rule_dfa(r, alpha, valid_paths, max_states))
        .collect::<Result<_, _>>()?;

    // Forward pass recording per-step effective file language delta.
    let mut f_raw = Dfa::empty(k);
    let mut d_raw = Dfa::empty(k);
    let mut f_eff = Dfa::empty(k);
    let mut step_delta: Vec<Dfa> = Vec::with_capacity(n);
    let mut step_noop: Vec<bool> = vec![false; n];

    for (i, r) in rules.iter().enumerate() {
        let prev_f_eff = f_eff;
        let prev_d_raw = d_raw.clone();
        if !r.negated {
            d_raw = d_raw.union(&direct[i], max_states)?;
            if !r.dir_only {
                f_raw = f_raw.union(&direct[i], max_states)?;
            }
        } else {
            d_raw = d_raw.diff(&direct[i], max_states)?;
            if !r.dir_only {
                f_raw = f_raw.diff(&direct[i], max_states)?;
            }
        }
        let p_blocked = d_raw.descendants(alpha.slash_class);
        f_eff = f_raw.union(&p_blocked, max_states)?;

        let delta = if !r.negated {
            f_eff.diff(&prev_f_eff, max_states)?
        } else {
            prev_f_eff.diff(&f_eff, max_states)?
        };
        let d_changed = !d_raw.is_equivalent(&prev_d_raw, max_states)?;
        step_noop[i] = delta.is_empty() && !d_changed;
        step_delta.push(delta);
    }

    let final_p_blocked = d_raw.descendants(alpha.slash_class);
    let final_f_ignored = f_eff;
    let final_d_raw = d_raw;

    let mut hazards = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        if direct[i].is_empty() {
            hazards.push(Hazard {
                kind: HazardKind::EmptyPattern,
                line: r.line,
                rule: r.raw_line.clone(),
                reason: "pattern matches no valid file paths".to_string(),
                related_lines: Vec::new(),
                witness: None,
            });
            continue;
        }

        let mut skip = vec![false; n];
        skip[i] = true;
        let without_i = eval_gitignore_subset(rules, &direct, alpha, &skip, max_states)?;
        if !without_i.is_equivalent(&final_f_ignored, max_states)? {
            continue; // Rule has an observable effect on ignored files.
        }

        let target_files = if r.dir_only {
            direct[i].descendants(alpha.slash_class)
        } else if r.negated {
            direct[i].clone()
        } else {
            direct[i].union(&direct[i].descendants(alpha.slash_class), max_states)?
        };

        if r.negated {
            if let Some(w) = step_delta[i].shortest_witness(alpha) {
                let overrider = find_later_ignorer(&w, i, rules, &direct, alpha);
                let (reason, related_lines) = match overrider {
                    Some(j) => (
                        format!(
                            "overridden by later rule on line {} ({})",
                            rules[j].line, rules[j].raw_line
                        ),
                        vec![rules[j].line],
                    ),
                    None => ("overridden by later positive rule".to_string(), Vec::new()),
                };
                hazards.push(Hazard {
                    kind: HazardKind::Shadowed,
                    line: r.line,
                    rule: r.raw_line.clone(),
                    reason,
                    related_lines,
                    witness: Some(w),
                });
            } else {
                let blocked_overlap = target_files.intersect(&final_p_blocked, max_states)?;
                if let Some(w) = blocked_overlap.shortest_witness(alpha) {
                    let (blocking_dir, blocker_idx) =
                        find_blocking_parent(&w, rules, &direct, &final_d_raw, alpha);
                    let (reason, related_lines) = match (blocking_dir, blocker_idx) {
                        (Some(dir), Some(b)) => (
                            format!(
                                "parent directory '{dir}/' is ignored by line {} ({}); git does not descend into ignored directories",
                                rules[b].line, rules[b].raw_line
                            ),
                            vec![rules[b].line],
                        ),
                        _ => (
                            "parent directory is ignored; git does not descend into ignored directories"
                                .to_string(),
                            Vec::new(),
                        ),
                    };
                    hazards.push(Hazard {
                        kind: HazardKind::UnreachableNegation,
                        line: r.line,
                        rule: r.raw_line.clone(),
                        reason,
                        related_lines,
                        witness: Some(w),
                    });
                } else {
                    let w = target_files.shortest_witness(alpha);
                    hazards.push(Hazard {
                        kind: HazardKind::Redundant,
                        line: r.line,
                        rule: r.raw_line.clone(),
                        reason: "no earlier rule ignores paths matching this negation".to_string(),
                        related_lines: Vec::new(),
                        witness: w,
                    });
                }
            }
        } else {
            // Positive rule with zero final effect.
            if step_delta[i].is_empty() {
                let w = target_files.shortest_witness(alpha);
                let earlier = w
                    .as_deref()
                    .and_then(|p| find_earlier_ignorer(p, i, rules, &direct, alpha));
                let (reason, related_lines) = match earlier {
                    Some(j) => (
                        format!(
                            "already ignored by earlier rule on line {} ({})",
                            rules[j].line, rules[j].raw_line
                        ),
                        vec![rules[j].line],
                    ),
                    None => ("already covered by earlier rules".to_string(), Vec::new()),
                };
                hazards.push(Hazard {
                    kind: HazardKind::Redundant,
                    line: r.line,
                    rule: r.raw_line.clone(),
                    reason,
                    related_lines,
                    witness: w,
                });
            } else if step_delta[i].intersect(&final_f_ignored, max_states)?.is_empty() {
                let w = step_delta[i].shortest_witness(alpha);
                let canceller = w
                    .as_deref()
                    .and_then(|p| find_later_negator(p, i, rules, &direct, alpha));
                let (reason, related_lines) = match canceller {
                    Some(j) => (
                        format!(
                            "cancelled by later negation on line {} ({})",
                            rules[j].line, rules[j].raw_line
                        ),
                        vec![rules[j].line],
                    ),
                    None => ("cancelled by later negation".to_string(), Vec::new()),
                };
                hazards.push(Hazard {
                    kind: HazardKind::Shadowed,
                    line: r.line,
                    rule: r.raw_line.clone(),
                    reason,
                    related_lines,
                    witness: w,
                });
            } else {
                // Skip flagging the earlier copy of an exact duplicate (the later no-op copy is flagged instead).
                let mut skip_with_noops = vec![false; n];
                skip_with_noops[i] = true;
                for j in (i + 1)..n {
                    if step_noop[j] {
                        skip_with_noops[j] = true;
                    }
                }
                let without_i_and_noops =
                    eval_gitignore_subset(rules, &direct, alpha, &skip_with_noops, max_states)?;
                if without_i_and_noops.is_equivalent(&final_f_ignored, max_states)? {
                    let w = step_delta[i].shortest_witness(alpha);
                    let later = w
                        .as_deref()
                        .and_then(|p| find_later_ignorer(p, i, rules, &direct, alpha));
                    let (reason, related_lines) = match later {
                        Some(j) => (
                            format!(
                                "subsumed by later rule on line {} ({})",
                                rules[j].line, rules[j].raw_line
                            ),
                            vec![rules[j].line],
                        ),
                        None => ("subsumed by later rules".to_string(), Vec::new()),
                    };
                    hazards.push(Hazard {
                        kind: HazardKind::Shadowed,
                        line: r.line,
                        rule: r.raw_line.clone(),
                        reason,
                        related_lines,
                        witness: w,
                    });
                }
            }
        }
    }

    Ok(hazards)
}

fn eval_dockerignore_subset(
    rules: &[Rule],
    langs: &[Dfa],
    num_classes: usize,
    skip: &[bool],
    max_states: usize,
) -> Result<Dfa, AutomataError> {
    let mut ignored = Dfa::empty(num_classes);
    for (i, r) in rules.iter().enumerate() {
        if skip[i] {
            continue;
        }
        if !r.negated {
            ignored = ignored.union(&langs[i], max_states)?;
        } else {
            ignored = ignored.diff(&langs[i], max_states)?;
        }
    }
    Ok(ignored)
}

fn eval_dockerignore_final(
    rules: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Dfa, AutomataError> {
    let langs = compile_dockerignore_langs(rules, alpha, valid_paths, max_states)?;
    let skip = vec![false; rules.len()];
    eval_dockerignore_subset(rules, &langs, alpha.num_classes(), &skip, max_states)
}

fn compile_dockerignore_langs(
    rules: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Vec<Dfa>, AutomataError> {
    let mut langs = Vec::with_capacity(rules.len());
    for r in rules {
        let direct = compile_rule_dfa(r, alpha, valid_paths, max_states)?;
        let with_desc = direct.union(&direct.descendants(alpha.slash_class), max_states)?;
        langs.push(with_desc);
    }
    Ok(langs)
}

fn check_dockerignore(
    rules: &[Rule],
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Vec<Hazard>, AutomataError> {
    let n = rules.len();
    let k = alpha.num_classes();
    let langs = compile_dockerignore_langs(rules, alpha, valid_paths, max_states)?;

    let mut cur = Dfa::empty(k);
    let mut step_delta = Vec::with_capacity(n);
    let mut step_noop = vec![false; n];
    for (i, r) in rules.iter().enumerate() {
        let prev = cur;
        cur = if !r.negated {
            prev.union(&langs[i], max_states)?
        } else {
            prev.diff(&langs[i], max_states)?
        };
        let delta = if !r.negated {
            cur.diff(&prev, max_states)?
        } else {
            prev.diff(&cur, max_states)?
        };
        step_noop[i] = delta.is_empty();
        step_delta.push(delta);
    }
    let final_ignored = cur;

    let mut hazards = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        if langs[i].is_empty() {
            hazards.push(Hazard {
                kind: HazardKind::EmptyPattern,
                line: r.line,
                rule: r.raw_line.clone(),
                reason: "pattern matches no valid file paths".to_string(),
                related_lines: Vec::new(),
                witness: None,
            });
            continue;
        }
        let mut skip = vec![false; n];
        skip[i] = true;
        let without_i = eval_dockerignore_subset(rules, &langs, k, &skip, max_states)?;
        if !without_i.is_equivalent(&final_ignored, max_states)? {
            continue;
        }

        if r.negated {
            if let Some(w) = step_delta[i].shortest_witness(alpha) {
                let overrider = ((i + 1)..n)
                    .find(|&j| !rules[j].negated && langs[j].accepts(alpha, &w));
                let (reason, related_lines) = match overrider {
                    Some(j) => (
                        format!(
                            "overridden by later rule on line {} ({})",
                            rules[j].line, rules[j].raw_line
                        ),
                        vec![rules[j].line],
                    ),
                    None => ("overridden by later rule".to_string(), Vec::new()),
                };
                hazards.push(Hazard {
                    kind: HazardKind::Shadowed,
                    line: r.line,
                    rule: r.raw_line.clone(),
                    reason,
                    related_lines,
                    witness: Some(w),
                });
            } else {
                hazards.push(Hazard {
                    kind: HazardKind::Redundant,
                    line: r.line,
                    rule: r.raw_line.clone(),
                    reason: "no earlier rule excludes paths matching this negation".to_string(),
                    related_lines: Vec::new(),
                    witness: langs[i].shortest_witness(alpha),
                });
            }
        } else if step_delta[i].is_empty() {
            let w = langs[i].shortest_witness(alpha);
            let earlier = w.as_deref().and_then(|p| {
                (0..i)
                    .rev()
                    .find(|&j| !rules[j].negated && langs[j].accepts(alpha, p))
            });
            let (reason, related_lines) = match earlier {
                Some(j) => (
                    format!(
                        "already excluded by earlier rule on line {} ({})",
                        rules[j].line, rules[j].raw_line
                    ),
                    vec![rules[j].line],
                ),
                None => ("already covered by earlier rules".to_string(), Vec::new()),
            };
            hazards.push(Hazard {
                kind: HazardKind::Redundant,
                line: r.line,
                rule: r.raw_line.clone(),
                reason,
                related_lines,
                witness: w,
            });
        } else if step_delta[i].intersect(&final_ignored, max_states)?.is_empty() {
            let w = step_delta[i].shortest_witness(alpha);
            let canceller = w.as_deref().and_then(|p| {
                ((i + 1)..n).find(|&j| rules[j].negated && langs[j].accepts(alpha, p))
            });
            let (reason, related_lines) = match canceller {
                Some(j) => (
                    format!(
                        "cancelled by later negation on line {} ({})",
                        rules[j].line, rules[j].raw_line
                    ),
                    vec![rules[j].line],
                ),
                None => ("cancelled by later negation".to_string(), Vec::new()),
            };
            hazards.push(Hazard {
                kind: HazardKind::Shadowed,
                line: r.line,
                rule: r.raw_line.clone(),
                reason,
                related_lines,
                witness: w,
            });
        } else {
            let mut skip_with_noops = vec![false; n];
            skip_with_noops[i] = true;
            for j in (i + 1)..n {
                if step_noop[j] {
                    skip_with_noops[j] = true;
                }
            }
            let without_i_and_noops =
                eval_dockerignore_subset(rules, &langs, k, &skip_with_noops, max_states)?;
            if without_i_and_noops.is_equivalent(&final_ignored, max_states)? {
                let w = step_delta[i].shortest_witness(alpha);
                let later = w.as_deref().and_then(|p| {
                    ((i + 1)..n).find(|&j| !rules[j].negated && langs[j].accepts(alpha, p))
                });
                let (reason, related_lines) = match later {
                    Some(j) => (
                        format!(
                            "subsumed by later rule on line {} ({})",
                            rules[j].line, rules[j].raw_line
                        ),
                        vec![rules[j].line],
                    ),
                    None => ("subsumed by later rules".to_string(), Vec::new()),
                };
                hazards.push(Hazard {
                    kind: HazardKind::Shadowed,
                    line: r.line,
                    rule: r.raw_line.clone(),
                    reason,
                    related_lines,
                    witness: w,
                });
            }
        }
    }

    Ok(hazards)
}

fn diff_ignore_dfas(
    fa: &Dfa,
    fb: &Dfa,
    alpha: &Alphabet,
    max_states: usize,
) -> Result<Vec<DiffWitness>, AutomataError> {
    let mut diffs = Vec::new();
    let only_a = fa.diff(fb, max_states)?;
    if let Some(w) = only_a.shortest_witness(alpha) {
        diffs.push(DiffWitness {
            path: w,
            side_a: "ignored".to_string(),
            side_b: "kept".to_string(),
        });
    }
    let only_b = fb.diff(fa, max_states)?;
    if let Some(w) = only_b.shortest_witness(alpha) {
        diffs.push(DiffWitness {
            path: w,
            side_a: "kept".to_string(),
            side_b: "ignored".to_string(),
        });
    }
    Ok(diffs)
}

fn strict_dir_prefixes(path: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for (idx, b) in path.bytes().enumerate() {
        if b == b'/' && idx > 0 {
            out.push(&path[..idx]);
        }
    }
    out
}

fn find_blocking_parent(
    path: &str,
    rules: &[Rule],
    direct: &[Dfa],
    final_d_raw: &Dfa,
    alpha: &Alphabet,
) -> (Option<String>, Option<usize>) {
    for pref in strict_dir_prefixes(path) {
        if final_d_raw.accepts(alpha, pref) {
            let blocker = (0..rules.len())
                .rev()
                .find(|&j| !rules[j].negated && direct[j].accepts(alpha, pref));
            return (Some(pref.to_string()), blocker);
        }
    }
    (None, None)
}

fn rule_ignores_path(rule: &Rule, dfa: &Dfa, path: &str, alpha: &Alphabet) -> bool {
    if rule.negated {
        return false;
    }
    if !rule.dir_only && dfa.accepts(alpha, path) {
        return true;
    }
    strict_dir_prefixes(path)
        .into_iter()
        .any(|pref| dfa.accepts(alpha, pref))
}

fn find_earlier_ignorer(
    path: &str,
    idx: usize,
    rules: &[Rule],
    direct: &[Dfa],
    alpha: &Alphabet,
) -> Option<usize> {
    (0..idx)
        .rev()
        .find(|&j| rule_ignores_path(&rules[j], &direct[j], path, alpha))
}

fn find_later_ignorer(
    path: &str,
    idx: usize,
    rules: &[Rule],
    direct: &[Dfa],
    alpha: &Alphabet,
) -> Option<usize> {
    ((idx + 1)..rules.len()).find(|&j| rule_ignores_path(&rules[j], &direct[j], path, alpha))
}

fn find_later_negator(
    path: &str,
    idx: usize,
    rules: &[Rule],
    direct: &[Dfa],
    alpha: &Alphabet,
) -> Option<usize> {
    ((idx + 1)..rules.len()).find(|&j| {
        if !rules[j].negated {
            return false;
        }
        if !rules[j].dir_only && direct[j].accepts(alpha, path) {
            return true;
        }
        strict_dir_prefixes(path)
            .into_iter()
            .any(|pref| direct[j].accepts(alpha, pref))
    })
}

fn join_lines(lines: &[usize]) -> String {
    lines
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}
