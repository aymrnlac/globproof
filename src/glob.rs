use crate::automata::{Alphabet, AutomataError, CharSet, Dfa, Frag, Nfa};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Gitignore,
    Dockerignore,
    Codeowners,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Gitignore => "gitignore",
            Format::Dockerignore => "dockerignore",
            Format::Codeowners => "codeowners",
        }
    }

    pub fn detect(path: &str) -> Self {
        let lower = path.to_ascii_lowercase();
        let file = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
        if file.contains("codeowners") {
            Format::Codeowners
        } else if file.contains("dockerignore") {
            Format::Dockerignore
        } else {
            Format::Gitignore
        }
    }

    pub fn parse_flag(s: &str) -> Result<Option<Self>, String> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(None),
            "gitignore" => Ok(Some(Format::Gitignore)),
            "dockerignore" => Ok(Some(Format::Dockerignore)),
            "codeowners" => Ok(Some(Format::Codeowners)),
            _ => Err(format!(
                "unknown format '{s}' (expected: auto, gitignore, dockerignore, codeowners)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Tok {
    Star,
    Any,
    Class { set: CharSet, negated: bool },
}

#[derive(Debug, Clone)]
pub enum Segment {
    GlobStar,
    Tokens(Vec<Tok>),
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub line: usize,
    pub raw_line: String,
    pub pattern: String,
    pub negated: bool,
    pub dir_only: bool,
    pub anchored: bool,
    pub segments: Vec<Segment>,
    pub owners: Vec<String>,
}

/// Parse all active rules from a `.gitignore`, `.dockerignore`, or `CODEOWNERS` file.
pub fn parse_rules(content: &str, format: Format) -> Vec<Rule> {
    let mut rules = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rule) = parse_line(line_no, line, format) {
            rules.push(rule);
        }
    }
    rules
}

fn parse_line(line_no: usize, line: &str, format: Format) -> Option<Rule> {
    match format {
        Format::Gitignore | Format::Dockerignore => {
            let trimmed = strip_trailing_unescaped_spaces(line);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let raw_line = trimmed.to_string();
            let (negated, rest) = if let Some(r) = trimmed.strip_prefix('!') {
                (true, r)
            } else {
                (false, trimmed)
            };
            if rest.is_empty() {
                return None;
            }
            let (anchored, dir_only, segments) = parse_glob_pattern(rest, format)?;
            Some(Rule {
                line: line_no,
                raw_line,
                pattern: trimmed.to_string(),
                negated,
                dir_only,
                anchored,
                segments,
                owners: Vec::new(),
            })
        }
        Format::Codeowners => {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let (pat, rest) = split_codeowners_line(trimmed);
            if pat.is_empty() {
                return None;
            }
            // Strip inline comments after owners if any (e.g. `*.rs @team # note`)
            let mut owners = Vec::new();
            for tok in rest.split_whitespace() {
                if tok.starts_with('#') {
                    break;
                }
                owners.push(tok.to_string());
            }
            let (anchored, dir_only, segments) = parse_glob_pattern(pat, format)?;
            Some(Rule {
                line: line_no,
                raw_line: trimmed.to_string(),
                pattern: pat.to_string(),
                negated: false,
                dir_only,
                anchored,
                segments,
                owners,
            })
        }
    }
}

fn strip_trailing_unescaped_spaces(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut bs = 0;
        let mut j = end - 1;
        while j > 0 && bytes[j - 1] == b'\\' {
            bs += 1;
            j -= 1;
        }
        if bs % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

fn split_codeowners_line(line: &str) -> (&str, &str) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b' ' || bytes[i] == b'\t' {
            return (&line[..i], line[i..].trim());
        }
        i += 1;
    }
    (line, "")
}

fn parse_glob_pattern(raw: &str, format: Format) -> Option<(bool, bool, Vec<Segment>)> {
    let mut s = raw;
    let dir_only;
    let anchored;

    match format {
        Format::Dockerignore => {
            while let Some(r) = s.strip_prefix("./") {
                s = r;
            }
            s = s.trim_start_matches('/').trim_end_matches('/');
            if s.is_empty() || s == "." {
                return None;
            }
            anchored = true;
            dir_only = false;
        }
        Format::Gitignore | Format::Codeowners => {
            if s.ends_with('/') {
                dir_only = true;
                s = s.trim_end_matches('/');
            } else {
                dir_only = false;
            }
            if s.is_empty() {
                return None;
            }
            if s.contains('/') {
                anchored = true;
                s = s.trim_start_matches('/');
            } else {
                anchored = false;
            }
            if s.is_empty() {
                return None;
            }
        }
    }

    let mut segments = Vec::new();
    for part in s.split('/') {
        if part.is_empty() {
            continue;
        }
        if part == "**" {
            if !matches!(segments.last(), Some(Segment::GlobStar)) {
                segments.push(Segment::GlobStar);
            }
        } else {
            let toks = parse_segment_tokens(part);
            segments.push(Segment::Tokens(toks));
        }
    }
    if segments.is_empty() {
        return None;
    }
    Some((anchored, dir_only, segments))
}

fn parse_segment_tokens(seg: &str) -> Vec<Tok> {
    let b = seg.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                if i + 1 < b.len() {
                    out.push(Tok::Class {
                        set: CharSet::single(b[i + 1]),
                        negated: false,
                    });
                    i += 2;
                } else {
                    out.push(Tok::Class {
                        set: CharSet::single(b'\\'),
                        negated: false,
                    });
                    i += 1;
                }
            }
            b'*' => {
                // Consecutive '*' inside a segment collapse to one Star.
                while i + 1 < b.len() && b[i + 1] == b'*' {
                    i += 1;
                }
                if !matches!(out.last(), Some(Tok::Star)) {
                    out.push(Tok::Star);
                }
                i += 1;
            }
            b'?' => {
                out.push(Tok::Any);
                i += 1;
            }
            b'[' => {
                if let Some((tok, next_i)) = parse_char_class(b, i) {
                    out.push(tok);
                    i = next_i;
                } else {
                    out.push(Tok::Class {
                        set: CharSet::single(b'['),
                        negated: false,
                    });
                    i += 1;
                }
            }
            ch => {
                out.push(Tok::Class {
                    set: CharSet::single(ch),
                    negated: false,
                });
                i += 1;
            }
        }
    }
    out
}

fn parse_char_class(b: &[u8], start: usize) -> Option<(Tok, usize)> {
    let mut i = start + 1;
    if i >= b.len() {
        return None;
    }
    let negated = if b[i] == b'!' || b[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let mut set = CharSet::empty();
    let mut first = true;
    while i < b.len() {
        if b[i] == b']' && !first {
            return Some((Tok::Class { set, negated }, i + 1));
        }
        first = false;
        let (ch, next) = read_class_byte(b, i);
        i = next;
        // Check range `a-z` (only when '-' is followed by a byte other than ']')
        if i + 1 < b.len() && b[i] == b'-' && b[i + 1] != b']' {
            let (hi, next2) = read_class_byte(b, i + 1);
            set.insert_range(ch, hi);
            i = next2;
        } else {
            set.insert(ch);
        }
    }
    None
}

fn read_class_byte(b: &[u8], i: usize) -> (u8, usize) {
    if b[i] == b'\\' && i + 1 < b.len() {
        (b[i + 1], i + 2)
    } else {
        (b[i], i + 1)
    }
}

/// Collect all CharSets referenced by a set of rules to build a shared equivalence-class Alphabet.
pub fn collect_charsets(rule_lists: &[&[Rule]]) -> Vec<CharSet> {
    let mut sets = Vec::new();
    for rules in rule_lists {
        for r in *rules {
            for seg in &r.segments {
                if let Segment::Tokens(toks) = seg {
                    for tok in toks {
                        if let Tok::Class { set, .. } = tok {
                            sets.push(*set);
                        }
                    }
                }
            }
        }
    }
    sets
}

/// Compile a parsed Rule's direct path-match pattern into a minimized DFA ⊆ U.
pub fn compile_rule_dfa(
    rule: &Rule,
    alpha: &Alphabet,
    valid_paths: &Dfa,
    max_states: usize,
) -> Result<Dfa, AutomataError> {
    let slash = CharSet::single(b'/');
    let non_slash = alpha.universe.diff(slash);
    let mut nfa = Nfa::new();

    let frag = build_pattern_frag(&mut nfa, rule, non_slash, slash);
    let raw = nfa.to_dfa(frag, alpha, max_states)?;
    raw.intersect(valid_paths, max_states)
}

fn make_any_prefix_dirs(nfa: &mut Nfa, non_slash: CharSet, slash: CharSet) -> Frag {
    let one_seg = {
        let c = nfa.charset(non_slash);
        nfa.plus(c)
    };
    let sl = nfa.charset(slash);
    let dir_sl = nfa.concat(one_seg, sl);
    nfa.star(dir_sl)
}

fn make_any_valid_path(nfa: &mut Nfa, non_slash: CharSet, slash: CharSet) -> Frag {
    let first = {
        let c = nfa.charset(non_slash);
        nfa.plus(c)
    };
    let sl = nfa.charset(slash);
    let rest_seg = {
        let c = nfa.charset(non_slash);
        nfa.plus(c)
    };
    let sl_seg = nfa.concat(sl, rest_seg);
    let tail = nfa.star(sl_seg);
    nfa.concat(first, tail)
}

fn build_pattern_frag(nfa: &mut Nfa, rule: &Rule, non_slash: CharSet, slash: CharSet) -> Frag {
    if rule.segments.len() == 1 && matches!(rule.segments[0], Segment::GlobStar) {
        return make_any_valid_path(nfa, non_slash, slash);
    }

    let mut frag: Option<Frag> = None;
    let mut prev_was_globstar = false;

    if !rule.anchored {
        frag = Some(make_any_prefix_dirs(nfa, non_slash, slash));
        prev_was_globstar = true;
    }

    let last_idx = rule.segments.len() - 1;
    for (i, seg) in rule.segments.iter().enumerate() {
        match seg {
            Segment::GlobStar => {
                if frag.is_none() {
                    frag = Some(make_any_prefix_dirs(nfa, non_slash, slash));
                } else if i == last_idx {
                    let sl = nfa.charset(slash);
                    let any_path = make_any_valid_path(nfa, non_slash, slash);
                    let suffix = nfa.concat(sl, any_path);
                    frag = Some(nfa.concat(frag.unwrap(), suffix));
                } else {
                    let sl = nfa.charset(slash);
                    let dirs = make_any_prefix_dirs(nfa, non_slash, slash);
                    let mid = nfa.concat(sl, dirs);
                    frag = Some(nfa.concat(frag.unwrap(), mid));
                }
                prev_was_globstar = true;
            }
            Segment::Tokens(toks) => {
                let seg_frag = build_segment_frag(nfa, toks, non_slash);
                frag = match frag {
                    None => Some(seg_frag),
                    Some(prev) if prev_was_globstar => Some(nfa.concat(prev, seg_frag)),
                    Some(prev) => {
                        let sl = nfa.charset(slash);
                        let with_sl = nfa.concat(prev, sl);
                        Some(nfa.concat(with_sl, seg_frag))
                    }
                };
                prev_was_globstar = false;
            }
        }
    }

    frag.unwrap_or_else(|| nfa.empty())
}

fn build_segment_frag(nfa: &mut Nfa, toks: &[Tok], non_slash: CharSet) -> Frag {
    let mut frag: Option<Frag> = None;
    for tok in toks {
        let piece = match tok {
            Tok::Star => {
                let c = nfa.charset(non_slash);
                nfa.star(c)
            }
            Tok::Any => nfa.charset(non_slash),
            Tok::Class { set, negated } => {
                let cs = if *negated {
                    non_slash.diff(*set)
                } else {
                    set.intersect(non_slash)
                };
                nfa.charset(cs)
            }
        };
        frag = match frag {
            None => Some(piece),
            Some(prev) => Some(nfa.concat(prev, piece)),
        };
    }
    frag.unwrap_or_else(|| nfa.empty())
}
