# globproof

Zero-dependency Rust CLI that formally checks `.gitignore`, `.dockerignore`, and `CODEOWNERS` files using finite automata and synthesizes the shortest concrete counterexample path for every hazard or behavioral difference.

Instead of sampling repository files, `globproof` compiles every glob rule into a minimized DFA over compressed byte equivalence classes and decides shadowing, unreachable `!negations`, redundancy, and cross-file equivalence over the entire infinite language of valid paths.

## Why

Path-matching rules fail silently:

- In `CODEOWNERS`, a later broad rule (`*.md @tech-writers`) can completely shadow an earlier team rule (`/docs/*.md @docs-team`) with no warning.
- In `.gitignore`, git never descends into an ignored directory, so `/build/` followed by `!build/release.manifest` silently leaves `build/release.manifest` ignored.
- Refactoring a `.gitignore` or `CODEOWNERS` file without an equivalence proof can quietly invert behavior on edge-case paths (for example, unanchored `build/` vs root-anchored `build/*` diverge on `a/build/a`).

## Usage

```bash
cargo build --release
```

### Check a file for dead rules and unreachable negations

```bash
cargo run --quiet -- check examples/CODEOWNERS.sample
```

```text
globproof check: examples/CODEOWNERS.sample (codeowners, 7 rules)

[shadowed] line 5: /docs/*.md @docs-team
  reason:  overridden by line 9 (*.md @tech-writers)
  witness: docs/.md

[shadowed] line 6: /services/payments/ @payments-team
  reason:  overridden by lines 10, 13; witness matched by line 10 (/services/** @platform-eng)
  witness: services/payments/a

found 2 hazard(s) (2 shadowed, 0 unreachable_negation, 0 redundant)
```

```bash
cargo run --quiet -- check examples/old.gitignore
```

```text
globproof check: examples/old.gitignore (gitignore, 5 rules)

[unreachable_negation] line 3: !build/release.manifest
  reason:  parent directory 'build/' is ignored by line 2 (/build/); git does not descend into ignored directories
  witness: build/release.manifest

[redundant] line 7: debug.log
  reason:  already ignored by earlier rule on line 6 (*.log)
  witness: debug.log

found 2 hazard(s) (0 shadowed, 1 unreachable_negation, 1 redundant)
```

```bash
cargo run --quiet -- check examples/new.gitignore
```

```text
globproof check: examples/new.gitignore (gitignore, 5 rules)
ok: no shadowed, unreachable, or redundant rules
```

### Prove behavioral equivalence (or get shortest counterexamples)

```bash
cargo run --quiet -- diff examples/old.gitignore examples/new.gitignore
```

```text
globproof diff: examples/old.gitignore vs examples/new.gitignore (gitignore)
NOT EQUIVALENT

witness: build/release.manifest
  A (examples/old.gitignore): ignored
  B (examples/new.gitignore): kept
witness: .bak
  A (examples/old.gitignore): kept
  B (examples/new.gitignore): ignored
```

### CLI reference

```text
globproof check [--format auto|gitignore|dockerignore|codeowners] [--json] [--max-states N] <file>
globproof diff  [--format auto|gitignore|dockerignore|codeowners] [--json] [--max-states N] <fileA> <fileB>
```

Exit codes:
- `0`: clean (`check`) or behaviorally equivalent (`diff`)
- `1`: hazards detected (`check`) or behavioral difference found (`diff`)
- `2`: invalid arguments, I/O error, or DFA state cap exceeded

## How it works

1. **Format-accurate parsing (`src/glob.rs`)**: Handles `?`, `*`, `**`, `[abc]`/`[a-z]`/`[!a-z]`, escapes (`\#`, `\!`, `\ `), trailing unescaped spaces, leading/middle/trailing `/`, and per-format semantics:
   - `.gitignore`: unanchored unless a non-trailing `/` appears; directory pruning is modeled as `F_ignored = F_raw U (D_raw / U)`, so `!negations` under an ignored parent directory are detected as unreachable.
   - `.dockerignore`: root-anchored (`filepath.Clean` style); BuildKit permits re-including paths inside excluded directories.
   - `CODEOWNERS`: last-match-wins over files; trailing `/` matches all descendants recursively while non-trailing-slash patterns like `docs/*` match direct paths only.
2. **Automata engine (`src/automata.rs`)**: Partitions the byte alphabet into minimal equivalence classes, compiles each pattern via Thompson NFA -> subset construction -> Moore partition minimization, intersects with the valid-path universe `U = [^/]+('/'[^/]+)*`, and enforces a defensive state cap (default `4096`) against pathological globs.
3. **Witness synthesis (`src/rules.rs`)**: Runs breadth-first search over the difference DFA (`L(A) \ L(B)` or dead-rule language) ordered by human-readable class representatives to emit a shortest concrete path.

## Scope & limits

- Operates on a single rule file at a time (does not merge nested `.gitignore` files across subdirectories or `.git/info/exclude`).
- Path universe covers printable ASCII (`0x20..=0x7E`) plus any non-ASCII bytes explicitly present in the input patterns.
- Pathological patterns that exceed `--max-states` abort cleanly with exit code `2` rather than exhausting memory.

## Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

The integration suite (`tests/integration.rs`, 18 tests) includes an independent brute-force backtracking glob oracle that cross-checks DFA membership across pattern/path matrices and verifies that every synthesized witness from `check` and `diff` actually triggers the reported rule, unreachable negation, or divergence.

## License

MIT — see [LICENSE](LICENSE).
