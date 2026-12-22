# globproof

Have you ever added a line to `.gitignore` or `CODEOWNERS`, assumed it worked, and found out weeks later that another rule silently overruled it?

`globproof` checks `.gitignore`, `.dockerignore`, and `CODEOWNERS` files for hidden traps like that. Instead of only testing files that happen to sit on your disk right now, it mathematically checks every possible file path and hands you a real example path that breaks.

## Video walkthrough

Watch the 48-second toolkit explainer (`globproof` appears at `0:18`):

https://github.com/user-attachments/assets/3174f9c0-a9b6-4846-af2a-9958787c93bb

## Three real bugs it catches

1. **A later rule wipes out an earlier team in `CODEOWNERS`.** Putting `*.md @tech-writers` at the bottom quietly overrides `/docs/*.md @docs-team` above it. GitHub won't warn you.
2. **A `!keep` rule in `.gitignore` that can never work.** Git doesn't look inside ignored folders, so `/build/` followed by `!build/release.manifest` still ignores the manifest file.
3. **A "cleanup" edit that secretly changes behavior.** Comparing your old `.gitignore` against your new one with `globproof diff` proves whether they match the exact same paths, or prints the shortest path where they disagree.

## Quick start (step by step)

You need [Rust (`cargo`)](https://rustup.rs/) installed. No external crates are downloaded.

1. Clone this repository and open a terminal inside it.
2. Check the sample `CODEOWNERS` file:

```bash
cargo run --quiet -- check examples/CODEOWNERS.sample
```

Output:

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

Read that like this: line 5 can *never* take effect because line 9 matches everything line 5 does, and `docs/.md` is a concrete example path showing why.

3. Check the sample `.gitignore` file:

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

4. Compare two versions of a rule file to see if your refactor changed anything:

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

## Commands and options

Build a fast local binary with `cargo build --release`, then run:

```text
globproof check [--format auto|gitignore|dockerignore|codeowners] [--json] [--max-states N] <file>
globproof diff  [--format auto|gitignore|dockerignore|codeowners] [--json] [--max-states N] <fileA> <fileB>
```

- `--format` is detected from the filename by default, or you can force `gitignore`, `dockerignore`, or `codeowners`.
- `--json` outputs machine-readable results for CI scripts.
- Exit codes: `0` means clean (or identical in `diff`), `1` means a bug or difference was found, `2` means bad arguments, a read error, or a pattern too huge for `--max-states`.

## Under the hood (for the curious)

Most glob tools just test a list of existing files. `globproof` turns each glob pattern into a tiny state machine (a minimized DFA), combines the rules in order using the exact quirks of `.gitignore`, `.dockerignore`, or `CODEOWNERS`, and runs a shortest-path search to build a real counterexample path whenever a rule is dead or two files disagree.

## Limits

- Checks one rule file at a time. It does not merge nested `.gitignore` files across subfolders or `.git/info/exclude`.
- Covers printable ASCII paths plus any non-ASCII characters written directly in your rules.
- If a pathological pattern grows past `--max-states` (default `4096`), `globproof` stops cleanly with exit code `2` instead of eating your RAM.

## Running the tests

```bash
cargo test
```

All 18 tests include an independent brute-force glob matcher that cross-checks the state machine and verifies that every printed example path really triggers the bug it claims.

## License

MIT. See [LICENSE](LICENSE).
