# Contributing to APIShield

Thanks for helping make API security testing safer and more accurate.

## Ground rules

- **Safety first.** Changes must not weaken scope enforcement, SSRF protection, redaction or the authorization gate. New checks must be non-destructive by default; anything that can change state must be marked `intrusive = True`.
- **Evidence over guesses.** New rules need clear evidence, an honest confidence level and a false-positive strategy. Inconclusive signals should be `needs_manual_verification`.
- **Never test systems you don't own.** Tests and examples must use the local labs in `backend/tests/labs/`.

## Workflow

1. Open an issue describing the bug or proposal (security issues: see [SECURITY.md](SECURITY.md)).
2. Fork, create a branch, and make focused commits using [Conventional Commits](https://www.conventionalcommits.org/).
3. Run the checks described in [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) — backend, SDK, frontend and e2e.
4. Update documentation (`docs/`, README, CHANGELOG) when behaviour changes.
5. Open a pull request using the template.

## Adding a scanner

See [docs/SCANNER_ENGINE.md](docs/SCANNER_ENGINE.md#scanner-interface). Every scanner needs a positive test against the vulnerable lab and a negative test against the hardened lab.

## Code of conduct

Be respectful and constructive. Harassment or discrimination of any kind is not tolerated.
