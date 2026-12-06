# Contributing to Sarmal

Sarmal is published so that it can be broken. The most useful contribution is an attack; the next most useful is a test that would catch one.

## Ways to help

- **Break it.** Open an issue with the "I broke something" template, or report privately through the Security tab. See SECURITY.md.
- **Add a test.** `tests/properties.rs` states properties and tries to falsify them with random inputs. A new property, or a sharper version of an old one, is welcome.
- **Run it somewhere new.** Another operating system, another CPU, another compiler: report the `selftest` and `attack` output.
- **Pick an issue** labelled `good first issue`.

## Before you open a pull request

```
cargo build --release
cargo test --release
target/release/sarmal selftest      # must print 0 failed; also checks vectors.json
```

- Changes to the envelope format change `vectors.json`. Say so in the pull request and explain why.
- Keep the code free of new dependencies unless the pull request explains why one is needed.
- Every pull request runs CI (build, tests, selftest) and CodeQL. Only the owner merges.

By opening a pull request you agree that your contribution is published in this repository under its current terms (see README, "License").
