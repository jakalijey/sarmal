# Fuzzing the envelope reader

The three `cargo-fuzz` targets are isolated in this crate and do not run as part of `cargo test`.
`libfuzzer-sys` is needed for the libFuzzer engine and is confined to this crate; the root
`Cargo.toml` and `Cargo.lock` are unchanged.

Install the nightly toolchain and cargo-fuzz:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
```

For Homebrew on macOS, make the keg-only rustup binary and Cargo-installed tools available:

```sh
export PATH="$(brew --prefix rustup)/bin:$HOME/.cargo/bin:$PATH"
```

Generate the committed test-vector 2 seed and populate the ignored working corpora:

```sh
python3 - <<'PY'
import json
from pathlib import Path

vectors = json.loads(Path("vectors.json").read_text())
vector = next(v for v in vectors if v["vector"] == 2)
seed = Path("fuzz/seeds/cell_open/valid-envelope")
seed.parent.mkdir(parents=True, exist_ok=True)
seed.write_bytes(bytes.fromhex(vector["envelope"]))
PY

mkdir -p fuzz/corpus/cell_open fuzz/corpus/cell_open_restamped
cp fuzz/seeds/cell_open/valid-envelope fuzz/corpus/cell_open/
printf '\000\001' > fuzz/corpus/cell_open_restamped/selector
```

Build both targets and fuzz arbitrary inputs for five minutes:

```sh
rustup run nightly cargo check --manifest-path fuzz/Cargo.toml --bins
rustup run nightly cargo fuzz run cell_open -- -max_total_time=300 -timeout=10 -print_final_stats=1
```

`cell_open` checks that the reference opens to `Sarmal test vector`, and that any successful
open is the same envelope apart from its 8-byte proof-of-work stamp. The stamp is not covered by
the seal, so a different valid stamp on the same envelope is also expected to open. Most random
inputs are rejected by format or stamp checks; this run alone does not exercise the deeper
cryptographic paths.

The second target changes one ciphertext-body byte and recomputes the stamp before calling
`Cell::open`, so the altered envelope reaches the seal check. Every case must fail specifically
at the seal; the target fails if the input opens or is rejected at another stage. It does not print
per-case output, avoiding stderr overhead during fuzzing. The stamp search is deliberately
expensive, so measure a case first and adjust `-runs` or `-timeout` as needed:

```sh
rustup run nightly cargo fuzz run cell_open_restamped -- -runs=100 -timeout=60 -print_final_stats=1
```

The third target, `header_restamped`, does the same to one header byte (never the version byte).
It expects the stage that must refuse the change: `no-epoch-key` for the epoch number,
`no-hand-strand` for flag bit 0, and the seal for every other byte, the ML-KEM ciphertext included:

```sh
rustup run nightly cargo fuzz run header_restamped -- -runs=100 -timeout=60 -print_final_stats=1
```

Before submitting a contribution, run the project checks as well:

```sh
cargo build --release
cargo test --release --locked
target/release/sarmal selftest
```

For the contribution report, record each command, actual elapsed duration, libFuzzer execution
count, and whether every restamped case reached the expected seal rejection. Do not treat
random-input rejection at the stamp as coverage of seal, AES-GCM, ML-KEM, or padding behavior.
