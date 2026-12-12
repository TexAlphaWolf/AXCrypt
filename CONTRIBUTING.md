# Contributing

AXCrypt is a **proprietary project** (see [`LICENSE`](LICENSE)). The code is
published for reference and evaluation.

## Code contributions

External contributions (pull requests, forks, patches) are not accepted
without prior written agreement with the project owner. Pull requests that
were not agreed upon will be closed.

## Reports

Reports are welcome through **Issues**:

- **Bugs**: include steps to reproduce, expected and actual behavior, version
  and operating system.
- **Ideas / requests**: describe the feature and the use case behind it.
- **Security vulnerabilities**: do NOT open a public issue — follow
  [`SECURITY.md`](SECURITY.md).

## Build and test (for authorized contributors)

```bash
cargo build --release          # core + CLI + GUI
cargo test -p axcrypt-core     # core test suite
cargo fmt --all                # formatting
cargo clippy -p axcrypt-core   # lints
```
