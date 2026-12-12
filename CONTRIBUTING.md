# Contributing

AXCrypt is released under the [MIT License](LICENSE).

## Code contributions

Pull requests are welcome. For larger changes, open an issue first to discuss
the approach. Every change is reviewed by the project owner before merging.
By submitting a contribution you agree that it is licensed under the MIT
License.

## Reports

Reports are welcome through **Issues**:

- **Bugs**: include steps to reproduce, expected and actual behavior, version
  and operating system.
- **Ideas / requests**: describe the feature and the use case behind it.
- **Security vulnerabilities**: do NOT open a public issue — follow
  [`SECURITY.md`](SECURITY.md).

## Build and test

```bash
cargo build --release          # core + CLI + GUI
cargo test -p axcrypt-core     # core test suite
cargo fmt --all                # formatting
cargo clippy -p axcrypt-core   # lints
```
