# Contributing

Bug reports, questions and pull requests are welcome.

**Found a vulnerability?** Report it privately, as [SECURITY.md](SECURITY.md) explains. Please
do not open an issue for it.

## Before a large change

Open an issue first. The core stays small on purpose: something enters it only if every module
needs it and the security of the whole depends on it. Everything else is a module, often in
its own repository. [docs/architecture.md](docs/architecture.md) describes the layers.

## Working on the code

You need a stable [Rust](https://rustup.rs) toolchain. These are the checks CI runs on every
pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The tests open real QUIC connections between devices on your machine, so a firewall may ask
for permission. CI also builds the library for iOS and Android and fuzzes the parsers; to run
a fuzz target yourself:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run device_log
```

## Pull requests

- Commit messages follow `type(scope): description`, for example
  `fix(pairing): an expired invitation is reported as expired`. Types in use: `feat`, `fix`,
  `docs`, `test`, `ci`, `chore`.
- A change in behaviour comes with a test and with its page in `docs/`.
- A change to what is sent between devices, to pairing or to permissions also updates
  [docs/security.md](docs/security.md).
- Public items are documented.

By contributing, you agree that your work is licensed under MIT or Apache-2.0, like the rest
of the project.
