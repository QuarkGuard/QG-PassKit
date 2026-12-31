# QG-PassKit

QG-PassKit is a Rust command-line tool for password generation, Argon2id hashing, and verification. It is not a password manager and does not retain recoverable passwords.

## Features

- OS-backed cryptographic randomness through `rand::rngs::OsRng`.
- Rejection sampling for unbiased character selection.
- Configurable length, candidate count, and character classes.
- Optional exclusion of visually ambiguous characters.
- Argon2id password hashing and verification.
- Local storage of labels and PHC hashes only.
- Hidden terminal input for verification.

## Build and test

Requires stable Rust.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## Usage

```sh
qg-passkit generate --length 24
qg-passkit generate --length 20 --count 5
qg-passkit new email-account --length 24
qg-passkit verify email-account
qg-passkit list
qg-passkit remove email-account
```

The store location can be changed with the global `--store` option. Use `--help` for all options.

## Security notes

The store contains plaintext labels and Argon2id PHC hashes, not passwords. Anyone who obtains the file can attempt offline guesses against those hashes. Protect the file and its parent directory with operating-system permissions. The password printed by `new` is shown once; save it separately in a secure location.

Randomness and Argon2id are provided by established libraries. This project does not implement cryptographic primitives. The displayed entropy is a theoretical estimate based on the alphabet size and assumes independent, uniformly selected characters.

## License

Apache-2.0. See [LICENSE](LICENSE).
