mod charset;
mod generator;
mod hasher;
mod store;

use charset::CharsetOptions;
use clap::{Parser, Subcommand};
use hasher::PasswordHasherWrapper;
use std::io::{self, Write};
use std::path::PathBuf;
use store::PasswordStore;
use zeroize::Zeroize;

const MAX_PASSWORD_LENGTH: usize = 4096;

#[derive(Parser)]
#[command(
    name = "qg-passkit",
    about = "Password generation and Argon2id verification"
)]
struct Cli {
    /// Path to the hash store.
    #[arg(long, default_value = "qg-passkit-store.txt")]
    store: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a password without storing it.
    Generate {
        /// Password length: 1 to 4096 characters.
        #[arg(
            short,
            long,
            default_value_t = 20,
            value_parser = clap::value_parser!(usize).range(1..=MAX_PASSWORD_LENGTH)
        )]
        length: usize,

        /// Number of passwords to generate.
        #[arg(
            long,
            default_value_t = 1,
            value_parser = clap::value_parser!(usize).range(1..)
        )]
        count: usize,

        /// Do not use symbols.
        #[arg(long)]
        no_symbols: bool,

        /// Exclude visually ambiguous characters: 0/O/1/l/I.
        #[arg(long)]
        exclude_ambiguous: bool,
    },

    /// Generate a password and store its Argon2id hash.
    New {
        /// Entry label.
        label: String,

        /// Password length: 1 to 4096 characters.
        #[arg(
            short,
            long,
            default_value_t = 20,
            value_parser = clap::value_parser!(usize).range(1..=MAX_PASSWORD_LENGTH)
        )]
        length: usize,

        /// Do not use symbols.
        #[arg(long)]
        no_symbols: bool,

        /// Exclude visually ambiguous characters: 0/O/1/l/I.
        #[arg(long)]
        exclude_ambiguous: bool,
    },

    /// Verify an entered password against a stored hash.
    Verify {
        /// Entry label.
        label: String,
    },

    /// List stored labels.
    List,

    /// Remove an entry from the store.
    Remove {
        /// Entry label.
        label: String,
    },
}

/// Безопасно читает пароль без отображения символов.
fn read_password_hidden(prompt: &str) -> Result<String, io::Error> {
    print!("{prompt}");
    io::stdout().flush()?;

    rpassword::read_password()
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::Generate {
            length,
            count,
            no_symbols,
            exclude_ambiguous,
        } => {
            let opts = CharsetOptions {
                symbols: !no_symbols,
                exclude_ambiguous,
                ..Default::default()
            };

            let alphabet_len = charset::build_charset(opts).len();
            let entropy = charset::entropy_bits(alphabet_len, length);

            match generator::generate_candidates(count, length, opts) {
                Ok(passwords) => {
                    for password in &passwords {
                        println!("{password}");
                    }

                    eprintln!(
                        "\nЭнтропия одного пароля: ~{entropy:.1} бит \
                         (алфавит: {alphabet_len} символов)"
                    );
                }

                Err(error) => {
                    eprintln!("Generation failed: {error}");
                    std::process::exit(1);
                }
            }
        }

        Command::New {
            label,
            length,
            no_symbols,
            exclude_ambiguous,
        } => {
            let opts = CharsetOptions {
                symbols: !no_symbols,
                exclude_ambiguous,
                ..Default::default()
            };

            let mut password = match generator::generate_password(length, opts) {
                Ok(password) => password,

                Err(error) => {
                    eprintln!("Generation failed: {error}");
                    std::process::exit(1);
                }
            };

            let hasher = PasswordHasherWrapper::default_params();

            let phc_hash = match hasher.hash(&password) {
                Ok(hash) => hash,

                Err(error) => {
                    eprintln!("Hashing failed: {error}");
                    password.zeroize();
                    std::process::exit(1);
                }
            };

            let mut store = match PasswordStore::load_or_create(&cli.store) {
                Ok(store) => store,

                Err(error) => {
                    eprintln!("Could not open store: {error}");
                    password.zeroize();
                    std::process::exit(1);
                }
            };

            match store.add(&label, &phc_hash) {
                Ok(()) => {
                    println!("Hash saved under label {label:?}.");

                    println!("\nGenerated password (save it now):");
                    println!("{password}");

                    println!("\nФайл хранилища: {:?}", cli.store);

                    println!("\nThe password is displayed only once.");

                    password.zeroize();
                }

                Err(error) => {
                    eprintln!("Ошибка сохранения: {error}");
                    password.zeroize();
                    std::process::exit(1);
                }
            }
        }

        Command::Verify { label } => {
            let store = match PasswordStore::load_or_create(&cli.store) {
                Ok(store) => store,

                Err(error) => {
                    eprintln!("Could not open store: {error}");
                    std::process::exit(1);
                }
            };

            let stored_hash = match store.get(&label) {
                Ok(hash) => hash,

                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            };

            let mut entered = match read_password_hidden("Enter password to verify: ") {
                Ok(password) => password,

                Err(error) => {
                    eprintln!("Could not read password: {error}");
                    std::process::exit(1);
                }
            };

            let hasher = PasswordHasherWrapper::default_params();
            let result = hasher.verify(&entered, stored_hash);

            entered.zeroize();

            match result {
                Ok(true) => {
                    println!("\n✅ Password is correct");
                }

                Ok(false) => {
                    println!("\n❌ Password is incorrect");
                    std::process::exit(1);
                }

                Err(error) => {
                    eprintln!("Ошибка проверки: {error}");
                    std::process::exit(1);
                }
            }
        }

        Command::List => {
            let store = match PasswordStore::load_or_create(&cli.store) {
                Ok(store) => store,

                Err(error) => {
                    eprintln!("Could not open store: {error}");
                    std::process::exit(1);
                }
            };

            let labels = store.list_labels();

            if labels.is_empty() {
                println!("Store is empty.");
            } else {
                for label in labels {
                    println!("{label}");
                }
            }
        }

        Command::Remove { label } => {
            let mut store = match PasswordStore::load_or_create(&cli.store) {
                Ok(store) => store,

                Err(error) => {
                    eprintln!("Could not open store: {error}");
                    std::process::exit(1);
                }
            };

            match store.remove(&label) {
                Ok(()) => {
                    println!("Метка {label:?} removed successfully.");
                }

                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
    }
}
