mod bench;
mod profile;

use mastery::{
    InvalidKeyLength, KEY_LEN, KeyDeriver, MAX_KEY_LEN, VariableLengthKey, WorkFactor,
    generate_salt,
};
use std::collections::HashMap;
use std::error::Error;
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroizing;

const HELP: &str =
"mastery — reproducible password-based key derivation

Usage:
  mastery init --profile FILE --context TEXT [--derive] [OPTIONS]
  mastery derive --profile FILE
  mastery [derive] --salt HEX --context TEXT [OPTIONS]
  mastery bench [--samples N] [--memory-kib N] [--iterations N] [--parallelism N]
  mastery salt
  mastery --help
  mastery --version

Commands:
  init      Generate a salt and save public derivation settings to a new TOML
            profile. Add --derive to also print its first key.
  derive    Derive a key from a profile or explicit settings.
  bench     Measure Argon2id latency with preset or custom work factors.
  salt      Print a fresh random 16-byte salt as hexadecimal.

Options:
  --profile FILE      Profile to create or read
  --salt HEX          Saved public salt (at least 16 bytes, hexadecimal)
  --context TEXT      Purpose of the key (UTF-8, may be empty)
  --index N           Key index, 0 through 18446744073709551615 (default: 0)
  --key-length N      Key length in bytes, 1 through 8160 (default: 32)
  --memory-kib N      Argon2 memory in KiB (default: 65536)
  --iterations N      Argon2 passes (default: 3)
  --parallelism N     Argon2 lanes (default: 1)
  --samples N         Timed runs per work factor for bench (default: 5)

Key commands prompt without echo when stdin is a terminal. Otherwise they read
exact password bytes from stdin, including trailing newlines. They emit a secret
key as hexadecimal on stdout. Profiles contain public metadata only.
";

type CliResult<T> = Result<T, Box<dyn Error>>;

fn validate_cost(cost: WorkFactor) -> CliResult<()> {
    argon2::Params::new(
        cost.memory_kib,
        cost.iterations,
        cost.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|error| format!("invalid work factor: {error}"))?;
    Ok(())
}

struct DeriveOptions {
    salt: Vec<u8>,
    context: String,
    index: u64,
    key_length: usize,
    cost: WorkFactor,
}

impl DeriveOptions {
    fn validate_key_length(key_length: usize) -> CliResult<usize> {
        if !(1..=MAX_KEY_LEN).contains(&key_length) {
            return Err(InvalidKeyLength.into());
        }
        Ok(key_length)
    }

    fn derive_key(&self, confirm: bool) -> CliResult<VariableLengthKey> {
        let password = read_password(confirm)?;
        let deriver = KeyDeriver::new(&password, &self.salt, self.cost)?;
        drop(password);
        Ok(deriver.derive_key_with_length(self.context.as_bytes(), self.index, self.key_length)?)
    }
}

#[derive(Clone, Copy)]
enum Command {
    Init,
    Derive,
    Bench,
}

struct Flags<'a> {
    values: HashMap<&'a str, &'a str>,
    emit_key: bool,
}

impl<'a> Flags<'a> {
    fn parse(args: &'a [String], command: Command) -> CliResult<Self> {
        let mut flags = Self {
            values: HashMap::new(),
            emit_key: false,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(flag) = args.next() {
            if matches!(command, Command::Init) && flag == "--derive" {
                if flags.emit_key {
                    return Err("duplicate option: --derive".into());
                }
                flags.emit_key = true;
                continue;
            }
            match (command, flag) {
                (_, "--memory-kib" | "--iterations" | "--parallelism") => {}
                (
                    Command::Init | Command::Derive,
                    "--profile" | "--context" | "--index" | "--key-length",
                ) => {}
                (Command::Derive, "--salt") | (Command::Bench, "--samples") => {}
                _ => return Err(format!("unknown option: {flag}").into()),
            }
            let value = args
                .next()
                .ok_or_else(|| format!("{flag} requires a value"))?;
            if flags.values.insert(flag, value).is_some() {
                return Err(format!("duplicate option: {flag}").into());
            }
        }
        Ok(flags)
    }

    fn required(&self, flag: &str) -> CliResult<&'a str> {
        self.values
            .get(flag)
            .copied()
            .ok_or_else(|| format!("missing {flag}").into())
    }

    fn number<T: std::str::FromStr>(&self, flag: &str, default: T) -> CliResult<T> {
        match self.values.get(flag) {
            Some(value) => value.parse().map_err(|_| format!("invalid {flag}").into()),
            None => Ok(default),
        }
    }

    fn work_factor(&self) -> CliResult<WorkFactor> {
        let defaults = WorkFactor::default();
        let cost = WorkFactor {
            memory_kib: self.number("--memory-kib", defaults.memory_kib)?,
            iterations: self.number("--iterations", defaults.iterations)?,
            parallelism: self.number("--parallelism", defaults.parallelism)?,
        };
        validate_cost(cost)?;
        Ok(cost)
    }

    fn derivation_settings(&self, salt: Vec<u8>) -> CliResult<DeriveOptions> {
        let cost = self.work_factor()?;
        Ok(DeriveOptions {
            salt,
            context: self.required("--context")?.into(),
            index: self.number("--index", 0)?,
            key_length: DeriveOptions::validate_key_length(self.number("--key-length", KEY_LEN)?)?,
            cost,
        })
    }
}

fn decode_salt(value: &str) -> CliResult<Vec<u8>> {
    if value.len() < mastery::SALT_LEN * 2 || !value.len().is_multiple_of(2) {
        return Err("salt must be hexadecimal encoding at least 16 bytes".into());
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
            match (digit(pair[0]), digit(pair[1])) {
                (Some(high), Some(low)) => Ok(high * 16 + low),
                _ => Err("salt contains a non-hexadecimal character".into()),
            }
        })
        .collect()
}

fn write_hex(bytes: &[u8], mut output: impl Write) -> io::Result<()> {
    for byte in bytes {
        write!(output, "{byte:02x}")?;
    }
    Ok(())
}

fn print_hex(bytes: &[u8]) -> io::Result<()> {
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    write_hex(bytes, &mut stdout)?;
    writeln!(stdout)?;
    stdout.flush()
}

fn prompt_password(prompt: &str) -> io::Result<Zeroizing<String>> {
    let config = rpassword::ConfigBuilder::new()
        .password_feedback_hide()
        .output_writer(io::stderr())
        .build();
    rpassword::prompt_password_with_config(prompt, config).map(Zeroizing::new)
}

fn read_password(confirm: bool) -> CliResult<Zeroizing<Vec<u8>>> {
    let mut stdin = io::stdin().lock();
    if !stdin.is_terminal() {
        let mut password = Zeroizing::new(Vec::new());
        stdin.read_to_end(&mut password)?;
        return Ok(password);
    }
    drop(stdin);

    let mut password = prompt_password("Password: ")?;
    if confirm && *password != *prompt_password("Confirm password: ")? {
        return Err("passwords do not match".into());
    }
    Ok(Zeroizing::new(std::mem::take(&mut *password).into_bytes()))
}

fn init(args: &[String]) -> CliResult<()> {
    let flags = Flags::parse(args, Command::Init)?;
    let path = Path::new(flags.required("--profile")?);
    // Check up front to avoid a prompt when the destination already exists.
    profile::ensure_new(path)?;
    let options = flags.derivation_settings(generate_salt()?.to_vec())?;
    let profile = profile::encode(&options)?;
    let key = flags
        .emit_key
        .then(|| options.derive_key(true))
        .transpose()?;

    profile::save(path, &profile)?;
    if let Some(key) = key {
        print_hex(key.as_bytes())?;
    }
    Ok(())
}

fn derive(args: &[String]) -> CliResult<()> {
    let flags = Flags::parse(args, Command::Derive)?;
    let options = if let Some(path) = flags.values.get("--profile") {
        if flags.values.len() != 1 {
            return Err("--profile must be used on its own when deriving a key".into());
        }
        profile::load(Path::new(path))?
    } else {
        flags.derivation_settings(decode_salt(flags.required("--salt")?)?)?
    };
    let key = options.derive_key(false)?;
    print_hex(key.as_bytes())?;
    Ok(())
}

fn run() -> CliResult<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h") if args.len() <= 1 => print!("{HELP}"),
        Some("--version" | "-V") if args.len() == 1 => {
            println!(
                "mastery {} (KDF v{})",
                env!("CARGO_PKG_VERSION"),
                mastery::KDF_VERSION
            );
        }
        Some("salt") if args.len() == 1 => print_hex(&generate_salt()?)?,
        Some("derive" | "init" | "bench")
            if args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h") =>
        {
            print!("{HELP}");
        }
        Some("init") => init(&args[1..])?,
        Some("derive") => derive(&args[1..])?,
        Some("bench") => bench::run(&args[1..])?,
        Some(option) if option.starts_with("--") => derive(&args)?,
        _ => return Err("unknown command or extra arguments; use mastery --help".into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kdf: {error}");
            ExitCode::FAILURE
        }
    }
}
