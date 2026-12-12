use crate::{CliResult, DeriveOptions, decode_salt, write_hex};
use mastery::{KDF_VERSION, KEY_LEN, WorkFactor};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

const MAX_PROFILE_BYTES: usize = 64 * 1024;
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_ITERATIONS: u32 = 32;
const MAX_PARALLELISM: u32 = 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    kdf_version: u32,
    salt: String,
    context: String,
    // Decimal string needed because all TOML ints are signed
    index: String,
    #[serde(default = "default_key_length")]
    key_length: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

fn default_key_length() -> usize {
    KEY_LEN
}

fn validate_cost(cost: WorkFactor) -> CliResult<()> {
    if cost.memory_kib > MAX_MEMORY_KIB
        || cost.iterations > MAX_ITERATIONS
        || cost.parallelism > MAX_PARALLELISM
    {
        return Err(format!(
            "profile work factor exceeds limits ({MAX_MEMORY_KIB} KiB, {MAX_ITERATIONS} passes, {MAX_PARALLELISM} lanes)"
        )
        .into());
    }
    crate::validate_cost(cost)
}

pub(super) fn encode(options: &DeriveOptions) -> CliResult<String> {
    validate_cost(options.cost)?;
    let mut salt = Vec::with_capacity(options.salt.len() * 2);
    write_hex(&options.salt, &mut salt)?;
    let profile = Profile {
        kdf_version: KDF_VERSION,
        salt: String::from_utf8(salt)?,
        context: options.context.clone(),
        index: options.index.to_string(),
        key_length: options.key_length,
        memory_kib: options.cost.memory_kib,
        iterations: options.cost.iterations,
        parallelism: options.cost.parallelism,
    };
    let content = toml::to_string_pretty(&profile)?;
    check_size(content.len())?;
    Ok(content)
}

pub(super) fn load(path: &Path) -> CliResult<DeriveOptions> {
    let file = File::open(path)
        .map_err(|error| format!("cannot open profile {}: {error}", path.display()))?;
    let mut content = Vec::new();
    file.take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut content)?;
    check_size(content.len())?;

    let profile: Profile = toml::from_slice(&content)
        .map_err(|error| format!("invalid profile {}: {error}", path.display()))?;
    if profile.kdf_version != KDF_VERSION {
        return Err(format!("unsupported profile KDF version {}", profile.kdf_version).into());
    }
    let cost = WorkFactor {
        memory_kib: profile.memory_kib,
        iterations: profile.iterations,
        parallelism: profile.parallelism,
    };
    validate_cost(cost)?;
    Ok(DeriveOptions {
        salt: decode_salt(&profile.salt)?,
        context: profile.context,
        index: profile.index.parse().map_err(|_| "invalid profile index")?,
        key_length: DeriveOptions::validate_key_length(profile.key_length)?,
        cost,
    })
}

fn check_size(size: usize) -> CliResult<()> {
    if size > MAX_PROFILE_BYTES {
        return Err(format!("profile exceeds {MAX_PROFILE_BYTES} bytes").into());
    }
    Ok(())
}

pub(super) fn ensure_new(path: &Path) -> CliResult<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(format!("profile already exists: {}", path.display()).into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot access profile {}: {error}", path.display()).into()),
    }
}

pub(super) fn save(path: &Path, content: &str) -> CliResult<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let save = || -> io::Result<()> {
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        temporary.write_all(content.as_bytes())?;
        temporary.as_file().sync_all()?;
        temporary.persist_noclobber(path)?;
        Ok(())
    };
    save().map_err(|error| format!("cannot create profile {}: {error}", path.display()).into())
}
