use crate::{CliResult, Command, Flags};
use mastery::{KeyDeriver, SALT_LEN, WorkFactor};
use std::hint::black_box;
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::time::Instant;

const PASSWORD: &[u8] = b"mastery benchmark password";
const SALT: &[u8; SALT_LEN] = b"mastery bench v1";
const DEFAULT_SAMPLES: NonZeroUsize = NonZeroUsize::new(5).unwrap();

pub(super) fn run(args: &[String]) -> CliResult<()> {
    let flags = Flags::parse(args, Command::Bench)?;
    let samples = flags.number("--samples", DEFAULT_SAMPLES)?.get();
    let defaults = WorkFactor::default();
    let costs = if ["--memory-kib", "--iterations", "--parallelism"]
        .iter()
        .any(|flag| flags.values.contains_key(flag))
    {
        vec![flags.work_factor()?]
    } else {
        vec![
            WorkFactor {
                memory_kib: defaults.memory_kib / 2,
                ..defaults
            },
            defaults,
            WorkFactor {
                memory_kib: defaults.memory_kib * 2,
                ..defaults
            },
            WorkFactor {
                iterations: defaults.iterations + 1,
                ..defaults
            },
            WorkFactor {
                parallelism: defaults.parallelism * 4,
                ..defaults
            },
        ]
    };

    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "{:>10} {:>6} {:>5} {:>7} {:>10} {:>10} {:>10}",
        "memory_kib", "passes", "lanes", "samples", "min_ms", "median_ms", "max_ms"
    )?;
    for cost in costs {
        // Warm up each work factor once before taking measurements.
        drop(black_box(KeyDeriver::new(PASSWORD, SALT, cost)?));
        let mut timings = Vec::new();
        for _ in 0..samples {
            let start = Instant::now();
            drop(black_box(KeyDeriver::new(
                black_box(PASSWORD),
                black_box(SALT),
                cost,
            )?));
            timings.push(start.elapsed());
        }
        timings.sort_unstable();
        let lower = timings[(samples - 1) / 2].as_secs_f64();
        let upper = timings[samples / 2].as_secs_f64();
        let median_ms = (lower + upper) / 2.0 * 1000.0;
        writeln!(
            stdout,
            "{:>10} {:>6} {:>5} {:>7} {:>10.3} {:>10.3} {:>10.3}",
            cost.memory_kib,
            cost.iterations,
            cost.parallelism,
            samples,
            timings[0].as_secs_f64() * 1000.0,
            median_ms,
            timings[samples - 1].as_secs_f64() * 1000.0,
        )?;
    }
    Ok(())
}
