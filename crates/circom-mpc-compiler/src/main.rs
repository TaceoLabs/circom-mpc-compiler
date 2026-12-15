//! Compiles a circom circuit to a `circom-mpc-program::Program` and writes it to disk.
//!
//! ```text
//! cargo run --release -p taceo-circom-mpc-compiler --features cli -- \
//!     circuits/multiplier3.circom -l circuits/node_modules/ --opt 2 -o multiplier3.cmpc
//! ```

use std::{fs::File, io::BufWriter, path::PathBuf};

use circom_mpc_compiler::{CompilerConfig, OptLevel};
use circom_mpc_program::CircomField;
use clap::{Parser, ValueEnum};

fn version() -> String {
    format!(
        "{} ({})",
        env!("CARGO_PKG_VERSION"),
        option_env!("GIT_HASH").unwrap_or(git_version::git_version!(fallback = "UNKNOWN"))
    )
}

/// The curve whose scalar field a circuit is compiled over. The compiled program records it, and
/// can only be read and run as a program over that field.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum Curve {
    /// BN254, circom's `bn128`.
    Bn254,
    /// BLS12-381, circom's `bls12381`.
    #[value(name = "bls12-381")]
    Bls12381,
}

#[derive(Parser)]
#[command(
    name = "circom-mpc-compile",
    version = version(),
    about = "Compiles a circom circuit into a circom-mpc-program::Program file"
)]
struct Cli {
    /// Path to the circom main file to compile.
    circuit: PathBuf,
    /// Where to write the compiled program. Defaults to the circuit's file stem with a `.cmpc`
    /// extension, in the current directory.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// The curve whose scalar field the circuit is compiled over.
    #[arg(long, value_enum, default_value_t = Curve::Bls12381)]
    curve: Curve,
    /// TOML file deserialized into `CompilerConfig`. CLI flags below are applied on top of it.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Directory to resolve circom's `include`s against. Repeatable.
    #[arg(short = 'l', long = "link-library")]
    link_library: Vec<PathBuf>,
    /// Input name every MPC party holds in cleartext, even though it is not SNARK-public.
    /// Repeatable. See `CompilerConfig::mpc_public_inputs`.
    #[arg(long = "mpc-public-input")]
    mpc_public_input: Vec<String>,
    /// This crate's IR optimization level: 0, 1, or 2. Distinct from circom's own constraint
    /// simplification, which always runs at full `--O2`.
    #[arg(long)]
    opt: Option<u8>,
    /// The circom pragma version to compile against.
    #[arg(long)]
    circom_version: Option<String>,
    /// Runs an additional check over the produced constraints.
    #[arg(long)]
    inspect: bool,
    /// Shows logs during compilation.
    #[arg(long)]
    verbose: bool,
}

fn install_tracing() {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_target(false).with_line_number(false))
        .init();
}

fn opt_level(n: u8) -> eyre::Result<OptLevel> {
    match n {
        0 => Ok(OptLevel::O0),
        1 => Ok(OptLevel::O1),
        2 => Ok(OptLevel::O2),
        _ => eyre::bail!("--opt must be 0, 1, or 2 (there is no O3)"),
    }
}

fn build_config(cli: &Cli) -> eyre::Result<CompilerConfig> {
    let mut config = match &cli.config {
        Some(path) => {
            let src = std::fs::read_to_string(path)
                .map_err(|e| eyre::eyre!("reading {}: {e}", path.display()))?;
            toml::from_str(&src).map_err(|e| eyre::eyre!("parsing {}: {e}", path.display()))?
        }
        None => CompilerConfig::default(),
    };

    config.link_library.extend(cli.link_library.iter().cloned());
    config
        .mpc_public_inputs
        .extend(cli.mpc_public_input.iter().cloned());
    if let Some(opt) = cli.opt {
        config.opt_level = opt_level(opt)?;
    }
    if let Some(version) = &cli.circom_version {
        config.version.clone_from(version);
    }
    if cli.inspect {
        config.inspect = true;
    }
    if cli.verbose {
        config.verbose = true;
    }
    Ok(config)
}

fn output_path(cli: &Cli) -> PathBuf {
    cli.output.clone().unwrap_or_else(|| {
        let stem = cli
            .circuit
            .file_stem()
            .map_or_else(|| PathBuf::from("out"), PathBuf::from);
        stem.with_extension("cmpc")
    })
}

fn main() -> eyre::Result<()> {
    install_tracing();
    let cli = Cli::parse();
    let config = build_config(&cli)?;
    let out = output_path(&cli);

    match cli.curve {
        Curve::Bn254 => compile_and_write::<ark_bn254::Fr>(&cli, &config, &out),
        Curve::Bls12381 => compile_and_write::<ark_bls12_381::Fr>(&cli, &config, &out),
    }
}

/// Compiles `cli.circuit` over `F` and writes the program to `out`.
fn compile_and_write<F: CircomField>(
    cli: &Cli,
    config: &CompilerConfig,
    out: &std::path::Path,
) -> eyre::Result<()> {
    let program = circom_mpc_compiler::compile::<F>(&cli.circuit, config)?;

    let stats = program.statistics();
    tracing::info!(
        "compiled: {} (over {})",
        cli.circuit.display(),
        F::CIRCOM_PRIME
    );
    tracing::info!(
        "  {} instructions, {} inputs, {} witness values",
        stats.instructions,
        stats.inputs,
        stats.witness_values
    );
    tracing::info!(
        "  slots public={} shared={} local={}",
        stats.public_slots,
        stats.shared_slots,
        stats.local_slots
    );
    tracing::info!(
        "  multiplication rounds={} elements={}",
        stats.multiplication_rounds,
        stats.multiplication_elements
    );
    tracing::info!(
        "  gadget: {} sites -> {} batches ({} host-precomputed)",
        stats.gadget_sites,
        stats.gadget_batches,
        stats.precomputed_batches
    );

    program.write(&mut BufWriter::new(
        File::create(out).map_err(|e| eyre::eyre!("creating {}: {e}", out.display()))?,
    ))?;
    tracing::info!("wrote:    {}", out.display());

    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::{Cli, Curve};

    #[test]
    fn curve_defaults_to_bls12_381() {
        let cli = Cli::try_parse_from(["circom-mpc-compile", "circuit.circom"])
            .expect("a circuit path is the only required argument");
        assert!(
            matches!(cli.curve, Curve::Bls12381),
            "without --curve the circuit is compiled over BLS12-381, got {:?}",
            cli.curve
        );
    }

    #[test]
    fn curve_flag_selects_bn254() {
        let cli = Cli::try_parse_from(["circom-mpc-compile", "circuit.circom", "--curve", "bn254"])
            .expect("bn254 is a valid curve");
        assert!(
            matches!(cli.curve, Curve::Bn254),
            "--curve bn254 compiles over BN254, got {:?}",
            cli.curve
        );
    }
}
