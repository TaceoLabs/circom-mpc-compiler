//! Reports which templates were replaced by built-in MPC gadgets.
//!
//! `build.rs` replaces every template named `Num2Bits`, `IsZero`, `AliasCheck`, `Poseidon2`,
//! `Poseidon2Bls12381` or `TACEO_REVEAL` by a built-in gadget and never compiles its body. That is deliberate and
//! documented (README, "Gadget substitution"): this compiler is meant to run circomlib and
//! `@taceo/circom-lib` circuits unchanged. To make the substitution visible rather than silent,
//! every substituted template is logged with the file it came from, and a warning is logged when
//! that file is not the library file the template normally lives in - the realistic mistake of
//! defining your own `Num2Bits` in your own circuit.
//!
//! Only the file *name* is compared, never the directory: circom stores canonicalized include
//! paths, which differ with the package name or scope (`circomlib`, `@circomlib/...`), the package
//! manager's layout and vendoring. A mismatch is a warning, never an error.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use circom_program_structure::program_archive::ProgramArchive;

/// Template names `build.rs` replaces by a gadget, with the file each one is defined in by its
/// library: circomlib for the first three, `@taceo/circom-lib` for the rest.
pub(crate) const GADGET_TEMPLATES: &[(&str, &str)] = &[
    ("Num2Bits", "bitify.circom"),
    ("IsZero", "comparators.circom"),
    ("AliasCheck", "aliascheck.circom"),
    ("Poseidon2", "poseidon2.circom"),
    ("Poseidon2Bls12381", "poseidon2.circom"),
    ("TACEO_REVEAL", "reveal.circom"),
];

/// One template the compiler replaced by a built-in gadget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GadgetSubstitution {
    /// The template's name, e.g. `Num2Bits`.
    pub template: String,
    /// The gadget it was replaced by, e.g. `Num2Bits { n: 254 }`. One entry per distinct gadget
    /// shape, so `Num2Bits(8)` and `Num2Bits(254)` are listed separately.
    pub gadget: String,
    /// The file circom loaded the template from (canonicalized), if known.
    pub file: Option<PathBuf>,
    /// The file name the template's library defines it in, e.g. `bitify.circom`.
    pub expected_file: &'static str,
    /// Whether `file` has the expected file name. `false` usually means the circuit defines its
    /// own template with a gadget's name, whose body the compiler ignores.
    pub from_expected_file: bool,
}

/// The file each gadget-named template is defined in, read from the archive before
/// `build_circuit` consumes it.
pub(crate) fn defining_files(archive: &ProgramArchive) -> BTreeMap<String, PathBuf> {
    GADGET_TEMPLATES
        .iter()
        .filter(|(name, _)| archive.contains_template(name))
        .filter_map(|(name, _)| {
            let file_id = archive.get_template_data(name).get_file_id();
            let file = archive.file_library.to_storage().get(file_id)?;
            // circom stores the name `Debug`-formatted, i.e. wrapped in quotes.
            let path = file.name().trim_matches('"');
            Some(((*name).to_owned(), PathBuf::from(path)))
        })
        .collect()
}

/// Turns the `(template, gadget)` pairs `build.rs` recorded into [`GadgetSubstitution`]s, and logs
/// each one: at info level normally, as a warning when the template comes from an unexpected
/// file.
pub(crate) fn report(
    substituted: &BTreeSet<(String, String)>,
    files: &BTreeMap<String, PathBuf>,
) -> Vec<GadgetSubstitution> {
    substituted
        .iter()
        .map(|(template, gadget)| {
            let expected_file = GADGET_TEMPLATES
                .iter()
                .find(|(name, _)| name == template)
                .map_or("", |(_, file)| file);
            let file = files.get(template).cloned();
            let from_expected_file = file
                .as_deref()
                .and_then(|file| file.file_name())
                .is_some_and(|name| name == expected_file);
            let shown = file
                .as_deref()
                .map_or_else(|| "<unknown file>".to_owned(), |f| f.display().to_string());
            if from_expected_file {
                tracing::info!("substituting template `{template}` by gadget {gadget} ({shown})");
            } else {
                tracing::warn!(
                    "substituting template `{template}` by gadget {gadget}, but it is defined in \
                     {shown}, not the library's `{expected_file}`. Its body is ignored and \
                     replaced by the built-in gadget; rename the template if it is your own \
                     implementation."
                );
            }
            GadgetSubstitution {
                template: template.clone(),
                gadget: gadget.clone(),
                file,
                expected_file,
                from_expected_file,
            }
        })
        .collect()
}
