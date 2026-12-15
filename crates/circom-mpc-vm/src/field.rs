//! [`VmField`]: the prime fields the VM can execute a program over.

use circom_mpc_program::CircomField;
use mpc_core::uint::FieldUint;

/// A [`CircomField`] the VM can run a program in: one mpc-core's rep3/Shamir conversions support
/// ([`FieldUint`]). The field-specific constants the built-in gadgets need come from
/// [`CircomField`].
pub trait VmField: CircomField + FieldUint {}

impl<F: CircomField + FieldUint> VmField for F {}
