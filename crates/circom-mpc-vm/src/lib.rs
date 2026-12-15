//! The bytecode VM: `Vm::run` executes a `circom_mpc_program::Program` (produced by the compiler
//! crate's `codegen::compile`) against a pluggable `VmDriver` - `driver::plain::PlainDriver`
//! (single-party, the reference driver) or a real three-party rep3 driver. No dependency on the
//! compiler or on circom.

pub mod counting_net;
pub mod driver;
mod field;
pub mod gadgets;
mod vm;

pub use circom_mpc_program::{
    self as program, InputValue, InputValues, Program, ProgramReadLimits,
};
pub use field::VmField;
pub use mpc_net;
pub use vm::{GadgetPrecomputation, SiteTrace, Vm, Witness};
