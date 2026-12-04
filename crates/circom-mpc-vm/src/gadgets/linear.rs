//! The communication-free share operations the gadgets are written against, so that the parts of
//! a gadget that only combine shares linearly exist once for rep3 and for Shamir.

use ark_bn254::Fr;
use mpc_core::protocols::{
    rep3::{self, Rep3PrimeFieldShare, id::PartyID},
    shamir::{self, ShamirPrimeFieldShare},
};

/// Local arithmetic on one protocol's shares. Nothing here talks to the network.
pub(crate) trait LinearOps: Sync {
    /// The protocol's share of a field element.
    type Share: Copy + Default + Send + Sync;

    /// A share of zero.
    fn zero(&self) -> Self::Share;
    /// `a + b`.
    fn add(&self, a: Self::Share, b: Self::Share) -> Self::Share;
    /// `a - b`.
    fn sub(&self, a: Self::Share, b: Self::Share) -> Self::Share;
    /// `a * c` for a public `c`.
    fn mul_public(&self, a: Self::Share, c: Fr) -> Self::Share;
    /// `a + c` for a public `c`.
    fn add_public(&self, a: Self::Share, c: Fr) -> Self::Share;
}

/// [`LinearOps`] of rep3, which needs the party id to add a public value.
pub(crate) struct Rep3Linear {
    pub(crate) id: PartyID,
}

impl LinearOps for Rep3Linear {
    type Share = Rep3PrimeFieldShare<Fr>;

    fn zero(&self) -> Self::Share {
        Rep3PrimeFieldShare::zero_share()
    }

    fn add(&self, a: Self::Share, b: Self::Share) -> Self::Share {
        rep3::arithmetic::add(a, b)
    }

    fn sub(&self, a: Self::Share, b: Self::Share) -> Self::Share {
        rep3::arithmetic::sub(a, b)
    }

    fn mul_public(&self, a: Self::Share, c: Fr) -> Self::Share {
        rep3::arithmetic::mul_public(a, c)
    }

    fn add_public(&self, a: Self::Share, c: Fr) -> Self::Share {
        rep3::arithmetic::add_public(a, c, self.id)
    }
}

/// [`LinearOps`] of Shamir.
pub(crate) struct ShamirLinear;

impl LinearOps for ShamirLinear {
    type Share = ShamirPrimeFieldShare<Fr>;

    fn zero(&self) -> Self::Share {
        ShamirPrimeFieldShare::zero_share()
    }

    fn add(&self, a: Self::Share, b: Self::Share) -> Self::Share {
        shamir::arithmetic::add(a, b)
    }

    fn sub(&self, a: Self::Share, b: Self::Share) -> Self::Share {
        shamir::arithmetic::sub(a, b)
    }

    fn mul_public(&self, a: Self::Share, c: Fr) -> Self::Share {
        shamir::arithmetic::mul_public(a, c)
    }

    fn add_public(&self, a: Self::Share, c: Fr) -> Self::Share {
        shamir::arithmetic::add_public(a, c)
    }
}
