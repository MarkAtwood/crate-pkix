//! The floor the size comparison subtracts.
//!
//! Same scaffolding as the two verifier targets — a `main` that reads an
//! embedded chain, derives an exit code from it, and exits — with no path
//! validation linked at all. What is left is the Rust runtime, panic
//! machinery and formatting that every one of these binaries pays for, so
//! subtracting it leaves the verifier's own contribution rather than a
//! number dominated by `std`.
//!
//! The byte sum keeps the optimiser from discarding the fixture, which
//! would make this measure an empty `main` instead of the same shape as
//! its two siblings.

const LEAF: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/00-leaf.der");
const ANCHOR: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/anchor.der");

fn main() {
    let sum: u64 = LEAF.iter().chain(ANCHOR).map(|b| u64::from(*b)).sum();
    println!("baseline {sum}");
    std::process::exit(i32::from(sum == 0));
}
