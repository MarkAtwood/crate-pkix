//! Oracle implementations.
//!
//! An "oracle" is anything that can answer `(chain) -> Verdict`. The harness
//! runs a chain through each oracle in parallel and classifies the resulting
//! verdict tuple (PKIX-7nsf.5).
//!
//! Status:
//! - `pkix_path`: implemented (PKIX-7nsf.1).
//! - `openssl`:   implemented (PKIX-7nsf.2).
//! - `pyca`:      implemented (PKIX-7nsf.3).
//! - `webpki`:    implemented (PKIX-ady7.2), behind the `webpki-oracle`
//!   feature so the default build does not pull in a second verifier.
//! - `certval`:   implemented (PKIX-ypit), behind the `certval-oracle`
//!   feature. The only oracle here that can be told a
//!   user-initial-policy-set, which is why it exists; it abstains on
//!   revocation, peer identity and required EKU.

//! - `capi`:     implemented (PKIX-nmya), behind the `capi-oracle`
//!   feature and cfg(windows). The only oracle here whose lineage is
//!   independent of the other five.

#[cfg(all(windows, feature = "capi-oracle"))]
pub mod capi;
#[cfg(feature = "certval-oracle")]
pub mod certval;
pub mod openssl;
pub mod pkix_path;
pub mod pyca;
#[cfg(feature = "webpki-oracle")]
pub mod webpki;
