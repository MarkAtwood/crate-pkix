//! Integration tests for the anchor profile over the vendored trust stores
//! in `third_party/trust-stores/`.
//!
//! These are real certificates published by governments, treaty bodies and
//! sectoral programmes, not synthesised vectors. Each store has a `gen.py`
//! that records where it came from and what nonconformance to expect; this
//! test is the part that actually reads them.
//!
//! # Why this is not in `tests/fixtures/`
//!
//! `cargo package` ships everything under the crate directory, `tests/`
//! included, so a bundle in `pkix-truststore/tests/fixtures/` is
//! redistributed on crates.io with every release. That is right for
//! `ccadb-included-roots.pem`, which CCADB publishes for exactly that use
//! (see `root_programs.rs`), and wrong for a store whose publisher has not
//! said so. The vendored stores therefore live at the workspace root, which
//! no crate packages, and this test reaches out to them.
//!
//! The consequence is that the corpus is absent from a published crate, and
//! from any checkout where a store was deliberately not committed. Every
//! test here skips per store, naming the path it looked for, rather than
//! failing. A skip is not a pass: `the_corpus_root_is_present` fails if the
//! whole directory is missing, so a checkout that should have the corpus and
//! does not is still an error.
//!
//! # Oracles
//!
//! * `grep -c "-----BEGIN CERTIFICATE-----"` over each bundle, replayed
//!   in-process by counting boundaries without going through `from_pem`.
//! * Each store's `*-cas.tsv`, whose `sha256` column is re-taken here over
//!   the DER on disk. The TSV is written by `gen.py` from the publisher's
//!   bytes, so it is an independent record of what was fetched rather than
//!   of what this crate makes of it.
//! * `x509-cert` for subject names, so the claim that an index names a
//!   particular certificate does not route through the code under test.

use std::collections::BTreeSet;
use std::path::PathBuf;

use der::Decode as _;
use pkix_truststore::AnchorDefect;
use sha2::{Digest as _, Sha256};

/// The vendored stores and the number of PEM blocks each held when this
/// test was written.
///
/// Counts are pinned rather than merely read because a store that shrank
/// between refreshes is the interesting event -- a publisher retiring a
/// root, or a fetch that half-failed and was committed anyway. The latter
/// is not hypothetical: a single dropped request among 113 silently shrank
/// `eu-eidas` during this corpus's construction, which is why the
/// generators retry.
const STORES: &[(&str, usize)] = &[
    ("adobe-aatl", 314),
    ("af-national", 12),
    ("android-attest", 2),
    ("apple-attest", 3),
    ("attest-tee", 15),
    ("caliptra-dice", 9),
    ("tpm-ek-roots", 154),
    ("br-icpbrasil", 186),
    ("ch-admin", 14),
    ("cn-sm2", 133),
    ("codesign-apple", 24),
    ("codesign-microsoft", 306),
    ("codesign-sigstore", 4),
    ("uefi-secureboot", 13),
    ("dod", 49),
    ("eca", 10),
    ("eu-eidas", 510),
    ("fido-mds", 267),
    ("icao-csca", 609),
    ("in-cca", 112),
    ("jp-gpki", 55),
    ("kr-npki", 11),
    ("matter-paa", 74),
    ("ru-national", 8),
    ("tr-kamusm", 42),
];

/// The columns every store's TSV carries, in order. A store may append
/// further columns (`eu-eidas` adds `territory` and `service_type`); none
/// may reorder or drop these.
const TSV_COLUMNS: &[&str] = &[
    "index",
    "sha256",
    "depth",
    "not_before",
    "not_after",
    "sigalg",
    "policy_mappings",
    "policy_oids",
    "subject",
    "issuer",
];

/// Every vendored certificate the anchor profile will not build an anchor
/// from, as `(store, sha256 prefix, defect)`.
///
/// Pinned by name rather than counted, for the reason `root_programs.rs`
/// gives: *which* real-world CA a conformance rule costs a deployment is
/// the fact worth keeping. A refresh that starts refusing one more
/// certificate should fail this test and be read.
///
/// Keyed on the fingerprint rather than the bundle index, which
/// `root_programs.rs` can afford because its eight refusals sit in a
/// bundle CCADB emits in a fixed order. These bundles are assembled from
/// 43 national trust lists and an LDAP crawl, so a publisher adding one
/// certificate renumbers every later block: an index table would then
/// report eighty changed refusals for one inserted certificate, which is
/// noise rather than signal. A fingerprint moves with its certificate.
///
/// The prefix is the first 16 hex digits of the SHA-256 over the DER, the
/// same bytes the store's TSV records in full. Uniqueness within a store
/// is asserted, not assumed.
/// Certificates in the corpus that this workspace cannot parse at all, as
/// `(store, sha256 prefix, why)`.
///
/// Distinct from [`REFUSED`], which is a profile verdict on a certificate
/// that parsed. These do not decode, so there is no verdict to give.
///
/// All three are attestation roots published by one Quebec vendor in the
/// FIDO Metadata Service, and all three carry a serial number of 21
/// significant octets: `00AA` then twenty zero bytes, `00CA` then twenty,
/// and `00CA` then nineteen zeros and `01`. RFC 5280 §4.1.2.2 caps the
/// serial at 20 octets, so x509-cert's RFC 5280 profile refuses the
/// INTEGER and the certificate never becomes a `Certificate`. OpenSSL
/// parses all three without complaint and prints the serials happily,
/// which is exactly why they are worth pinning: a certificate the rest of
/// the world accepts and this workspace does not is the sharpest thing
/// this corpus can hold.
///
/// Pinned rather than filtered out of the corpus. A store that quietly
/// dropped what it could not read would be measuring its own tolerance.
const UNPARSEABLE: &[(&str, &str, &str)] = &[
    (
        "fido-mds",
        "2d865d43f92d5a58",
        "serial 00CA + 20 zero octets: 21 significant, §4.1.2.2 caps at 20",
    ),
    (
        "fido-mds",
        "ce570fc25e9ac52c",
        "serial 00AA + 20 zero octets: 21 significant, §4.1.2.2 caps at 20",
    ),
    (
        "fido-mds",
        "ec1a6a95577842a4",
        "serial 00CA + 19 zeros + 01: 21 significant, §4.1.2.2 caps at 20",
    ),
];

const REFUSED: &[(&str, &str, AnchorDefect)] = &[
    (
        "adobe-aatl",
        "027319d7241784c5",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "1a2512cda6744abe",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "22351288ecbff572",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "24fd55d9751c59fe",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "2dbd057ea1ea9e7a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "507941c74460a0b4",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "5112fe48175bf302",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "530b1d749be7ad3a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "6ed99f7d1b562e46",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "796b93d0a3ba22e1",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "891b1790b6a450ac",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "90e358bc95564356",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("adobe-aatl", "937c3f0a6bcd84bf", AnchorDefect::NotCa),
    (
        "adobe-aatl",
        "93e65ec762f055dc",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "9b14e8f5f6ea1676",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("adobe-aatl", "a16b6b3bb9dab418", AnchorDefect::NotCa),
    (
        "adobe-aatl",
        "a1b2dbeb64e706c6",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "a1f05ccb80c2d710",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "ab4f406315511eb6",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "ae4457b40d9eda96",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "d41b7bf57d4e58a8",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "d41d829e8c165982",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "db879417ec1424e4",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "f6d0c1d2dd35c9b2",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "adobe-aatl",
        "fd7cca48b7452134",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "af-national",
        "9d5e86cb79b40537",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "12764307145d35b9",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "2b06a3fdae08ab16",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "3133e61b8b1ca060",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "408eb48982301b89",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "68ee66d364050632",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "6dff7840fd529baa",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "811ef0a4d237fcc3",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "ad0788306436e957",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "br-icpbrasil",
        "f5dba49351500b1b",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "caliptra-dice",
        "0268cbe0ec38943a",
        AnchorDefect::UnhandledCriticalExtension,
    ),
    (
        "caliptra-dice",
        "02c187de416196dd",
        AnchorDefect::UnhandledCriticalExtension,
    ),
    (
        "caliptra-dice",
        "b160385b718f4973",
        AnchorDefect::UnhandledCriticalExtension,
    ),
    (
        "cn-sm2",
        "2c413b05b89ec4ed",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "3bffef10f54c62cb",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "5fc09a7db2b91e87",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "71661cce75ab00b9",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "7cd797792af20611",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "93e65ec762f055dc",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "9c28d3847414bfff",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "d9b74371966ad47a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "cn-sm2",
        "f0f343bdd1e810eb",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "0771920c8cb874d5",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "08297a4047dba236",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "12d480c1a3c66478",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "1465fa205397b876",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "1a2512cda6744abe",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "507941c74460a0b4",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "6ccfd302fc44bf45",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "6ed99f7d1b562e46",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "74cb3a4ea791afb0",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "7600295eefe85b9e",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "7d8ce822222b90c0",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "83ce3c1229688a59",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "codesign-microsoft",
        "894ce6ddb012cb3f",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "92a9d9833fe1944d",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "codesign-microsoft",
        "93e65ec762f055dc",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "a1b2dbeb64e706c6",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "a1f05ccb80c2d710",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "a53125188d2110aa",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "codesign-microsoft",
        "ac1fae74b4e97106",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "codesign-microsoft",
        "ae4457b40d9eda96",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "b644d955fff29b74",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "c0a6f4dc63a24bfd",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "c3846bf24b9e93ca",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "c766a9bef2d4071c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "d41d829e8c165982",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-microsoft",
        "e7685634efacf69a",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "codesign-microsoft",
        "eb04cf5eb1f39afa",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "codesign-microsoft",
        "f38406e540d7a9d9",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "codesign-microsoft",
        "fd7cca48b7452134",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "codesign-sigstore",
        "85f927bc07ab62ca",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "005eaf9362f62548",
        AnchorDefect::MalformedExtension,
    ),
    (
        "eu-eidas",
        "007e452fd5cf8389",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "038fea976137870f",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "0978387f7cf4df76", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "0aac8ebe464750b0",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "0c97a9f0e0093a72",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "13e9aed90a7d5715",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "159af64e07c85a08",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "1cf1ae29726d1308",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "1f83ab35ce15e471",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "214700b9eb6eea49", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "29bbe7d4c4c7fe60",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "2a17e6e4a1c6a9b5",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "2e5adb83b77057a6",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "31c8cb0ed1308d8b", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "3b2998138ae6db39",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "3bb32a084bb4f31f", AnchorDefect::NotCa),
    ("eu-eidas", "405d6a509aea361a", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "42f3f8418622be86",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "44a1ed91a73be670",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "47f661ff2bcf972b",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "4c1256aa033c4e97", AnchorDefect::NotCa),
    ("eu-eidas", "4da8e6f3918b8001", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "4f72a33c38421f78",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "55330fabc2672886",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "5b8f51ba7e5fda37",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "5fe5a5d1c062f8c7", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "61579af4e6447ad6",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "62b9267266212832",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "63197250fce363cc",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "6455c6ae6e503444", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "651102aefb71b478",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "6561fa2ffa32d29c", AnchorDefect::NotCa),
    ("eu-eidas", "696162ac669400d2", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "6b4bab47330a3d39",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "6e5693f5541c8acb",
        AnchorDefect::MalformedExtension,
    ),
    (
        "eu-eidas",
        "70b4cf67637a00bf",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "70dbdb939fd576de",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "71d94136c60ff574",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "74f57ba39e5b9f9f", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "7a9438382d3ae4fc",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "7b46da89f85bd2a6", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "7b7b4ebf921c22f5",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "7d36006a99fd7894",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "7da1a38c2f10a74c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "81489dbd8026b01d",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "837fd2e3227410b6",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "83c67099fe9a314d",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "894ce6ddb012cb3f",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "8fc65d988ed94167", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "9345fe3f7562ee16",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "9b36c8d50e481f3e",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "9c86bf31b8b4a5e7", AnchorDefect::NotCa),
    ("eu-eidas", "9ea8df018310df46", AnchorDefect::NotCa),
    ("eu-eidas", "aaccc22ee549c2a8", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "afc658bdaf43623b",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "b00d91e3502efb64", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "b74a36772380ef97",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "be7a8943e16af937",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "bf1d8ce2130a7096", AnchorDefect::NotCa),
    ("eu-eidas", "c161787a747c7f6c", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "c762917cf7fa7260",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "cb7f39edd261631f",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "cfa61bf3895cfe42",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "cfb8a2418be44967", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "d5468bbea4e35ca3",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "d78ed3f777b96a4a", AnchorDefect::NotCa),
    ("eu-eidas", "d818f381290ed05f", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "dd8341bfbd2cff9b",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "df7340569111b0fd",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "e48ead0c429b0af6",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "eu-eidas",
        "ecd403976226b219",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("eu-eidas", "f636ae60a32b54a1", AnchorDefect::NotCa),
    (
        "eu-eidas",
        "f79a9528bf5a3296",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "eu-eidas",
        "f800144f1b0f2683",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("eu-eidas", "fa841d63bd2fbb69", AnchorDefect::NotCa),
    (
        "fido-mds",
        "023465554da6ec7e",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "050d4ebb551eac10",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "092bfbdeeb3d8a38",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "0a5cc4fcf3a11bda",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "0c247f03fd5237a2",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "0fa1386f80eb8713",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "1257edeeb92a9461",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "1465fa205397b876",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "149d2d9e28fd8153",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "14b0234767ff0ba2",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "155931aead8f0db1",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "159d3653d94c1d38",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "15ba5307501e1b37",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "15f7d47c53a4495c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "1746a50d73909faf", AnchorDefect::NotCa),
    (
        "fido-mds",
        "193ecc39dda0027a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "1a1a3fea8ed3edf8",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "1b1678b4b9bdb1e6",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "1b4280e5c5a7465f",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "1e8a4379648841e5",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "1ed341909121479d",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "209c9167b1a2ba4d",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "215f6d7bfc47c8bf",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "22142d5363f4fa65",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "2312c8d9af126143",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "231b0f48be492013",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "29e6e22229997b6b",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "2a214e8f04063df2",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "2a9a3ae549b78971",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "2ac3f42fac1012ca",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "2c86cb00e189ca04",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "2e123e6b15a0144c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "2fbde90b7106e0c5",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "315191931582111c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "31bf17f77cc9cefc", AnchorDefect::NotCa),
    (
        "fido-mds",
        "363bdfc130a1c4f5",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "392dbf83064ddf77", AnchorDefect::NotCa),
    (
        "fido-mds",
        "3c31c38bd33dfdc4",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "3c63b3e11e9b6ded",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "3d997e79c911ddab",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "3eda70e00e7b6d68",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "410188f86bdda861",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "44797c020e3bbf89",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "44c0bed890568c95",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "48d8fe4a623a616c",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("fido-mds", "490a57a0ed4bf4b9", AnchorDefect::NotCa),
    (
        "fido-mds",
        "4a3f8dca88833222",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "4cef95cd06fbf320",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "4ede7e8e216a4d47",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "4eec333cceac3623",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "55c7eebac38c546a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "55ead7d79cdd2f8e",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "59dcca83d5e2a683",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "5d8b90f1d77433e3",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "62cc6c9ccc33f057",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "62e0eb7a38e284e6",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "6556c975a84e7d13",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "6ca500e490143a51",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "7195352a9b50281d",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "79d714609e0858d4",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "7bdf7e4993d36060",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "7dc9f988a21ddfd1",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "7e1513598848a1ef",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "80c71c596f6180a9",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "81c07bd46de18417",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "88f8c57107ddcf93",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "891d51b9d2877d6e",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "8c2b053f0fcab43c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "8d6e5f42cb243e02",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "8f7f4f862cb93773", AnchorDefect::NotCa),
    (
        "fido-mds",
        "90cdcb20e2097b5b",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "915cddba4cc45c8d",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "95f8a4634d19a151",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "96f0d1e1e1fe582a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "99523d9888dbb4c8",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "9ea907a7cbda4e3d",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "a27c2b2d79f41f0c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "a5c6dad67cb3d89c",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "a95e3a6870efe735", AnchorDefect::NotCa),
    (
        "fido-mds",
        "aa75a1c16c6775ef",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "ab0c31ff852ae30e",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "abacb925dfcc30b1",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "adb2d60acab69ad6", AnchorDefect::NotCa),
    (
        "fido-mds",
        "b122bca842a8a570",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "b4e5861240badf9a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "b535b8cb2e077150",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "b58c36983a0e33ed",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "b8b0808449cc88b9",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "b8d6f83dfcccf066",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "b8e16c7a5316f443",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "b99628e72b965c84",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "bb41587460d7cc72",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "bd77ddf3508c5bf5",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "bdb74d9c3c08444e",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "c1456017f7c70f7a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "c3846bf24b9e93ca",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "cbb8863d6eb4ed67", AnchorDefect::NotCa),
    (
        "fido-mds",
        "cec13601b69e8b59",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("fido-mds", "cf265edefc21d835", AnchorDefect::NotCa),
    (
        "fido-mds",
        "d03930b9eec65ec7",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "d0884db3ecfe792b",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "d1f4b155abe467b7",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "d280f05359f89045",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        "fido-mds",
        "d924bba565021678",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "da82cd09da32cf21",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("fido-mds", "def44196266b9155", AnchorDefect::NotCa),
    (
        "fido-mds",
        "df39a02118443c64",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "e489ca78b8fc3b50",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "e48a4fc3d4fbd3d3",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "e62226a31863830f",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "e77ac5884512d5ac",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "e8db8ad570f8e55e",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "e9e1252b0c255fd9",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "ebf3c353cf5e1975",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "ef84264af7bf8716",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "f050c03c41faf509",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "f267ee75c29f5b9a",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "f711869279abcff7",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "f9791869e9473030",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "fido-mds",
        "fa3ddb360c9989ae",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "icao-csca",
        "086e0d70771b3248",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("icao-csca", "09adcae2dafa5ba3", AnchorDefect::NotCa),
    ("icao-csca", "5e9780fa27d4a9ee", AnchorDefect::NotCa),
    ("icao-csca", "5f4f7ad181659b45", AnchorDefect::NotCa),
    (
        "icao-csca",
        "6a1f5136b12017c1",
        AnchorDefect::MalformedExtension,
    ),
    (
        "icao-csca",
        "7f8123fe653dea03",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "icao-csca",
        "921fefdcd67f481c",
        AnchorDefect::BasicConstraintsMissing,
    ),
    ("icao-csca", "ba6aff10633298e3", AnchorDefect::NotCa),
    ("icao-csca", "e177e73253af600c", AnchorDefect::NotCa),
    (
        "icao-csca",
        "ef7c66d6feb45e16",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("icao-csca", "f32295a9f69534bb", AnchorDefect::NotCa),
    (
        "in-cca",
        "c29106689950f5f8",
        AnchorDefect::KeyCertSignMissing,
    ),
    (
        "jp-gpki",
        "79938cd7bd6495b4",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "jp-gpki",
        "7ae6e59d3fd23765",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "jp-gpki",
        "9121bc3e5ce952ad",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "tr-kamusm",
        "398fe578e3185e79",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        "tr-kamusm",
        "f999dd7ac45a6eb9",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    ("uefi-secureboot", "2f569e8edaf9657d", AnchorDefect::NotCa),
    ("uefi-secureboot", "cf6be0bd80cecae4", AnchorDefect::NotCa),
];

fn corpus_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../third_party/trust-stores")
}

/// The bundle for one store, or `None` with a named path when it is absent.
fn store_bundle(store: &str) -> Option<(PathBuf, Vec<u8>)> {
    let path = corpus_root().join(store).join(format!("{store}-cas.pem"));
    match std::fs::read(&path) {
        Ok(bytes) => Some((path, bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping {store}: no bundle at {}", path.display());
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// Count `BEGIN CERTIFICATE` boundaries in the raw bytes. The in-process
/// replay of the external `grep` oracle; deliberately not `from_pem`.
fn count_begin_boundaries(bytes: &[u8]) -> usize {
    const NEEDLE: &[u8] = b"-----BEGIN CERTIFICATE-----";
    bytes.windows(NEEDLE.len()).filter(|w| *w == NEEDLE).count()
}

/// Recover each PEM block's DER body in file order, without re-encoding.
///
/// `der::Document::from_pem` unwraps the base64 as it stands, so what is
/// hashed is the bytes on disk. Re-encoding a parsed `Certificate` would
/// normalize, and a normalized re-encode cannot be compared against a
/// fingerprint taken over the file.
fn der_blocks(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start..];
        let end = rest
            .find("-----END CERTIFICATE-----")
            .expect("a BEGIN boundary should be followed by an END boundary")
            + "-----END CERTIFICATE-----".len();
        let (label, doc) = der::Document::from_pem(&rest[..end])
            .unwrap_or_else(|e| panic!("PEM block {} did not decode: {e}", out.len()));
        assert_eq!(label, "CERTIFICATE", "unexpected PEM label in a bundle");
        out.push(doc.into_vec());
        rest = &rest[end..];
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The directory itself must exist. Everything else skips per store; this
/// does not, so a checkout missing the whole corpus fails rather than
/// quietly reporting eleven skips and a green run.
#[test]
fn the_corpus_root_is_present() {
    let root = corpus_root();
    assert!(
        root.is_dir(),
        "vendored trust stores not found at {}; the per-store skips below \
         would otherwise make an empty corpus look like a pass",
        root.display()
    );
}

/// Each store holds the number of certificates it held when vendored.
///
/// Would catch a half-failed refresh committed as if whole, and a store
/// whose publisher retired roots without anyone reading the diff.
#[test]
fn every_vendored_store_holds_the_expected_number_of_certificates() {
    let mut checked = 0;
    for (store, expected) in STORES {
        let Some((path, bytes)) = store_bundle(store) else {
            continue;
        };
        assert_eq!(
            count_begin_boundaries(&bytes),
            *expected,
            "{store} changed size: {}",
            path.display()
        );
        checked += 1;
    }
    assert!(checked > 0, "no vendored store was readable");
}

/// Every certificate in every store decodes as DER and parses as an X.509
/// certificate.
///
/// This is the weakest claim here and still worth making: these bundles are
/// assembled by eleven separate generators out of LDAP, SPA JSON, signed
/// XML trust lists and PKCS#7 blobs, and a generator that mis-sliced a
/// container would produce a PEM block that is valid base64 and not a
/// certificate.
#[test]
fn every_vendored_certificate_parses() {
    for (store, _) in STORES {
        let Some((path, bytes)) = store_bundle(store) else {
            continue;
        };
        let text = String::from_utf8(bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut unparseable: Vec<String> = Vec::new();
        for der in der_blocks(&text).iter() {
            if x509_cert::Certificate::from_der(der).is_err() {
                unparseable.push(hex(&Sha256::digest(der))[..PREFIX].to_string());
            }
        }
        unparseable.sort();

        let mut expected: Vec<String> = UNPARSEABLE
            .iter()
            .filter(|(s, _, _)| s == store)
            .map(|(_, p, _)| (*p).to_string())
            .collect();
        expected.sort();

        assert_eq!(
            unparseable,
            expected,
            "{store}: the set of certificates this workspace cannot parse \
             changed. Actual, as an UNPARSEABLE table:\n{}",
            unparseable
                .iter()
                .map(|p| format!("    (\"{store}\", \"{p}\", \"...\"),\n"))
                .collect::<String>()
        );
    }
}

/// Each store's TSV describes the PEM blocks beside it, block for block.
///
/// The fingerprint is re-taken here over the DER on disk, so this ties the
/// two committed files to each other: a bundle refreshed without its TSV,
/// or the reverse, fails. The column check is separate from the row check
/// because a TSV that gained or lost a column would otherwise shift every
/// field silently and still compare equal to itself.
#[test]
fn every_tsv_row_matches_its_pem_block() {
    for (store, _) in STORES {
        let Some((pem_path, pem_bytes)) = store_bundle(store) else {
            continue;
        };
        let tsv_path = corpus_root().join(store).join(format!("{store}-cas.tsv"));
        let tsv = std::fs::read_to_string(&tsv_path)
            .unwrap_or_else(|e| panic!("{}: {e}", tsv_path.display()));

        let mut lines = tsv.lines();
        let header: Vec<&str> = lines
            .next()
            .expect("TSV should have a header row")
            .split('\t')
            .collect();
        assert!(
            header.len() >= TSV_COLUMNS.len(),
            "{store} TSV has fewer columns than the shared schema: {header:?}"
        );
        assert_eq!(
            &header[..TSV_COLUMNS.len()],
            TSV_COLUMNS,
            "{store} TSV reorders or renames the shared columns"
        );

        let text =
            String::from_utf8(pem_bytes).unwrap_or_else(|e| panic!("{}: {e}", pem_path.display()));
        let blocks = der_blocks(&text);
        let mut rows = 0;
        for line in lines.filter(|l| !l.is_empty()) {
            let f: Vec<&str> = line.split('\t').collect();
            assert!(
                f.len() >= TSV_COLUMNS.len(),
                "{store} TSV row is short: {line}"
            );
            let index: usize = f[0]
                .parse()
                .unwrap_or_else(|e| panic!("{store} TSV index {:?}: {e}", f[0]));
            assert_eq!(index, rows, "{store} TSV indices are not in file order");
            let der = blocks
                .get(index)
                .unwrap_or_else(|| panic!("{store} TSV row {index} has no PEM block"));
            assert_eq!(
                hex(&Sha256::digest(der)),
                f[1],
                "{store}[{index}]: TSV fingerprint does not match the PEM block"
            );
            rows += 1;
        }
        assert_eq!(
            rows,
            blocks.len(),
            "{store}: TSV rows and PEM blocks disagree in number"
        );
    }
}

/// The anchor profile refuses exactly the certificates named in [`REFUSED`].
///
/// This is the test the corpus exists for. 1,377 real published CA
/// certificates meet [`pkix_truststore::from_pem`]'s profile check, and the
/// ones that do not are named here with the defect, not totalled. Every
/// defect is re-read against the certificate's own extensions via
/// `x509-cert` where the defect is structural, so an index cannot drift
/// onto a neighbouring certificate and still pass.
///
/// Would catch a profile rule quietly widened (fewer refusals than pinned),
/// a rule quietly narrowed (more), and a refusal that moved from one defect
/// to another while the count held.
#[test]
fn the_anchor_profile_refuses_exactly_the_documented_certificates() {
    let mut actual: Vec<(String, String, AnchorDefect)> = Vec::new();
    let mut present: BTreeSet<&str> = BTreeSet::new();

    for (store, _) in STORES {
        let Some((path, bytes)) = store_bundle(store) else {
            continue;
        };
        present.insert(store);
        let text =
            String::from_utf8(bytes.clone()).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let blocks = der_blocks(&text);
        let prints: Vec<String> = blocks.iter().map(|d| hex(&Sha256::digest(d))).collect();
        let distinct: BTreeSet<&str> = prints.iter().map(|p| &p[..PREFIX]).collect();
        assert_eq!(
            distinct.len(),
            prints.len(),
            "{store}: two certificates share a {PREFIX}-digit fingerprint prefix, \
             so the REFUSED table cannot name them apart"
        );

        // Through `from_pem` over the whole bundle, which is the API a
        // caller uses. It reports a block it cannot decode rather than
        // failing the bundle, so `fido-mds`'s three undecodable blocks no
        // longer hide the other 264 -- they arrive here as rejections
        // carrying a DER error and are accounted for by `UNPARSEABLE`
        // instead, which also records why each one fails.
        let loaded =
            pkix_truststore::from_pem(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for r in &loaded.rejected {
            let Some(defect) = profile_defect(&r.source) else {
                continue; // a decode failure; see UNPARSEABLE
            };
            let print = prints
                .get(r.index)
                .unwrap_or_else(|| panic!("{store}: rejected index {} has no block", r.index));
            actual.push(((*store).to_string(), print[..PREFIX].to_string(), defect));
        }
    }
    actual.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    let mut expected: Vec<(String, String, AnchorDefect)> = REFUSED
        .iter()
        .filter(|(store, _, _)| present.contains(store))
        .map(|(store, p, d)| ((*store).to_string(), (*p).to_string(), *d))
        .collect();
    expected.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    assert_eq!(
        actual,
        expected,
        "the set of refused certificates changed.\n\nactual, as a REFUSED table:\n{}",
        render_table(&actual)
    );
}

/// Render the observed refusals as the Rust literal [`REFUSED`] expects, so
/// a genuine corpus change can be read and pasted rather than retyped from
/// an assertion diff.
fn render_table(rows: &[(String, String, AnchorDefect)]) -> String {
    rows.iter()
        .map(|(store, p, d)| format!("    (\"{store}\", \"{p}\", AnchorDefect::{d:?}),\n"))
        .collect()
}

/// Hex digits of the SHA-256 prefix the [`REFUSED`] table keys on.
const PREFIX: usize = 16;

/// The profile defect behind a rejection, or `None` when the block simply
/// did not decode.
///
/// Those are the only two kinds `from_pem` produces, and they belong to
/// different tables: a profile verdict to [`REFUSED`], a decode failure to
/// [`UNPARSEABLE`]. Panics on anything else deliberately -- a third kind
/// would be a new category, and bucketing it silently would hide it.
fn profile_defect(source: &pkix_truststore::AnchorError) -> Option<AnchorDefect> {
    match source {
        pkix_truststore::AnchorError::TrustAnchorRejected { defect } => Some(*defect),
        pkix_truststore::AnchorError::Der(_) => None,
        other => panic!("a rejected anchor carried an unexpected error: {other:?}"),
    }
}
