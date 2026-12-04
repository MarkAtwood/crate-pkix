//! The unsafe half: `crypt32` calls and the handles that own them.
//!
//! Every `unsafe` block in this workspace that is not inside a
//! third-party crate is in this file. Each carries a SAFETY note stating
//! why the pointers it passes are valid, because that is the only thing
//! a reader can check.

use std::io;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Security::Cryptography as capi;

/// `cbSize` for `CERT_CHAIN_ENGINE_CONFIG`, as the API requires.
///
/// A const rather than a `try_from` at the call site: the value is fixed
/// at compile time, so a fallible conversion there would be an error
/// path that cannot be taken and a `# Panics` note for something no
/// caller can cause. The assertion is const-evaluated, so an
/// implausibly large struct fails the build instead.
const ENGINE_CONFIG_SIZE: u32 = {
    let n = size_of::<capi::CERT_CHAIN_ENGINE_CONFIG>();
    assert!(
        n <= u32::MAX as usize,
        "struct larger than its own size field"
    );
    #[expect(clippy::cast_possible_truncation, reason = "asserted above")]
    {
        n as u32
    }
};

/// `cbSize` for `CERT_CHAIN_PARA`. See [`ENGINE_CONFIG_SIZE`].
const CHAIN_PARA_SIZE: u32 = {
    let n = size_of::<capi::CERT_CHAIN_PARA>();
    assert!(
        n <= u32::MAX as usize,
        "struct larger than its own size field"
    );
    #[expect(clippy::cast_possible_truncation, reason = "asserted above")]
    {
        n as u32
    }
};

/// Unix epoch as a Windows `FILETIME` tick count: 100-nanosecond
/// intervals from 1601-01-01 to 1970-01-01.
const EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// A store handle that closes itself.
///
/// The engine borrows these for as long as it lives, so they are dropped
/// after it, which the field order of [`Engine`] arranges.
struct Store(capi::HCERTSTORE);

impl Store {
    /// An in-memory store holding `certs`.
    fn memory(certs: &[Vec<u8>]) -> io::Result<Self> {
        // SAFETY: CERT_STORE_PROV_MEMORY takes no provider argument and
        // no initial contents, so every pointer passed is null by
        // contract. A null return is the documented failure.
        let handle = unsafe {
            capi::CertOpenStore(
                capi::CERT_STORE_PROV_MEMORY,
                0,
                // hCryptProv is a legacy provider HANDLE, typed as
                // usize rather than a pointer: 0 means none.
                0,
                0,
                std::ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let store = Self(handle);
        store.add_certs(certs)?;
        Ok(store)
    }

    /// Adds DER-encoded certificates.
    fn add_certs(&self, certs: &[Vec<u8>]) -> io::Result<()> {
        for der in certs {
            // SAFETY: `der` is a live slice for the duration of the
            // call, and the store handle is this store's. ADD_ALWAYS
            // cannot fail on a duplicate, which a corpus bundle may well
            // contain.
            let ok = unsafe {
                capi::CertAddEncodedCertificateToStore(
                    self.0,
                    capi::X509_ASN_ENCODING,
                    der.as_ptr(),
                    u32::try_from(der.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "certificate over 4 GiB")
                    })?,
                    capi::CERT_STORE_ADD_ALWAYS,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // A certificate CryptoAPI will not even decode is not a
                // verdict; it is this oracle being unable to be asked.
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Adds DER-encoded `CertificateList`s, so revocation can be checked
    /// from the corpus's own CRLs rather than from the network.
    ///
    /// A CRL `CryptoAPI` declines to decode is skipped rather than fatal.
    /// The other oracles here treat an unreadable CRL as a revocation
    /// source that contributes nothing, and failing the whole chain over
    /// one would make this oracle answer a different question from the
    /// rest -- the corpus deliberately ships malformed CRLs.
    fn add_crls(&self, crls: &[Vec<u8>]) -> io::Result<usize> {
        let mut added = 0usize;
        for der in crls {
            let len = u32::try_from(der.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "CRL over 4 GiB"))?;
            // SAFETY: `der` is live across the call and the store handle
            // is this store's. ADD_ALWAYS cannot fail on a duplicate.
            let ok = unsafe {
                capi::CertAddEncodedCRLToStore(
                    self.0,
                    capi::X509_ASN_ENCODING,
                    der.as_ptr(),
                    len,
                    capi::CERT_STORE_ADD_ALWAYS,
                    std::ptr::null_mut(),
                )
            };
            if ok != 0 {
                added += 1;
            }
        }
        Ok(added)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: self.0 came from CertOpenStore and is closed once.
        unsafe {
            capi::CertCloseStore(self.0, 0);
        }
    }
}

/// A chain engine trusting exactly the anchors it was built with.
struct Engine {
    handle: capi::HCERTCHAINENGINE,
    // Declared after `handle` so it drops after it: the engine holds
    // the store for its lifetime.
    _roots: Store,
}

impl Engine {
    fn exclusive(roots: Store) -> io::Result<Self> {
        let config = capi::CERT_CHAIN_ENGINE_CONFIG {
            cbSize: ENGINE_CONFIG_SIZE,
            hExclusiveRoot: roots.0,
            // CA flag so an exclusive root may itself be an intermediate
            // CA, which several corpus testcases rely on.
            dwExclusiveFlags: capi::CERT_CHAIN_EXCLUSIVE_ENABLE_CA_FLAG,
            ..Default::default()
        };
        let mut handle: capi::HCERTCHAINENGINE = std::ptr::null_mut();
        // SAFETY: `config` is initialised with its own size and lives
        // across the call; `handle` is written only on success.
        let ok = unsafe {
            capi::CertCreateCertificateChainEngine(
                std::ptr::from_ref(&config),
                std::ptr::from_mut(&mut handle),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            handle,
            _roots: roots,
        })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: self.handle came from CertCreateCertificateChainEngine.
        unsafe {
            capi::CertFreeCertificateChainEngine(self.handle);
        }
    }
}

/// Names the bits `CryptoAPI` set, so a disagreement says why.
///
/// Only the ones a path-validation comparison can produce are named; an
/// unnamed bit is reported in hex rather than guessed at, because a
/// wrong name in a report is worse than a number.
fn describe(status: u32) -> String {
    const NAMED: &[(u32, &str)] = &[
        (capi::CERT_TRUST_IS_NOT_TIME_VALID, "not time valid"),
        (capi::CERT_TRUST_IS_NOT_TIME_NESTED, "validity not nested"),
        (capi::CERT_TRUST_IS_REVOKED, "revoked"),
        (capi::CERT_TRUST_IS_NOT_SIGNATURE_VALID, "signature invalid"),
        (
            capi::CERT_TRUST_IS_NOT_VALID_FOR_USAGE,
            "not valid for usage",
        ),
        (capi::CERT_TRUST_IS_UNTRUSTED_ROOT, "untrusted root"),
        (capi::CERT_TRUST_IS_CYCLIC, "cyclic"),
        (capi::CERT_TRUST_INVALID_EXTENSION, "invalid extension"),
        (
            capi::CERT_TRUST_INVALID_POLICY_CONSTRAINTS,
            "invalid policy constraints",
        ),
        (
            capi::CERT_TRUST_INVALID_BASIC_CONSTRAINTS,
            "invalid basic constraints",
        ),
        (
            capi::CERT_TRUST_INVALID_NAME_CONSTRAINTS,
            "invalid name constraints",
        ),
        (capi::CERT_TRUST_IS_PARTIAL_CHAIN, "partial chain"),
        (capi::CERT_TRUST_IS_EXPLICIT_DISTRUST, "explicit distrust"),
        (capi::CERT_TRUST_IS_OFFLINE_REVOCATION, "revocation offline"),
        // 0x40, and the most common thing this oracle says on PKITS: 19
        // of its first 25 disagreements were this bit, unnamed and
        // reported as bare hex. windows-sys binds two constants to 64,
        // CERT_TRUST_NO_OCSP_FAILOVER_TO_CRL and this one, because the
        // Windows headers reuse the value across flag groups; in
        // dwErrorStatus it means this one.
        (
            capi::CERT_TRUST_REVOCATION_STATUS_UNKNOWN,
            "revocation status unknown",
        ),
    ];
    let mut parts: Vec<&str> = Vec::new();
    let mut remaining = status;
    for (bit, name) in NAMED {
        if status & bit != 0 {
            parts.push(name);
            remaining &= !bit;
        }
    }
    // Formatted so an all-unnamed status does not read as an empty
    // reason. The first run printed `capi:  (and 0x00000040)` fourteen
    // times, which looks like a harness bug rather than a bit this crate
    // has not been taught to name.
    match (parts.is_empty(), remaining) {
        (true, 0) => "capi: rejected, no status bits set".to_owned(),
        (true, bits) => format!("capi: unnamed status {bits:#010x}"),
        (false, 0) => format!("capi: {}", parts.join(", ")),
        (false, bits) => format!("capi: {} and unnamed {bits:#010x}", parts.join(", ")),
    }
}

/// What the chain engine concluded.
///
/// `Trusted` is `dwErrorStatus == CERT_TRUST_NO_ERROR`. Anything else is
/// `Rejected`, carrying the bits it set, named where this crate knows
/// the name and in hex where it does not -- a wrong name in a report is
/// worse than a number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainOutcome {
    /// The engine found a chain to a supplied anchor and faulted nothing.
    Trusted,
    /// The engine faulted something. The string names the `CERT_TRUST_*`
    /// bits, comma-separated.
    Rejected(String),
}

/// What [`verify_chain`] did, alongside its verdict.
///
/// The CRL counts exist for one question: 19 of the oracle's first 213
/// PKITS comparisons came back `revocation status unknown`, and the three
/// candidate explanations are `CryptoAPI`'s CRL-issuer name matching, this
/// crate's store plumbing, and the cache-only restriction. Whether the
/// engine was given any CRL at all for a chain separates the second from
/// the other two, and nothing was reporting it -- `add_crls` returned a
/// count that the caller discarded. PKIX-yv70.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainReport {
    /// The engine's verdict.
    pub outcome: ChainOutcome,
    /// CRLs the corpus shipped for this chain.
    pub crls_supplied: usize,
    /// How many of those `crypt32` accepted into the store. A CRL it
    /// declines to decode is skipped rather than fatal, so this can be
    /// lower than `crls_supplied` without the chain failing.
    pub crls_accepted: usize,
}

/// `at_unix` as a Windows `FILETIME`, which counts 100ns ticks from
/// 1601-01-01.
fn filetime(at_unix: Option<u64>) -> Option<FILETIME> {
    at_unix.map(|secs| {
        let ticks = EPOCH_TICKS.saturating_add(secs.saturating_mul(10_000_000));
        FILETIME {
            dwLowDateTime: u32::try_from(ticks & 0xFFFF_FFFF).unwrap_or(u32::MAX),
            dwHighDateTime: u32::try_from(ticks >> 32).unwrap_or(u32::MAX),
        }
    })
}

/// `cbSize` for `CERT_REVOCATION_PARA`. See [`ENGINE_CONFIG_SIZE`].
const REV_PARA_SIZE: u32 = {
    let n = size_of::<capi::CERT_REVOCATION_PARA>();
    assert!(
        n <= u32::MAX as usize,
        "struct larger than its own size field"
    );
    #[expect(clippy::cast_possible_truncation, reason = "asserted above")]
    {
        n as u32
    }
};

/// `cbSize` for `CERT_REVOCATION_STATUS`. See [`ENGINE_CONFIG_SIZE`].
const REV_STATUS_SIZE: u32 = {
    let n = size_of::<capi::CERT_REVOCATION_STATUS>();
    assert!(
        n <= u32::MAX as usize,
        "struct larger than its own size field"
    );
    #[expect(clippy::cast_possible_truncation, reason = "asserted above")]
    {
        n as u32
    }
};

/// A certificate context that frees itself.
struct CertCtx(*mut capi::CERT_CONTEXT);

impl CertCtx {
    /// # Errors
    ///
    /// When `der` is over 4 GiB, or `CryptoAPI` will not decode it.
    fn new(der: &[u8]) -> io::Result<Self> {
        let len = u32::try_from(der.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "certificate over 4 GiB"))?;
        // SAFETY: `der` is live across the call. A null return is the
        // documented failure and is checked.
        let ctx = unsafe {
            capi::CertCreateCertificateContext(capi::X509_ASN_ENCODING, der.as_ptr(), len)
        };
        if ctx.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(ctx))
    }
}

impl Drop for CertCtx {
    fn drop(&mut self) {
        // SAFETY: self.0 came from CertCreateCertificateContext and is
        // freed once.
        unsafe {
            capi::CertFreeCertificateContext(self.0);
        }
    }
}

/// One certificate's revocation probe.
///
/// `verify_chain` asks the chain engine, which answers about the chain
/// as a whole and reports only `CERT_TRUST_*` bits. That is not enough
/// to tell "the engine never searched the store it was given" from "the
/// engine searched and could not match a CRL", and those are different
/// faults with different owners. PKIX-yv70.
///
/// So this asks the two questions directly, per certificate, bypassing
/// the engine entirely.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationProbe {
    /// Position in the chain, leaf = 0.
    pub index: usize,
    /// Whether `CertFindCRLInStore` with `CRL_FIND_ISSUED_BY` and the
    /// issuer certificate found a CRL. This is `CryptoAPI`'s own CRL
    /// search, matching the CRL's issuer against the issuer
    /// certificate's subject.
    ///
    /// A weak predicate, deliberately kept beside the strong one below:
    /// it says *some* CRL from that issuer is in the store, not that it
    /// is the one applicable to this certificate. A chain whose CRLs are
    /// scoped by distribution point or revocation reason can satisfy
    /// this and still have no usable CRL.
    pub crl_found_by_issuer: bool,
    /// Whether `CertFindCRLInStore` with `CRL_FIND_ISSUED_FOR` and both
    /// certificates found a CRL. This is `CryptoAPI` matching a CRL to
    /// *this* certificate, which is the question revocation actually
    /// asks, so it is the one to read.
    ///
    /// What it has found, on Windows Server 2025 Datacenter 10.0.26100:
    /// false here with `crl_found_by_issuer` true for the end-entity
    /// certificates of PKITS `4.3.3`, `4.3.4`, `4.3.5` and `4.3.11`,
    /// whose issuer field differs from the CA's subject only in internal
    /// whitespace, in letter case, or in `PrintableString` versus
    /// `UTF8String`. RFC 5280 section 7.1 makes those names equal. The
    /// CRL's issuer is a byte copy of the CA's subject, and `4.1.1`
    /// answers determinately off the same `GoodCACert` and the same
    /// `GoodCACRL`. So this comparison is of encoded bytes. See
    /// `COMPARISON.md`, which carries the evidence and the control
    /// group; it is recorded there rather than filed upstream.
    pub crl_found_for_cert: bool,
    /// `CertVerifyRevocation`'s `dwError`: 0 when the default revocation
    /// provider reached a determination. This is the provider the chain
    /// engine itself uses, called here with the CRL store passed
    /// explicitly through `CERT_REVOCATION_PARA::hCrlStore` -- which is
    /// the thing `CertGetCertificateChain` offers no way to set.
    pub verify_error: u32,
    /// `CertVerifyRevocation`'s `dwReason`, meaningful when the
    /// certificate was found revoked.
    pub verify_reason: u32,
    /// `dwError` from a second `CertVerifyRevocation` call differing from
    /// the first in exactly one respect: the path certificates are
    /// offered in `CERT_REVOCATION_PARA::rgCertStore`.
    ///
    /// `CERT_REVOCATION_PARA` documents `rgCertStore` as the stores
    /// *searched for issuer certificates*, and says that when it is not
    /// set the *default* stores are searched -- which on a test runner
    /// hold no corpus certificates at all. `verify_error` above leaves it
    /// unset, so for any chain where the provider needs a certificate
    /// other than `pIssuerCert` to make sense of the CRL -- an indirect
    /// CRL's `cRLIssuer`, a separate CRL-signing certificate, a
    /// self-issued CRL signer -- it has been asked a question it cannot
    /// answer from what it was given.
    ///
    /// So a certificate where this is 0 and `verify_error` is
    /// `CRYPT_E_NO_REVOCATION_CHECK` was never `CryptoAPI`'s to explain:
    /// the configuration was ours. PKIX-yv70 exists to find out how many
    /// of the 54 such certificates that is.
    pub verify_error_with_stores: u32,
    /// `CERT_REVOCATION_STATUS::dwFreshnessTime` from the first call,
    /// when the provider set `fHasFreshnessTime`.
    ///
    /// Free data from a call already being made, kept because CRL
    /// freshness against the pinned `pftTimeToUse` is the next candidate
    /// in line after the configuration one. Note what it is: whether the
    /// provider *reported* a freshness time, not evidence that freshness
    /// is why anything was refused.
    pub freshness_time: Option<u32>,
}

/// Names a `CertVerifyRevocation` `dwError`, so a report says why.
#[must_use]
pub fn describe_revocation_error(err: u32) -> &'static str {
    match err {
        0 => "determined: not revoked",
        0x8009_2010 => "CRYPT_E_REVOKED",
        0x8009_2011 => "CRYPT_E_NO_REVOCATION_DLL",
        0x8009_2012 => "CRYPT_E_NO_REVOCATION_CHECK",
        0x8009_2013 => "CRYPT_E_REVOCATION_OFFLINE",
        0x8009_2014 => "CRYPT_E_NOT_IN_REVOCATION_DATABASE",
        _ => "unnamed",
    }
}

/// Ask the default revocation provider about one or more certificates.
///
/// Split out so the same call can be made repeatedly with `para` or
/// `flags` differing in exactly one respect, which is the only way to
/// attribute a `CRYPT_E_NO_REVOCATION_CHECK` to the configuration
/// rather than to the provider. Returns the whole status, because
/// `dwIndex` matters for a chain-shaped call and the freshness fields
/// matter for whichever question comes next.
///
/// `CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION` is deliberately never
/// passed: it would make the probe hermetic but would also be a second
/// variable, and the baseline these are compared against was measured
/// without it.
fn verify_revocation(
    contexts: &[*const core::ffi::c_void],
    flags: u32,
    para: &capi::CERT_REVOCATION_PARA,
) -> capi::CERT_REVOCATION_STATUS {
    let mut status = capi::CERT_REVOCATION_STATUS {
        cbSize: REV_STATUS_SIZE,
        ..Default::default()
    };
    let count = u32::try_from(contexts.len()).unwrap_or(u32::MAX);

    // SAFETY: `contexts` holds live certificate contexts and its length
    // is passed alongside it; `para` and `status` live across the call
    // and both carry their own cbSize. The return value is ignored
    // deliberately -- a FALSE return is how "revoked" and "could not
    // check" are both reported, and status.dwError is what
    // distinguishes them.
    unsafe {
        capi::CertVerifyRevocation(
            capi::X509_ASN_ENCODING,
            capi::CERT_CONTEXT_REVOCATION_TYPE,
            count,
            contexts.as_ptr(),
            flags,
            std::ptr::from_ref(para),
            std::ptr::from_mut(&mut status),
        );
    }
    status
}

/// One chain's revocation probe, asked the way the engine plausibly
/// asks it.
///
/// [`probe_revocation`] puts one certificate at a time to the provider.
/// `CertVerifyRevocation` also takes a whole chain at once, with
/// `CERT_VERIFY_REV_CHAIN_FLAG` saying that the contexts are a chain
/// leaf-first, and that is the shape `CertGetCertificateChain` is likely
/// to use internally. A `CRYPT_E_NO_REVOCATION_CHECK` that disappears
/// under this shape was never the provider's answer about the corpus; it
/// was an answer about how this crate asked. PKIX-yv70.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainProbe {
    /// `CertVerifyRevocation`'s `dwError` for the chain as a whole.
    pub error: u32,
    /// `dwReason`, meaningful when a certificate was found revoked.
    pub reason: u32,
    /// `dwIndex`: the context the provider stopped on, leaf = 0.
    pub stopped_at: u32,
}

/// Probe each certificate's revocation status directly, bypassing the
/// chain engine.
///
/// `chain` is leaf-first and includes the anchor; each certificate is
/// probed against the next as its issuer, so the anchor itself is not
/// probed. `crls` and every certificate go into one store, which is
/// handed to the provider explicitly.
///
/// The 2x2 this exists to resolve, for a chain the engine reported as
/// `revocation status unknown`:
///
/// Read `crl_found_for_cert`, not `crl_found_by_issuer`: the first asks
/// whether a CRL applies to this certificate, the second only whether
/// one came from its issuer.
///
/// - `crl_found_for_cert` true and `verify_error` 0: the CRL is in the
///   store, applicable, and usable -- so the engine had everything it
///   needed and did not use it. The fault is in how this crate drives
///   `CertGetCertificateChain`, or in that API.
/// - `crl_found_for_cert` true, `verify_error`
///   `CRYPT_E_NO_REVOCATION_CHECK`: the search matches the CRL to this
///   certificate and the provider will not apply it. Read
///   `verify_error_with_stores` before concluding anything from this
///   pair -- it is 0 whenever the provider only needed a certificate
///   this crate had not offered it, which makes the row ours and not
///   `CryptoAPI`'s.
/// - `crl_found_for_cert` false while `crl_found_by_issuer` is true: a
///   CRL from the issuer is present and `CryptoAPI` does not consider it
///   applicable here. For a chain whose CRLs carry no scoping that is
///   the name-comparison reading; for one scoped by distribution point
///   or revocation reason it is ordinary scope handling, and the two are
///   told apart by which corpus section the chain is in.
///
/// # Errors
///
/// When a store cannot be opened, or a certificate in `chain` is one
/// `CryptoAPI` will not decode. A CRL it will not decode is skipped,
/// as in [`verify_chain`], and an unfindable CRL is a result rather
/// than an error -- it is the question being asked.
pub fn probe_revocation(
    chain: &[Vec<u8>],
    crls: &[Vec<u8>],
    at_unix: Option<u64>,
) -> io::Result<Vec<RevocationProbe>> {
    let store = Store::memory(chain)?;
    store.add_crls(crls)?;
    let mut ft = filetime(at_unix);
    // Taken once: both paras below share it, and re-borrowing `ft`
    // while these raw pointers are live would be the wrong shape.
    let ft_ptr = ft.as_mut().map_or(std::ptr::null_mut(), std::ptr::from_mut);

    let mut out = Vec::new();
    for index in 0..chain.len().saturating_sub(1) {
        let subject = CertCtx::new(&chain[index])?;
        let issuer = CertCtx::new(&chain[index + 1])?;

        // SAFETY: the store handle is live, and `issuer.0` came from
        // CertCreateCertificateContext and outlives the call. A null
        // return means not found, which is the answer being sought
        // rather than an error. The returned context, when non-null, is
        // freed immediately below.
        let found = unsafe {
            capi::CertFindCRLInStore(
                store.0,
                capi::X509_ASN_ENCODING,
                0,
                capi::CRL_FIND_ISSUED_BY,
                issuer.0.cast::<core::ffi::c_void>(),
                std::ptr::null(),
            )
        };
        if !found.is_null() {
            // SAFETY: `found` is non-null and came from
            // CertFindCRLInStore, so it is ours to free exactly once.
            unsafe {
                capi::CertFreeCRLContext(found);
            }
        }

        // Probe C: the strong form. CRL_FIND_ISSUED_FOR asks CryptoAPI
        // whether a CRL in the store applies to THIS certificate,
        // rather than merely coming from its issuer.
        //
        // Do not read a null return here as "no CRL from either name".
        // CertFindCRLInStore documents this find type as two searches:
        // one on pSubjectCert's issuer, then, "if no CRL is found", one
        // on "the issuer in the CRL_FIND_ISSUED_FOR_PARA structure",
        // which is pIssuerCert. On PKITS 4.3.3, 4.3.4, 4.3.5 and 4.3.11
        // the first search cannot match -- that is the whole point of
        // those vectors -- while a CRL whose issuer is a byte copy of
        // pIssuerCert's subject IS in the store, so the documented
        // second search should return it. It returns null, with
        // dwFindFlags 0 and both pointers non-null. So either that
        // sentence does not mean what it reads like, or the second
        // search requires something undocumented. Unresolved, and not
        // worth working around here: the null is the answer this probe
        // exists to collect. PKIX-yv70.
        let for_para = capi::CRL_FIND_ISSUED_FOR_PARA {
            pSubjectCert: subject.0,
            pIssuerCert: issuer.0,
        };
        // SAFETY: the store handle is live and `for_para` borrows two
        // contexts that outlive the call. A null return means not
        // found, which is an answer; a non-null one is freed below.
        let found_for = unsafe {
            capi::CertFindCRLInStore(
                store.0,
                capi::X509_ASN_ENCODING,
                0,
                capi::CRL_FIND_ISSUED_FOR,
                std::ptr::from_ref(&for_para).cast::<core::ffi::c_void>(),
                std::ptr::null(),
            )
        };
        if !found_for.is_null() {
            // SAFETY: non-null and from CertFindCRLInStore, freed once.
            unsafe {
                capi::CertFreeCRLContext(found_for);
            }
        }

        // Probe D, twice, differing only in rgCertStore. See
        // RevocationProbe::verify_error_with_stores for why that field
        // is the one that decides whether these chains are ours.
        let para = capi::CERT_REVOCATION_PARA {
            cbSize: REV_PARA_SIZE,
            pIssuerCert: issuer.0,
            cCertStore: 0,
            rgCertStore: std::ptr::null_mut(),
            hCrlStore: store.0,
            pftTimeToUse: ft_ptr,
        };
        let contexts: [*const core::ffi::c_void; 1] = [subject.0.cast::<core::ffi::c_void>()];
        let status = verify_revocation(&contexts, 0, &para);

        let mut stores: [capi::HCERTSTORE; 1] = [store.0];
        let para_with_stores = capi::CERT_REVOCATION_PARA {
            cCertStore: 1,
            rgCertStore: stores.as_mut_ptr(),
            ..para
        };
        let with_stores = verify_revocation(&contexts, 0, &para_with_stores);

        out.push(RevocationProbe {
            index,
            crl_found_by_issuer: !found.is_null(),
            crl_found_for_cert: !found_for.is_null(),
            verify_error: status.dwError,
            verify_reason: status.dwReason,
            verify_error_with_stores: with_stores.dwError,
            freshness_time: (status.fHasFreshnessTime != 0).then_some(status.dwFreshnessTime),
        });
    }
    Ok(out)
}

/// Put the whole chain to the provider in one call, the way the engine
/// plausibly does.
///
/// `chain` is leaf-first and includes the anchor. Every certificate but
/// the anchor goes in as a context, the anchor goes in as `pIssuerCert`,
/// the store holding the path and the CRLs is offered both as
/// `rgCertStore` and as `hCrlStore`, and `CERT_VERIFY_REV_CHAIN_FLAG`
/// tells the provider that the contexts are a chain, leaf first.
///
/// This is the second half of the configuration question
/// [`RevocationProbe::verify_error_with_stores`] opens. One certificate
/// at a time with no issuer stores is the configuration this crate has
/// been using; a whole chain with stores is the one
/// `CertGetCertificateChain` is likely to use internally. If the 54
/// `CRYPT_E_NO_REVOCATION_CHECK` certificates come back determinate
/// here, they were never a statement about the corpus.
///
/// Returns `None` for a chain with nothing to ask about, meaning fewer
/// than two certificates.
///
/// # Errors
///
/// When a store cannot be opened, or a certificate in `chain` is one
/// `CryptoAPI` will not decode.
pub fn probe_revocation_as_chain(
    chain: &[Vec<u8>],
    crls: &[Vec<u8>],
    at_unix: Option<u64>,
) -> io::Result<Option<ChainProbe>> {
    if chain.len() < 2 {
        return Ok(None);
    }
    let store = Store::memory(chain)?;
    store.add_crls(crls)?;
    let mut ft = filetime(at_unix);
    let ft_ptr = ft.as_mut().map_or(std::ptr::null_mut(), std::ptr::from_mut);

    let ctxs = chain
        .iter()
        .map(|der| CertCtx::new(der))
        .collect::<io::Result<Vec<_>>>()?;
    // The length was checked above; this is the same guard again as a
    // let-else so the function holds no panic at all.
    let Some((anchor, rest)) = ctxs.split_last() else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Ok(None);
    }
    let contexts = rest
        .iter()
        .map(|c| c.0.cast_const().cast::<core::ffi::c_void>())
        .collect::<Vec<_>>();

    let mut stores: [capi::HCERTSTORE; 1] = [store.0];
    let para = capi::CERT_REVOCATION_PARA {
        cbSize: REV_PARA_SIZE,
        pIssuerCert: anchor.0,
        cCertStore: 1,
        rgCertStore: stores.as_mut_ptr(),
        hCrlStore: store.0,
        pftTimeToUse: ft_ptr,
    };
    let status = verify_revocation(&contexts, capi::CERT_VERIFY_REV_CHAIN_FLAG, &para);

    Ok(Some(ChainProbe {
        error: status.dwError,
        reason: status.dwReason,
        stopped_at: status.dwIndex,
    }))
}

/// Ask the chain engine about one chain.
///
/// `anchors` are the only roots trusted, through `hExclusiveRoot`.
/// `additional` holds intermediates and any other certificate the engine
/// may use for path building. `at_unix`, when given, pins the clock;
/// `None` leaves the engine on the host's.
///
/// # Errors
///
/// When the engine could not be *asked*: a certificate `crypt32` will
/// not decode, a store or engine that will not open, or
/// `CertGetCertificateChain` failing outright. None of those is a
/// verdict, and a caller must not record one as a rejection -- that
/// would put a harness problem in a disagreement column.
pub fn verify_chain(
    leaf: &[u8],
    additional: &[Vec<u8>],
    anchors: &[Vec<u8>],
    crls: &[Vec<u8>],
    at_unix: Option<u64>,
) -> io::Result<ChainReport> {
    let engine = Engine::exclusive(Store::memory(anchors)?)?;
    let extra = Store::memory(additional)?;
    // The corpus's own CRLs go in the same store the engine searches, so
    // revocation is checked from the testcase and never from the
    // network. Without them the revocation flags below would make every
    // chain's status undetermined.
    let crls_added = extra.add_crls(crls)?;

    // SAFETY: `leaf` is a live slice across the call; a null return is
    // the documented failure and is checked.
    let leaf_ctx = unsafe {
        capi::CertCreateCertificateContext(
            capi::X509_ASN_ENCODING,
            leaf.as_ptr(),
            u32::try_from(leaf.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "leaf over 4 GiB"))?,
        )
    };
    if leaf_ctx.is_null() {
        return Err(io::Error::last_os_error());
    }

    let para = capi::CERT_CHAIN_PARA {
        cbSize: CHAIN_PARA_SIZE,
        ..Default::default()
    };

    let filetime = filetime(at_unix);

    // Revocation, from the store and nowhere else.
    //
    // EXCLUDE_ROOT because an anchor is trusted by construction and the
    // other oracles do not ask about it. CACHE_ONLY on both the
    // revocation check and URL retrieval, plus DISABLE_AIA, so nothing
    // here reaches the network: no oracle in this harness has network
    // access, and one that did would not be comparable with the rest.
    // DISABLE_AUTH_ROOT_AUTO_UPDATE for the same reason, and because an
    // engine that fetched a root would no longer be answering about the
    // anchors the testcase supplied.
    //
    // Asked only when the corpus shipped CRLs. With none, revocation
    // status is undetermined for every certificate, and CryptoAPI
    // reports that as an error -- which would be this oracle failing
    // every chain for want of an input rather than disagreeing about
    // one.
    let mut flags = capi::CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
        | capi::CERT_CHAIN_DISABLE_AIA
        | capi::CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
    if crls_added > 0 {
        flags |= capi::CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
            | capi::CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY;
    }

    let mut ctx: *mut capi::CERT_CHAIN_CONTEXT = std::ptr::null_mut();
    // SAFETY: every handle is live for the call, `para` and `filetime`
    // outlive it, and `ctx` is written only on success. No revocation
    // flag is passed, so the engine performs no network retrieval.
    let ok = unsafe {
        capi::CertGetCertificateChain(
            engine.handle,
            leaf_ctx,
            filetime
                .as_ref()
                .map_or(std::ptr::null(), std::ptr::from_ref),
            extra.0,
            std::ptr::from_ref(&para),
            flags,
            std::ptr::null(),
            std::ptr::from_mut(&mut ctx),
        )
    };

    let result = if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: on success `ctx` is non-null and points at a
        // CERT_CHAIN_CONTEXT the engine owns until freed below.
        let status = unsafe { (*ctx).TrustStatus.dwErrorStatus };
        Ok(ChainReport {
            outcome: if status == capi::CERT_TRUST_NO_ERROR {
                ChainOutcome::Trusted
            } else {
                ChainOutcome::Rejected(describe(status))
            },
            crls_supplied: crls.len(),
            crls_accepted: crls_added,
        })
    };

    if !ctx.is_null() {
        // SAFETY: freeing the context obtained above, exactly once.
        unsafe { capi::CertFreeCertificateChain(ctx) };
    }
    // SAFETY: freeing the leaf context obtained above, exactly once.
    unsafe { capi::CertFreeCertificateContext(leaf_ctx) };

    result
}
