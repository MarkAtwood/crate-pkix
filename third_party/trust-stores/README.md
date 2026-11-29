# Vendored trust stores

Real CA certificates, published by governments, treaty bodies and sectoral
programmes, kept here as a **test corpus**.

Each subdirectory holds one publisher's store as `<store>-cas.pem`, a
`<store>-cas.tsv` describing it row for row, and the `gen.py` that fetched
it. Every `gen.py` has a long header naming the publication point, what was
collected, what was deliberately left out, and what profile nonconformance
to expect. Read that header before using a store; it is where the facts are.

`tsvcommon.py` holds the column definitions and the OpenSSL-output
derivations every generator shares, so that a column addressed by name
means the same thing in every store.

## What these are for

Testing. Specifically, `pkix-truststore/tests/vendored_stores.rs` measures
this workspace's trust-anchor profile check against them, pinning by
fingerprint every certificate the profile refuses.

**Nothing here is a trust anchor for anything.** No crate in this workspace
compiles, embeds, packages or loads any of it:

- `pkix-truststore`'s own package description is "PEM/DER trust anchor
  loading for pkix-path (no baked-in trust data, no baked-in trust
  source)".
  This workspace ships no trust store and has no built-in root list, by
  design and by maintainer policy.
- This directory sits at the workspace root, which no crate's
  `cargo package` includes. These files reach nobody through crates.io.
- The one test that reads them skips, naming the path it looked for, when a
  store is absent — which is the normal state of a published crate.

So the use here is examination of certificates, not reliance on them. A
certificate in this directory is being read to find out what real CAs
actually emit; it is never consulted to decide that anything is trustworthy.

## On the legal status of these files

A certificate is functional data. It is a DER-encoded ASN.1 structure whose
every field is dictated by RFC 5280 and by the mathematics of the key it
carries: a modulus, a curve point, a distinguished name, two timestamps, an
extension set, a signature. There is no authorship in it and no expressive
choice to protect. It is published precisely so that anyone who encounters a
signature can check it — a certificate that could not be freely copied,
inspected and redistributed would not work.

Each certificate in this directory was retrieved from its publisher's own
public distribution point, unauthenticated, over the open internet. Each CA
publishes its own certificates independently; this directory concentrates
them, it does not reveal them.

Accordingly, this project's position is that the material here is not
restricted by:

- **Copyright.** A certificate has no original expression. A *collection*
  of certificates attracts copyright only through originality in selection
  or arrangement, and a trust list has neither: membership is a merit
  determination against published audit criteria and a signed agreement,
  and the arrangement is whatever order the fetch produced. Sweat of the
  brow is not authorship. The TSVs and the `gen.py` headers in this
  directory *are* our own writing; the certificates are not anyone's.
- **Trade secret.** Nothing retrievable by anonymous HTTP from a published
  URL is secret. Several of these stores exist specifically so that
  relying parties worldwide can obtain them.
- **Acceptable-use policies and terms of service.** A notice on a web page
  does not create a property right that does not otherwise exist, and we
  accept no click-through agreement to obtain any of this. Where a
  publisher has asked that its *compilation* not be redistributed, that
  request is recorded verbatim in the relevant `gen.py` header so a reader
  can weigh it; see `adobe-aatl/gen.py`. We record such statements because
  they are facts about the publisher, not because we concede they bind the
  certificates.
- **Database or similar sui generis rights.** Where such a right exists at
  all, extraction of individual factual records for research and
  verification is not the harm it was enacted against, and the records
  here are each independently published by their own issuer.

None of this is a claim about obligations someone else may have taken on by
contract — a CA that signed a programme agreement knows its own terms. It is
a statement about these files, in this repository, obtained this way.

If a publisher nonetheless objects to a store kept here, the remedy is
simple and we will take it: the two data files are deleted and the `gen.py`
remains, fetching on demand. Nothing in this workspace breaks when a store
is absent, because the test that reads it skips.

## Refreshing

Run a store's generator to refresh it, or with `--check` to compare the
committed files against what the publisher serves now:

```sh
python3 -I third_party/trust-stores/<store>/gen.py --check
```

`--check` runs monthly in `.github/workflows/external-anchors.yml`, one
matrix job per store. A failure there is a data refresh, not a release:
no crate ships this.

### The drift job has been run end to end

Every generator's `--check` was run against its live publisher on
2026-11-28, which is the only way to know the monthly job works rather
than merely exists. 27 stores: **26 exit 0, 1 exit 2, no drift and no
signature failure anywhere.** Every committed corpus matched what its
publisher was serving.

The single exit 2 is `eu-eidas`, because Cyprus's trust list was
unreachable. That is the designed answer and the reason exit 2 exists: a
member state being down is an outage, a TLS misconfiguration or
geoblocking, and reporting it as drift would say the publisher changed
something when nothing is known either way. It is the false alarm the
code is shaped to avoid, confirmed against a real outage rather than a
simulated one.

Runtimes, for anyone tuning the workflow's `timeout-minutes: 20`. The
whole sweep took 23 minutes sequentially; the slowest single store was
`eu-eidas` at 333s, then `tpm-ek-roots` at 187s (it sweeps ~300 URLs
across four vendors), `codesign-microsoft` at 177s (306 individual
certificate fetches after the CTL), `in-cca` at 173s and `uefi-oem-pk`
at 135s (568 signed variable updates). Sixteen stores finish in under
half a minute. The matrix runs them in parallel, so no single job comes
close to the timeout.

Read `--check` failures carefully. A corpus that came back *short* is far
more often a publisher that was down than a publisher that retired a CA,
and the two look identical in the diff. The generators retry with backoff,
which covers a blip but not an outage. `eu-eidas/fetch-status.tsv` records
which of the 43 territories answered and is deliberately excluded from the
comparison for that reason.
