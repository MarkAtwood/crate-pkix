# pkix-difftest baseline (x509-limbo Tier-2)

## Summary

| Class | Count |
|---|---:|
| LooserThanWild | 0 |
| StricterThanWild | 0 |
| OracleDivergence | 0 |
| DiagnosticDivergence | 0 |
| Agreement | 9759 |
| **Total** | 9759 |

## Ground-truth disagreements

37 chain(s) where pkix-path's verdict disagrees with the corpus's expected verdict. This category is orthogonal to oracle-classification — it counts pkix-path-vs-PKITS only, regardless of what the other oracles say.

### `crl::issuer-no-keyusage-extension`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Fail(pkix-path revocation: revocation status of cert at chain index 0 is undetermined — none of the 1 checker(s) built from the 1 applicable CRL(s) produced a verdict)

### `crl::structure::crl-duplicate-revoked-serial`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `rfc5280::aki::intermediate-missing-aki`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `rfc5280::aki::leaf-missing-aki`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `rfc5280::eku::ee-eku-empty`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `rfc5280::leaf-ku-keycertsign`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `rfc5280::nc::invalid-dnsname-leading-period`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `rfc5280::nc::nc-forbids-same-chain-ica`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Fail(signature invalid at chain index 3)

### `rfc5280::nc::not-allowed-in-ee-critical`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `rfc5280::nc::not-allowed-in-ee-noncritical`

* Ground truth: DISAGREES
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

_(27 additional ground-truth disagreement(s) omitted; see JSON report.)_

## Agreement (9759)

### `bettertls::nameconstraints::tc0`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `bettertls::nameconstraints::tc1`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `bettertls::nameconstraints::tc10`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Fail(identity "test.localhost" not presented by the leaf: certificate has no Subject Alternative Name extension)

### `bettertls::nameconstraints::tc100`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Fail(identity "test.localhost" not presented by the leaf: no Subject Alternative Name entry matched the identity)

### `bettertls::nameconstraints::tc1000`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Fail(name constraints violated at certificate index 0)

### `bettertls::nameconstraints::tc1001`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Fail(name constraints violated at certificate index 0)

### `bettertls::nameconstraints::tc1002`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Fail(name constraints violated at certificate index 0)

### `bettertls::nameconstraints::tc1003`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `bettertls::nameconstraints::tc1004`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

### `bettertls::nameconstraints::tc1005`

* Ground truth: matches
* Class: `Agreement`
* Verdicts:
  * pkix-path: Pass

_(9749 additional sample(s) in this class omitted; see JSON report.)_

