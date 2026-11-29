# Contributing

## AI-generated contributions

Code, tests, issues, pull requests, and documentation generated or assisted
by AI tools are welcome. The bar is the same as for anything else:
it must be correct, and it must be tested.

- **You are the author.** Submitting it makes you responsible for it.
  "The model wrote that" is not an answer to a review question. If you
  can't explain a change, don't submit it.
- **Tests must test something.** Tests that assert nothing, assert on mocks,
  or were adjusted until they pass will be rejected.
- **Issues must be real.** Reproduce the problem before filing. Hallucinated
  APIs, invented CVEs, and unverified "security findings" will be closed
  without discussion.
- **Docs must match the code.** Generated documentation that describes
  behavior the code doesn't have is a bug, not a contribution.
- **Volume is not value.** Bulk-generated PRs and drive-by "cleanup" churn
  may be closed in bulk.
- **No tool-attribution trailers.** Do not add `Assisted-by`,
  `Co-Authored-By`, or any other trailer naming a model or tool. No commit in
  this repository has ever carried one. What matters is whether you can
  explain and stand behind the change, which the first rule above already
  covers; a trailer does not establish that.

## What you are asserting when you contribute

Two separate things. Read them as two, because they are not the same
assertion and one is broader than the other.

### 1. The Developer Certificate of Origin

Signing off your commits (`git commit -s`) is welcome and encouraged but
not required. Submitting a contribution is an implied `Signed-off-by`.

The DCO is about *provenance*: you are certifying that the work is yours
to give, not transferring anything. Verbatim, from
[developercertificate.org](https://developercertificate.org/):

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

### 2. A grant that lets this project be relicensed

By submitting a contribution, you confirm that we can use, modify, copy,
and redistribute that contribution under the terms of our choice.

**This is broader than the DCO and is stated separately for that
reason.** The DCO's clauses (a) and (b) speak of "the open source
license indicated in the file", which is
[Apache-2.0 OR MIT](README.md#license) for this repository. The sentence
above goes further: it means a future release of this project, including
your contribution, may carry a different license.

Why it is here: PKIX is developed by [wolfSSL](https://www.wolfssl.com/),
whose model is open source alongside commercial licensing. Without this
grant from every contributor, a commercial license covering the whole
work could not be offered, and the practical consequence would be either
refusing outside contributions or rewriting them — both worse for
everyone than saying so plainly up front.

What it does **not** do:

- It does not take your copyright. You keep it. This is a licence
  grant, not an assignment, and there is no CLA to sign.
- It does not un-publish anything. Every release made under Apache-2.0
  OR MIT stays available under those terms forever; relicensing a future
  release cannot retract a past one.
- It does not stop you using your own contribution anywhere else, under
  any terms you like.

If you are contributing on an employer's behalf, make sure whoever owns
the copyright is content with the paragraph above before you open the
pull request. If this grant is not something you can make, say so in the
pull request rather than quietly omitting it — a contribution we cannot
relicense may still be welcome, and it is much cheaper to know at review
time than later.
