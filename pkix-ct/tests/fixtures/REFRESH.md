# Google CT log-list fixtures

Refresh with:

    base=https://www.gstatic.com/ct/log_list/v3
    curl -sSf -o google-log-list.json   "$base/log_list.json"
    curl -sSf -o google-log-list.sig    "$base/log_list.sig"
    curl -sSf "$base/log_list_pubkey.pem" \
      | openssl pkey -pubin -outform DER -out google-log-list-pubkey.der

All three must be fetched together: the signature covers the exact bytes of
that `log_list.json`, so a mismatched pair fails verification and the
`google_signature_verifies` test will say so.

Sanity-check a refresh independently of this crate before committing it:

    openssl dgst -sha256 \
      -verify <(openssl pkey -pubin -inform DER \
                 -in google-log-list-pubkey.der -pubout) \
      -signature google-log-list.sig google-log-list.json

Google rotates the list on the order of weeks, so these will go stale. That
is fine: the tests assert the signature verifies and that tampering is
caught, neither of which depends on the list being current. The one thing
that would break them is Google rotating the *signing key*, which is rare
and would require refetching the key here.

## The parse snapshot: `log_list_v3_snapshot.json`

A second, separate copy of the same upstream file, read by
`tests/log_list.rs`. It is not part of the signed triple above and carries
no signature, because what it exists to exercise is the parser, not
signature verification.

Refresh with:

    curl -sSf -o log_list_v3_snapshot.json \
      https://www.gstatic.com/ct/log_list/v3/log_list.json

Unlike the signed triple, this one is **not** safe to leave stale
indefinitely, and refreshing it is not a copy. Four things in
`tests/log_list.rs` are derived from the file's contents and every one of
them must be re-derived by hand:

1.  `SNAPSHOT_LOG_COUNT`. Count BOTH arrays, never one:

        python3 -c "import json,sys; d=json.load(open(sys.argv[1])); \
          print(sum(len(o.get('logs',[]))+len(o.get('tiled_logs',[])) for o in d['operators']))" \
          log_list_v3_snapshot.json

    Summing `logs` alone is the blind spot the parser itself had
    (PKIX-vv3x), so an expected value computed that way agrees with the
    bug instead of catching it. Subtract any `pending` or `rejected`
    entries, which the parser skips.

2.  The named logs. A refresh moves log states and drops logs entirely —
    the 2026-12-03 refresh lost Google Argon2026h1 and moved Argon2026h2
    from `usable` to `readonly`. Each named log needs its `log_id`
    re-read, and its state assertion re-checked against the new state.
    Take the 32 bytes from `base64 -d` of the JSON's own `log_id` field,
    not from this crate's parser.

3.  The timestamps. Convert with `datetime.fromisoformat`, independently
    of `parse_rfc3339_to_unix_ms`, which is what they test.

4.  The measured counts in `src/log_list.rs` rustdoc: the number of
    entries claimed `https` and slash-terminated on `CtLog::url`, the
    classic-against-tiled split on `OperatorJson::tiled_logs`, and the
    timestamp-string count on `LOG_LIST_TIMESTAMP`. Each says "measured,
    not assumed", which is only true while someone measures it again.

Keep both log shapes and every imported state. `tests/log_list.rs` has a
test for each, so a refresh that drops one fails rather than quietly
narrowing what the suite covers.
