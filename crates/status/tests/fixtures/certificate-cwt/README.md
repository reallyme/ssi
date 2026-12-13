# Certificate status CWT vectors

These synthetic vectors exercise exact legacy COSE registrations independently
of SSI's fixture signer. Python cryptography 50.0.2 generated deterministic ECDSA
signatures over `Sig_structure = ["Signature1", protected, h'', payload]` with
empty AAD. The P-256, P-384 and P-521 test keys use the public test scalar 2;
the corresponding leaf certificates contain those exact public keys.

Each complete CWT is tag 18 around an attached four-element COSE_Sign1 array.
The exact protected registrations are -7/SHA-256, -35/SHA-384 and -36/SHA-512.
Header 16 holds the status-list or identifier-list media type. Header 33 holds
the original DER leaf. Claims bind `sub` to
`https://status.example.test/list` or `https://status.example.test/identifier`,
`iat` to 1700000001 and `exp` to 1700000051. The indexed fixtures mark bit 1
active or revoked; identifier fixtures omit or contain the single byte `07`.

`rfu` adds optional text `aggregation_uri` and an opaque `future` array.
`badmeta` contains a byte-string IdentifierInfo key, which must reject even
when the requested identifier is absent.

The additional indexed negatives have cryptographically valid signatures under
their stated test hash. `wrong-hash` uses SHA-384 for P-256 and SHA-256 for the
other curves. `wrong-type` uses a different protected media type.
`unprotected-type` and `unprotected-chain` move those headers into the
unprotected bucket. `duplicate-chain` repeats header 33 across both buckets.
`wrong-algorithm` changes the protected registration while retaining the original
curve and hash. Every failure must reject before releasing an authenticated
status receipt.

Certificates and signed revocation tokens are public test data. Their owning
test buffers use zeroizing wrappers. The certificate validator in these tests
authenticates only the exact pinned fixture DER and matching test key; it is
not a production X.509 path implementation.
