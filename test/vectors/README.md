# Test vectors

Third-party test vectors, read by `test/node/vectors.spec.js`. The files are
unmodified copies of their upstream sources, except where noted as extracted.

Every case runs through the public API. The tests read the vector files from
disk, so they run in Node.js only and are not part of the karma run.

## Sources

| Directory                      | Source                                               | Revision         | License                   |
| ------------------------------ | ---------------------------------------------------- | ---------------- | ------------------------- |
| `acvp/`                        | [usnistgov/ACVP-Server][acvp], `gen-val/json-files/` | commit `c719d09` | NIST (see below)          |
| `wycheproof/`                  | [C2SP/wycheproof][wycheproof], `testvectors_v1/`     | commit `c0cfeee` | Apache-2.0                |
| `rfc9881/`                     | [RFC 9881][rfc9881], Appendix C.2 (extracted)        | October 2025     | IETF Trust                |
| `rfc9964/`                     | [RFC 9964][rfc9964], Appendix A (extracted)          | May 2026         | IETF Trust                |
| `pq-sign-vectors/`             | [quantova-inc/pq-sign-vectors][pq-sign-vectors]      | commit `4f2eec8` | Apache-2.0 OR MIT         |
| `w3c-vc-di-quantum-resistant/` | [w3c/vc-di-quantum-resistant][w3c], `testVectors/`   | commit `464de00` | W3C Software and Document |

[w3c]: https://github.com/w3c/vc-di-quantum-resistant
[acvp]: https://github.com/usnistgov/ACVP-Server
[wycheproof]: https://github.com/C2SP/wycheproof
[rfc9881]: https://www.rfc-editor.org/rfc/rfc9881
[rfc9964]: https://www.rfc-editor.org/rfc/rfc9964
[pq-sign-vectors]: https://github.com/quantova-inc/pq-sign-vectors

The ACVP-Server README states that software developed by NIST employees is not
subject to copyright protection within the United States. The Wycheproof and
`pq-sign-vectors` license files are kept next to their vectors.

## What each set covers

- `acvp/ML-DSA-keyGen-FIPS204/internalProjection.json` has 25 key generation
  cases per parameter set. Each gives a seed and the expected public key.
- `wycheproof/mldsa_{44,65,87}_verify_test.json` has valid signatures and
  malformed ones. The malformed cases include wrong lengths, bad hint encodings,
  out-of-range `z` values and wrong-length public keys.
- `rfc9881/mldsa{44,65,87}.pub.pem` are the example public keys for the seed
  `000102...1e1f`.
- `rfc9964/akp-jwk-examples.json` holds the example `AKP` JWKs for an all-zero
  seed.
- `pq-sign-vectors/` holds signatures produced by OpenSSL. `vectors/` has
  genuine signatures over three artifacts, with a tampered copy of each.
  `reject-vectors/` has one valid ML-DSA-65 signature and six malformed ones.
  `ml-dsa-context/` has signatures made with and without a context string.
- `w3c-vc-di-quantum-resistant/KeysMLDSA.json` has the ML-DSA-44 and ML-DSA-65
  key pairs of the W3C Quantum-Resistant Cryptosuites specification, as hex and
  as Multikey values. `signed-mldsa{44,65}-{jcs,rdfc}-2024.json` are the signed
  example credentials. `hashing-combined.json` has the hash data that each proof
  signs, so the proofs are verified without canonicalizing the credential.

## What is not covered

This library signs and verifies pure ML-DSA with an empty context. Vectors that
need another mode are left out or skipped:

- A signature made with a non-empty context is run only when the vector marks it
  valid. It must then fail to verify here.
- The ACVP `sigVer` set is not included. Nearly all of its cases use a context,
  the pre-hash variant, or the internal interface.
- The ACVP `sigGen` and Wycheproof `sign` sets need deterministic signing. This
  library always uses randomized signing.
- The `pq-sign-vectors` COSE set needs CBOR parsing, which is out of scope.

## Updating

Replace the files with newer upstream copies and update the revisions above. The
tests read the upstream JSON layout directly.
