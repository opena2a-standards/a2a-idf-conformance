# Test vectors

Pinned cryptographic vectors used across the suite. Vectors live here once,
fixtures reference them by relative path (`keypairRef`). Like the fixtures,
vector files are emitted by [`scripts/generate-fixtures.mjs`](../scripts/generate-fixtures.mjs)
(every encoded form is derived from the RFC 8032 seed) and byte-pinned in
[`MANIFEST.sha256`](../MANIFEST.sha256).

## Keypairs

### `rfc8032-7-1.json`

The Ed25519 keypair from [RFC 8032 §7.1 Test 1](https://datatracker.ietf.org/doc/html/rfc8032#section-7.1),
in raw hex/base64, PEM (SPKI / PKCS#8), multibase, and JWK forms. This is the
agent signing key in every fixture, and the same keypair used by
[aps-conformance-suite](https://github.com/aeoess/aps-conformance-suite)
composition fixtures and the [Envoys spec §14](https://envoys.me/specs/signature/v1)
reproducible vectors, so any A2A-IDF verifier passing this suite produces
byte-identical signatures with the wire-format layer.

### `rfc8032-7-1-test2.json`

The Ed25519 keypair from RFC 8032 §7.1 Test 2. Three roles:

- the trust-registry **issuer key** signing the Level 2 organization
  attestations in [`fixtures/levels/`](../fixtures/levels/)
- the **substituted key** in the
  [`key-substituted.json`](../fixtures/composition/aim-did-rfc9421/key-substituted.json)
  negative fixture
- the **counterparty key** of the `did:web:counterparty.example` agents that
  sign the derived delegation-chain links and the bilateral receipts in
  [`fixtures/composition/aim-did-rfc9421/`](../fixtures/composition/aim-did-rfc9421/)

Both keypairs are public test keys, not secrets: RFC 8032 §7.1 prints the
private seed of each beside its public key, so anyone can read them. They are
for cross-implementation verification only and MUST NOT be used to sign
anything in any production deployment.

### Secret scanners

A static secret scanner reports the `private` members of these two files as
hardcoded keys: `hackmyagent secure --ci` flags `private.pemPkcs8`, the
`-----BEGIN PRIVATE KEY-----` block, as a critical secret (`AST-CRED-003`,
"Hardcoded Secret Detected"). The finding is expected and is not a leak. The
values are the public RFC 8032 test keys, and the generator re-derives every
form of them, the PEM form included, from the two seeds on each run.

The repository's [`.hmaignore`](../.hmaignore) leaves that one check out of a
hackmyagent scan for `vectors/rfc8032-7-1.json` and
`vectors/rfc8032-7-1-test2.json` only. Every other check still runs on the two
files, and the scan lists the two ignored findings as out of scope instead of
dropping them silently.
