# Fixtures

The conformance fixtures of this suite, one JSON file per case. Each file holds the input a verifier evaluates and the outcome it must reach.

## The two families

| Family | Holds | Schema |
|---|---|---|
| [`levels/`](./levels/README.md) | Verification-level fixtures: an AgentCard evaluated at Level 0 (self-asserted), Level 1 (domain-verified) or Level 2 (organization-verified) | [`fixture-level-v1.json`](../schemas/fixture-level-v1.json) |
| [`composition/`](./composition/README.md) | Multi-layer composition fixtures: a signed request whose `keyid` resolves to a key, alone or inside a delegation chain or a bilateral receipt | [`fixture-composition-v1.json`](../schemas/fixture-composition-v1.json) |

Each fixture names its family's schema in its `$schema` member.

## The expected outcome

A fixture pins its outcome in the `expected` object:

- `expected.verifyResult` is `ACCEPT` or `REJECT`.
- `expected.rejectCategory` names the reason for a `REJECT`, and the schema requires it there. Each schema lists the categories of its family.

For example, [`levels/level-1-domain-mismatch.json`](./levels/level-1-domain-mismatch.json) pins:

```json
"expected": {
  "verifyResult": "REJECT",
  "rejectCategory": "DOMAIN_MISMATCH"
}
```

In a composition fixture, `expected` also holds the request's content digest, signature base and signature ([field table](./composition/SCHEMA.md#expected)).

## Changing a fixture

Do not edit the JSON by hand. The deterministic generator [`scripts/generate-fixtures.mjs`](../scripts/generate-fixtures.mjs) writes the fixtures, and [`MANIFEST.sha256`](../MANIFEST.sha256) pins the bytes of each one. Change the generator, then run it from the repository root:

```bash
node scripts/generate-fixtures.mjs
```

It rewrites the fixtures and refreshes `MANIFEST.sha256`. CI reruns it and fails when a fixture it writes differs from the committed file.

The exception is the two contributed snapshots in [`composition/hippo-rfc9421/`](./composition/hippo-rfc9421/README.md): the generator does not write them, and pins them in `MANIFEST.sha256` as found.

## Further reading

- [Coverage](../docs/coverage.md): what each fixture set pins
- [Contributing](../docs/CONTRIBUTING.md): which fixtures belong here, and what a new one must meet
- [Contributor tools](../docs/contributor-tools.md): the generator, and the `conformance.json` profile derived from the fixtures
- [Reference verifiers](../docs/verifiers.md): how to run the fixtures and read the result
