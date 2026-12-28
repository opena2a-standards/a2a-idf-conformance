# Schemas

JSON Schemas (draft 2020-12) for the JSON files this suite reads. A file names its schema by URL: its `$schema` member equals the schema's `$id`.

| Schema | Describes | Files live in | Checked by |
|---|---|---|---|
| [`fixture-composition-v1.json`](./fixture-composition-v1.json) | Composition fixtures | [`fixtures/composition/`](../fixtures/composition/), one directory per set | Both reference verifiers |
| [`fixture-level-v1.json`](./fixture-level-v1.json) | Verification-level fixtures | [`fixtures/levels/`](../fixtures/levels/) | Both reference verifiers |
| [`chain-snapshot-v1.json`](./chain-snapshot-v1.json) | Chain-state snapshots | None committed under `fixtures/`; two examples in [`scripts/parity/chain-snapshot-examples/`](../scripts/parity/chain-snapshot-examples/) | One Python test; not the verifiers |

None of the three schemas forbids a member it does not define, so an extra or misspelled optional member is not a schema failure.

## Checking a fixture

[`scripts/verify.mjs`](../scripts/verify.mjs) and [`scripts/verify.py`](../scripts/verify.py) check each fixture against its schema before anything else. Run either from the repository root, on a directory or on one file ([install](../docs/install.md)):

```bash
node scripts/verify.mjs fixtures
python3 scripts/verify.py fixtures
```

A fixture that does not fit is reported as `FAIL` with `stage:  schema` and the first violation found ([stage `schema`](../docs/verifiers.md#stage-schema)). A `FAIL` at any other stage means the fixture fits its schema and missed a later check.

The verifiers choose the schema by the fixture's `$schema`, not by its folder. A fixture with any other `$schema`, or none, is read as a level fixture when it has an `agentCard` and as a composition fixture otherwise, and then fails at stage `schema`.

CI runs both commands. [`test_fixture_schema.py`](../scripts/parity/test_fixture_schema.py) tests that both verifiers enforce the two fixture schemas ([tooling tests](../docs/tooling-tests.md)). The generator, [`scripts/generate-fixtures.mjs`](../scripts/generate-fixtures.mjs), writes the `$schema` URL into each fixture but does not check its output against a schema: run the verifiers after it.

## `fixture-composition-v1.json`

Required members:

- Top level: `$schema`, `name`, `description`, `spec`, `input`, `signatureParams`, `keyidResolution`, `expected`.
- `input`: `method`, `path`, `body`.
- `signatureParams`: `components`, `keyid`, `created`, `nonce`.
- `keyidResolution`: `shape`, and with it `publicKeyPem` when `shape` is `compact` or `document` when it is `did-json`.
- `expected`: `contentDigest`, `signatureBase`, `signatureInput`, `signature`, `signatureBase64`, and `rejectCategory` when `verifyResult` is `REJECT`.

`crossSuiteEquivalence` and `envelope` are optional. An `envelope` requires `type` and `keyidResolutions`, and then:

- for `aps-delegation-chain-v1`: `depth`, `maxDepth`, `links`;
- for `aps-bilateral-receipt-v1`: `request` with `initiatorKeyid`, and `response` with `responderKeyid`, `respondedAt`, `status`, `receiptPayloadJcs`, `responderSignatureBase64`.

The schema types `links` as an array and `receiptPayloadJcs` as an object, and does not describe what is inside them. What each member means is in the [composition fixture schema page](../fixtures/composition/SCHEMA.md).

## `fixture-level-v1.json`

Required members: `$schema`, `name`, `description`, `spec`, `level` (0, 1 or 2), `agentCard`, `expected`. `expected.rejectCategory` is required when `expected.verifyResult` is `REJECT`.

`evidence` is optional, and the schema does not constrain the contents of `agentCard` or `evidence`. The verifiers judge those after the schema stage ([fixture shape](../fixtures/levels/README.md#fixture-shape)).

## `chain-snapshot-v1.json`

Required members:

- Top level: `$schema`, `name`, `description`, `chain`, `blockNumber`, `request`, `response`.
- `request`: `jsonrpc`, `method`, `params`.
- `response`: `body`, and `digest` with `alg` and `value`.

Neither verifier reads this schema, and both fail a snapshot file as a fixture that does not fit. [`test_chain_snapshot.py`](../scripts/parity/test_chain_snapshot.py) checks the two examples, and any snapshot under `fixtures/`, against the schema and against four rules the schema cannot state. Run it from the repository root:

```bash
python3 -m unittest discover -s scripts/parity -p 'test_chain_snapshot.py'
```

It takes no file argument, so no command here checks a snapshot kept elsewhere. The members, the four rules and where a snapshot will go are in [Chain-state snapshots](../docs/chain-state-snapshots.md).

## Files with no schema here

The keypair files in [`vectors/`](../vectors/README.md) declare `https://a2a-idf.opena2a.org/schemas/keypair-vector-v1.json`, and [`conformance.json`](../conformance.json) declares `https://specs.opena2a.org/schemas/conformance-profile-v1.json`. Neither schema is in this folder, and nothing in this repository validates those files against one.
