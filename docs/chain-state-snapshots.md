# Chain-state snapshots

A chain-state snapshot is one read of state from a chain, committed as a file: the chain, one fixed block number, the request that was made, the response body as it was received, and a digest of that body. A fixture that depends on state read from outside this repository takes that state from a snapshot and never from a request made while the suite runs.

Any fixture family that depends on chain state uses this one shape. The first that would is the proposed [`erc-8004-bridge/`](../fixtures/composition/README.md#erc-8004-bridge-proposed-blocked-on-upstream) set.

Status: the shape is written down and tested. No snapshot is committed under `fixtures/`, no fixture depends on one, and no bridge fixture exists.

## Why a snapshot

The fixture generator is deterministic: CI reruns it and fails when a fixture it writes differs from the committed file ([Coverage](./coverage.md#status)). The answer of a chain node to a request for the latest block changes from block to block, so a fixture built from such a read cannot be reproduced byte for byte. A request that names one block, together with the body that came back, can be committed, digested and compared.

## The shape

The schema is [`schemas/chain-snapshot-v1.json`](../schemas/chain-snapshot-v1.json). A snapshot is one JSON object with these members, all required unless marked optional:

| Member | What it holds |
|---|---|
| `$schema` | `https://a2a-idf.opena2a.org/schemas/chain-snapshot-v1.json`, the schema's `$id`. |
| `name` | A short name for the snapshot. |
| `description` | What state the snapshot holds and what it is for. |
| `chain` | The chain the state was read from, as a [CAIP-2](https://chainagnostic.org/CAIPs/caip-2) identifier: a namespace, a colon and a reference, such as `eip155:1`. |
| `blockNumber` | The one block the state was read at, as a decimal integer from 0 to 9007199254740991. Not a tag such as `latest`. |
| `request` | The JSON-RPC 2.0 request object as it was sent. |
| `request.jsonrpc` | `"2.0"`. |
| `request.id` | Optional. The request's `id`, when one was sent. |
| `request.method` | The JSON-RPC method, a string. |
| `request.params` | The parameters, an array. The block number, written as a JSON-RPC quantity (`0x` and hexadecimal digits with no leading zero, `0xc` for block 12), is among its values at any depth: as an element, or as a member of an object parameter. |
| `response` | What came back. |
| `response.body` | The response body exactly as it was received, as one string. It is not reformatted and its keys are not reordered. |
| `response.digest` | The digest of the body. |
| `response.digest.alg` | `"sha-256"`. |
| `response.digest.value` | SHA-256 over the UTF-8 bytes of `response.body`, as 64 lowercase hexadecimal digits. |

Like the two fixture schemas, the schema states the required members, their types and their fixed values, with the keywords `type`, `const`, `enum`, `required`, `properties`, `allOf` and `if`/`then` only. Four rules in the table are outside what those keywords can state, and the test checks them after the schema:

1. `chain` has the CAIP-2 form.
2. `blockNumber` is within the range given.
3. `request.params` names that block as a quantity. A request for `latest`, or for another block, is refused.
4. `response.digest.value` has the form given and equals the SHA-256 of `response.body`.

The body is committed as a string, and not as parsed JSON, so that the digest covers the bytes that were received and a reader can recompute it without choosing a serialization.

## The revision of ERC-8004 a snapshot is pinned to

A snapshot for the `erc-8004-bridge/` set is read and interpreted against one revision of [ERC-8004](https://eips.ethereum.org/EIPS/eip-8004): the text of `ERCS/erc-8004.md` in `ethereum/ERCs` at commit [`503591a6e80e6e1affdd6403341e25269141f046`](https://github.com/ethereum/ERCs/blob/503591a6e80e6e1affdd6403341e25269141f046/ERCS/erc-8004.md), committed on 2026-01-25.

Read on 2026-12-28: that commit is the most recent change to the file on `master`, the file on `master` has the same bytes as the file at that commit, and its frontmatter says `status: Draft`.

Why a pinned revision: a Draft can change, and "ERC-8004" without a revision names whatever the text says on the day it is read. Which contract function a request calls, and how the response body is decoded, mean something only against one text. Pinning a revision fixes that text, so the shape and later the fixtures can be written without waiting for the draft to leave `Draft`. The cost is accepted: when the pin moves to a later revision, each snapshot and each fixture that depends on one is read again against the new text and replaced where it differs.

A scheduled check ([`scripts/check-erc8004-status.mjs`](../scripts/check-erc8004-status.mjs)) reads the `status` field of the draft on `master` each month. A change of that field is the occasion to look at the pin again.

A fixture family that depends on another outside document states the revision it pins in the same way: a commit or another identifier that does not move, the date it was read, and where.

## What a contributor sends

Fixtures for the bridge set are not being collected yet. When they are, a snapshot arrives as one file per read, with:

1. The chain, as a CAIP-2 identifier.
2. One block number. The read is made at that block, and the request names it.
3. The JSON-RPC request object, as sent.
4. The response body, byte for byte as the node returned it, as one string.
5. The SHA-256 of that body in lowercase hexadecimal.
6. In `description`, what the state is: which contract and which entry the request reads.

The file must pass the test below. No test repeats the request, so the test does not show that the body is what a node returns at that block: that is for a reviewer to check before a snapshot is accepted.

A snapshot holds no credential. A node URL that carries an API key is not part of the request object and is not committed.

## Where a snapshot goes

In a `snapshots/` directory inside the directory of the fixture set that uses it: `fixtures/<family>/<set>/snapshots/<name>.json`.

No snapshot can be committed there yet. Both reference verifiers read every `*.json` file under `fixtures/` as a fixture, so a snapshot file placed under `fixtures/` today fails both reference verifiers at stage `schema` (`missing required field spec`). The change that adds the first fixture set with a snapshot also has to teach the tools that walk `fixtures/` to tell a snapshot from a fixture.

## The test

[`scripts/parity/test_chain_snapshot.py`](../scripts/parity/test_chain_snapshot.py) reads the committed schema and this page from their paths and checks every snapshot under `fixtures/`: each `*.json` file in a `snapshots/` directory, and each file that declares the schema's `$id` as its `$schema`. It fails, and names the file, when a snapshot does not fit the schema, breaks one of the four rules, or carries a digest that does not match its body.

While no snapshot is committed, the test runs on two examples kept beside it: [`valid.json`](../scripts/parity/chain-snapshot-examples/valid.json), which must fit, and [`invalid.json`](../scripts/parity/chain-snapshot-examples/invalid.json), which has no `blockNumber` and asks for `latest`, and must be refused. Both were written by hand. Their response body was not read from any chain node.

The test makes no request to a chain node or to any other service. Run it from the repository root:

```bash
python3 -m unittest discover -s scripts/parity -p 'test_chain_snapshot.py'
```

It runs with the other [tooling tests](./tooling-tests.md) in CI.
