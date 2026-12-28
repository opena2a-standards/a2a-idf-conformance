#!/usr/bin/env python3
"""A chain-state snapshot fits the committed shape, or it is refused.

The shape is the committed schema, schemas/chain-snapshot-v1.json, and the
rules its keywords cannot state, which docs/chain-state-snapshots.md gives in
words. Every test here reads that schema, or that page, from its path in the
checkout: nothing is skipped and nothing stands in for a file that is missing,
so the tests fail without either file.

What is checked:
  - every snapshot under fixtures/ (a *.json file in a `snapshots/` directory,
    or one that declares the snapshot schema's `$id` as its `$schema`);
  - the two examples in scripts/parity/chain-snapshot-examples/: valid.json
    must fit, invalid.json must be refused. They keep the check running while
    no snapshot is committed under fixtures/;
  - copies of the valid example with one part removed or altered, each of
    which must be refused for that part;
  - the page: it names every member the schema defines and the pinned revision
    of ERC-8004, and README.md and docs/coverage.md link to it;
  - what the page says both reference verifiers do with a snapshot file today.

No test makes a request to a chain node or to any other service.

Usage:  python3 -m unittest discover -s scripts/parity -p 'test_*.py'
Needs `node` on PATH and the `cryptography` package (for the last item).
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES = REPO_ROOT / "fixtures"
SCHEMA_PATH = REPO_ROOT / "schemas" / "chain-snapshot-v1.json"
PAGE_PATH = REPO_ROOT / "docs" / "chain-state-snapshots.md"
EXAMPLES = Path(__file__).resolve().parent / "chain-snapshot-examples"
VALID_EXAMPLE = EXAMPLES / "valid.json"
INVALID_EXAMPLE = EXAMPLES / "invalid.json"

# The keywords this file evaluates: the ones the fixture schemas use, which
# test_fixture_schema.py holds every file in schemas/ to.
EVALUATED_KEYWORDS = {"type", "const", "enum", "required", "properties", "allOf", "if", "then"}
ANNOTATION_KEYWORDS = {"$schema", "$id", "title", "description", "default"}

CAIP2 = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# The largest integer that every JSON reader in this suite reads exactly.
MAX_BLOCK_NUMBER = 2**53 - 1


def load_schema() -> dict:
    """The committed schema, read from its path. A missing file raises."""
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def load_page() -> str:
    """The committed page, read from its path. A missing file raises."""
    return PAGE_PATH.read_text(encoding="utf-8")


def json_type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "integer" if value.is_integer() else "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def same_json(a: object, b: object) -> bool:
    # True and 1 are equal in Python and are not the same JSON value.
    return json_type(a) == json_type(b) and a == b


def schema_problems(schema: dict, value: object, where: str = "") -> list[str]:
    """What `value` breaks in `schema`, one line per defect."""
    unknown = set(schema) - EVALUATED_KEYWORDS - ANNOTATION_KEYWORDS
    if unknown:
        raise AssertionError(
            f"{SCHEMA_PATH.name} uses keywords this test does not evaluate at "
            f"{where or 'the top level'}: {sorted(unknown)}"
        )
    label = where or "the snapshot"
    problems: list[str] = []
    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        got = json_type(value)
        if got not in allowed and not (got == "integer" and "number" in allowed):
            return [f"{label} must be of type {' or '.join(allowed)}, got {got}"]
    if "const" in schema and not same_json(value, schema["const"]):
        problems.append(f"{label} must be {json.dumps(schema['const'])}")
    if "enum" in schema and not any(same_json(value, item) for item in schema["enum"]):
        problems.append(f"{label} must be one of {json.dumps(schema['enum'])}")
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                problems.append(f"missing required field {where + '.' if where else ''}{name}")
        for name, sub in schema.get("properties", {}).items():
            if name in value:
                problems += schema_problems(sub, value[name], f"{where}.{name}" if where else name)
    for sub in schema.get("allOf", []):
        problems += schema_problems(sub, value, where)
    if "if" in schema and "then" in schema and not schema_problems(schema["if"], value, where):
        problems += schema_problems(schema["then"], value, where)
    return problems


def quantity(number: int) -> str:
    """A block number as a JSON-RPC quantity: 0x, hexadecimal, no leading zero."""
    return hex(number)


def values_at_any_depth(node: object):
    if isinstance(node, dict):
        for sub in node.values():
            yield from values_at_any_depth(sub)
    elif isinstance(node, list):
        for sub in node:
            yield from values_at_any_depth(sub)
    else:
        yield node


def rule_problems(snapshot: dict) -> list[str]:
    """The rules of the page that the schema's keywords cannot state.

    Called only for a snapshot that fits the schema, so every member read
    here is present and of the type the schema gives it.
    """
    problems: list[str] = []
    if not CAIP2.fullmatch(snapshot["chain"]):
        problems.append(f"chain is not a CAIP-2 identifier: {json.dumps(snapshot['chain'])}")
    number = snapshot["blockNumber"]
    if isinstance(number, float):
        number = int(number)
    if not 0 <= number <= MAX_BLOCK_NUMBER:
        problems.append(f"blockNumber must be between 0 and {MAX_BLOCK_NUMBER}, got {number}")
    elif not any(
        isinstance(v, str) and v == quantity(number)
        for v in values_at_any_depth(snapshot["request"]["params"])
    ):
        problems.append(
            f"request.params does not name block {number} as the quantity {quantity(number)}"
        )
    response = snapshot["response"]
    stated = response["digest"]["value"]
    computed = hashlib.sha256(response["body"].encode("utf-8")).hexdigest()
    if not SHA256_HEX.fullmatch(stated):
        problems.append("response.digest.value is not 64 lowercase hexadecimal digits")
    elif stated != computed:
        problems.append(
            f"response.digest.value does not match response.body: the digest says {stated}, "
            f"the SHA-256 of the body is {computed}"
        )
    return problems


def snapshot_problems(snapshot: object, schema: dict) -> list[str]:
    """Why a parsed snapshot is refused; an empty list when it fits."""
    problems = schema_problems(schema, snapshot)
    if problems:
        return problems
    return rule_problems(snapshot)


def file_problems(path: Path) -> list[str]:
    """Why the snapshot file at `path` is refused, read against the committed schema."""
    schema = load_schema()
    try:
        snapshot = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        return [f"cannot be read as JSON: {err}"]
    return snapshot_problems(snapshot, schema)


def shown(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def refusal(path: Path, problems: list[str]) -> str:
    return f"{shown(path)} does not fit the chain-state snapshot shape: " + "; ".join(problems)


def fitting_example(case: unittest.TestCase) -> dict:
    """The valid example, the base of every altered copy. Fails `case`, by name, when it does not fit."""
    problems = file_problems(VALID_EXAMPLE)
    if problems:
        case.fail(refusal(VALID_EXAMPLE, problems))
    return json.loads(VALID_EXAMPLE.read_text(encoding="utf-8"))


def snapshots_under(root: Path) -> list[Path]:
    """Every snapshot under `root`: by its directory, or by the `$schema` it declares."""
    schema_id = load_schema()["$id"]
    found = []
    for path in sorted(root.rglob("*.json")):
        if "snapshots" in path.relative_to(root).parts[:-1]:
            found.append(path)
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(document, dict) and document.get("$schema") == schema_id:
            found.append(path)
    return found


def required_paths(schema: dict, where: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    """The path of every member the schema requires, at any depth."""
    paths = [where + (name,) for name in schema.get("required", [])]
    for name, sub in schema.get("properties", {}).items():
        paths += required_paths(sub, where + (name,))
    return paths


def member_names(schema: dict) -> set[str]:
    names = set()
    for name, sub in schema.get("properties", {}).items():
        names.add(name)
        names |= member_names(sub)
    return names


def without(document: dict, path: tuple[str, ...]) -> dict:
    changed = copy.deepcopy(document)
    node = changed
    for name in path[:-1]:
        node = node[name]
    del node[path[-1]]
    return changed


def with_value(document: dict, path: tuple[str, ...], value: object) -> dict:
    changed = copy.deepcopy(document)
    node = changed
    for name in path[:-1]:
        node = node[name]
    node[path[-1]] = value
    return changed


class CommittedSchema(unittest.TestCase):
    """schemas/chain-snapshot-v1.json is there and holds the shape."""

    def test_schema_file_is_committed_beside_the_fixture_schemas(self) -> None:
        self.assertTrue(SCHEMA_PATH.is_file(), f"{shown(SCHEMA_PATH)} is missing")
        schema = load_schema()
        self.assertEqual(schema["$id"], "https://a2a-idf.opena2a.org/schemas/chain-snapshot-v1.json")
        self.assertEqual(schema["properties"]["$schema"], {"const": schema["$id"]})
        siblings = {p.name for p in SCHEMA_PATH.parent.glob("*.json")}
        self.assertLessEqual({"fixture-composition-v1.json", "fixture-level-v1.json"}, siblings)

    def test_schema_requires_chain_block_request_body_and_digest(self) -> None:
        required = set(required_paths(load_schema()))
        for path in [
            ("chain",),
            ("blockNumber",),
            ("request",),
            ("request", "method"),
            ("request", "params"),
            ("response",),
            ("response", "body"),
            ("response", "digest"),
            ("response", "digest", "alg"),
            ("response", "digest", "value"),
        ]:
            with self.subTest(member=".".join(path)):
                self.assertIn(path, required, f"{shown(SCHEMA_PATH)} does not require it")

    def test_schema_gives_one_block_number_and_one_string_body(self) -> None:
        properties = load_schema()["properties"]
        self.assertEqual(properties["blockNumber"]["type"], "integer")
        self.assertEqual(properties["chain"]["type"], "string")
        self.assertEqual(properties["response"]["properties"]["body"]["type"], "string")
        self.assertEqual(properties["response"]["properties"]["digest"]["properties"]["alg"], {"const": "sha-256"})


class Examples(unittest.TestCase):
    """The two examples, read against the committed schema."""

    def test_valid_example_fits(self) -> None:
        fitting_example(self)

    def test_invalid_example_is_refused(self) -> None:
        problems = file_problems(INVALID_EXAMPLE)
        self.assertIn(
            "missing required field blockNumber",
            problems,
            f"{shown(INVALID_EXAMPLE)} was not refused for its missing blockNumber: {problems}",
        )

    def test_invalid_example_differs_from_the_valid_one_only_in_the_block(self) -> None:
        # So the refusal above can only come from the block, not from another defect.
        valid = fitting_example(self)
        invalid = json.loads(INVALID_EXAMPLE.read_text(encoding="utf-8"))
        number = valid["blockNumber"]
        invalid["blockNumber"] = number
        invalid["request"]["params"] = [
            quantity(number) if p == "latest" else p for p in invalid["request"]["params"]
        ]
        for key in ("name", "description"):
            invalid[key] = valid[key]
        self.assertEqual(invalid, valid)


class Refusals(unittest.TestCase):
    """Copies of the valid example with one part removed or altered."""

    def setUp(self) -> None:
        self.schema = load_schema()
        self.valid = fitting_example(self)

    def test_each_required_member_removed_is_refused(self) -> None:
        paths = required_paths(self.schema)
        self.assertGreaterEqual(len(paths), 10, "the committed schema requires fewer members than the shape has")
        for path in paths:
            with self.subTest(removed=".".join(path)):
                problems = snapshot_problems(without(self.valid, path), self.schema)
                self.assertIn(f"missing required field {'.'.join(path)}", problems)

    def test_wrong_type_or_value_is_refused(self) -> None:
        cases = [
            (("$schema",), "https://a2a-idf.opena2a.org/schemas/fixture-level-v1.json", "$schema must be"),
            (("chain",), 1, "chain must be of type string"),
            (("blockNumber",), "12", "blockNumber must be of type integer"),
            (("blockNumber",), "latest", "blockNumber must be of type integer"),
            (("blockNumber",), 12.5, "blockNumber must be of type integer"),
            (("blockNumber",), True, "blockNumber must be of type integer"),
            (("request",), "eth_getStorageAt", "request must be of type object"),
            (("request", "jsonrpc"), "1.0", 'request.jsonrpc must be "2.0"'),
            (("request", "method"), None, "request.method must be of type string"),
            (("request", "params"), {}, "request.params must be of type array"),
            (("response",), self.valid["response"]["body"], "response must be of type object"),
            (("response", "body"), json.loads(self.valid["response"]["body"]), "response.body must be of type string"),
            (("response", "digest"), self.valid["response"]["digest"]["value"], "response.digest must be of type object"),
            (("response", "digest", "alg"), "sha-512", 'response.digest.alg must be "sha-256"'),
            (("response", "digest", "value"), 0, "response.digest.value must be of type string"),
        ]
        for path, value, reason in cases:
            with self.subTest(member=".".join(path), value=value):
                problems = snapshot_problems(with_value(self.valid, path, value), self.schema)
                self.assertTrue(any(reason in p for p in problems), problems)

    def test_snapshot_that_is_not_an_object_is_refused(self) -> None:
        for value in ([], [self.valid], "snapshot", None, 12):
            with self.subTest(value=value):
                self.assertNotEqual(snapshot_problems(value, self.schema), [])

    def test_rules_beyond_the_schema_keywords(self) -> None:
        digest = self.valid["response"]["digest"]["value"]
        cases = [
            (("chain",), "mainnet", "chain is not a CAIP-2 identifier"),
            (("chain",), "EIP155:1", "chain is not a CAIP-2 identifier"),
            (("chain",), "eip155:", "chain is not a CAIP-2 identifier"),
            (("blockNumber",), -1, "blockNumber must be between 0 and"),
            (("blockNumber",), 2**53, "blockNumber must be between 0 and"),
            (("blockNumber",), 13, "request.params does not name block 13 as the quantity 0xd"),
            (("request", "params"), self.valid["request"]["params"][:-1] + ["latest"], "request.params does not name block 12"),
            (("request", "params"), self.valid["request"]["params"][:-1] + ["0x0c"], "request.params does not name block 12"),
            (("request", "params"), self.valid["request"]["params"][:-1] + [12], "request.params does not name block 12"),
            (("response", "digest", "value"), digest.upper(), "is not 64 lowercase hexadecimal digits"),
            (("response", "digest", "value"), digest[:-1], "is not 64 lowercase hexadecimal digits"),
            (("response", "digest", "value"), "sha-256:" + digest, "is not 64 lowercase hexadecimal digits"),
        ]
        for path, value, reason in cases:
            with self.subTest(member=".".join(path), value=value):
                problems = snapshot_problems(with_value(self.valid, path, value), self.schema)
                self.assertTrue(any(reason in p for p in problems), problems)

    def test_block_number_inside_an_object_param_is_read(self) -> None:
        # EIP-1898 gives the block as an object; the quantity is still among the values.
        params = self.valid["request"]["params"][:-1] + [{"blockNumber": "0xc"}]
        changed = with_value(self.valid, ("request", "params"), params)
        self.assertEqual(snapshot_problems(changed, self.schema), [])

    def test_body_that_differs_by_one_byte_is_refused(self) -> None:
        body = self.valid["response"]["body"]
        for label, changed_body in [
            ("one digit changed", body.replace("2a", "2b")),
            ("a space added", body.replace(",", ", ", 1)),
            ("a line feed appended", body + "\n"),
            ("emptied", ""),
        ]:
            self.assertNotEqual(changed_body, body)
            with self.subTest(body=label):
                problems = snapshot_problems(with_value(self.valid, ("response", "body"), changed_body), self.schema)
                self.assertTrue(
                    any("response.digest.value does not match response.body" in p for p in problems),
                    problems,
                )

    def test_file_with_a_changed_body_is_refused_by_name(self) -> None:
        changed = with_value(self.valid, ("response", "body"), self.valid["response"]["body"].replace("2a", "2b"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixtures" / "family" / "snapshots" / "changed-body.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(changed, indent=2) + "\n", encoding="utf-8")
            problems = file_problems(path)
            self.assertNotEqual(problems, [])
            self.assertIn("changed-body.json", refusal(path, problems))
            self.assertIn("does not match response.body", refusal(path, problems))

    def test_file_that_is_not_json_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "not-json.json"
            path.write_text("{", encoding="utf-8")
            self.assertTrue(file_problems(path)[0].startswith("cannot be read as JSON"))


class SnapshotsUnderFixtures(unittest.TestCase):
    """Every snapshot committed under fixtures/ fits the shape."""

    def test_every_snapshot_under_fixtures_fits(self) -> None:
        for path in snapshots_under(FIXTURES):
            with self.subTest(snapshot=shown(path)):
                problems = file_problems(path)
                if problems:
                    self.fail(refusal(path, problems))

    def test_snapshots_are_found_by_directory_and_by_declared_schema(self) -> None:
        valid = fitting_example(self)
        invalid = json.loads(INVALID_EXAMPLE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fixtures"
            by_schema = root / "family" / "set" / "state.json"
            by_directory = root / "family" / "set" / "snapshots" / "state.json"
            # In a snapshots/ directory, a file is a snapshot whatever it declares.
            undeclared = root / "family" / "set" / "snapshots" / "undeclared.json"
            fixture = root / "family" / "set" / "fixture.json"
            by_directory.parent.mkdir(parents=True)
            by_schema.write_text(json.dumps(valid), encoding="utf-8")
            by_directory.write_text(json.dumps(invalid), encoding="utf-8")
            undeclared.write_text(json.dumps(without(valid, ("$schema",))), encoding="utf-8")
            fixture.write_text(json.dumps({"$schema": "https://a2a-idf.opena2a.org/schemas/fixture-level-v1.json"}), encoding="utf-8")
            found = snapshots_under(root)
            self.assertEqual(sorted(found), sorted([by_schema, by_directory, undeclared]))
            self.assertEqual(file_problems(by_schema), [])
            self.assertIn("missing required field blockNumber", file_problems(by_directory))
            self.assertIn("missing required field $schema", file_problems(undeclared))


class Page(unittest.TestCase):
    """docs/chain-state-snapshots.md states the shape, and the entry pages link to it."""

    def test_page_is_committed_and_links_the_schema(self) -> None:
        self.assertTrue(PAGE_PATH.is_file(), f"{shown(PAGE_PATH)} is missing")
        self.assertTrue(
            "](../schemas/chain-snapshot-v1.json)" in load_page(),
            f"{shown(PAGE_PATH)} does not link to the schema",
        )

    def test_page_names_every_member_the_schema_defines(self) -> None:
        page = load_page()
        names = member_names(load_schema())
        self.assertLessEqual({"chain", "blockNumber", "request", "response", "body", "digest"}, names)
        for name in sorted(names):
            with self.subTest(member=name):
                named = re.search(r"`(?:[A-Za-z$]+\.)*" + re.escape(name) + r"`", page)
                self.assertIsNotNone(named, f"{shown(PAGE_PATH)} does not name the member {name}")

    def test_page_names_one_pinned_revision_of_the_draft(self) -> None:
        revisions = set(
            re.findall(r"https://github\.com/ethereum/ERCs/blob/([0-9a-f]{40})/ERCS/erc-8004\.md", load_page())
        )
        self.assertEqual(len(revisions), 1, f"expected one pinned revision, found {sorted(revisions)}")

    def test_page_names_the_test_and_the_examples(self) -> None:
        page = load_page()
        for target in (
            "](../scripts/parity/test_chain_snapshot.py)",
            "](../scripts/parity/chain-snapshot-examples/valid.json)",
            "](../scripts/parity/chain-snapshot-examples/invalid.json)",
        ):
            with self.subTest(target=target):
                self.assertTrue(target in page, f"{shown(PAGE_PATH)} has no link {target}")

    def test_readme_and_coverage_link_to_the_page(self) -> None:
        for rel, target in [
            ("README.md", "](./docs/chain-state-snapshots.md)"),
            ("docs/coverage.md", "](./chain-state-snapshots.md)"),
        ]:
            with self.subTest(file=rel):
                text = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertTrue(target in text, f"{rel} has no link {target}")


class ReferenceVerifiers(unittest.TestCase):
    """The page says both verifiers read a snapshot file as a fixture and fail it."""

    def test_both_verifiers_fail_a_snapshot_file_at_stage_schema(self) -> None:
        fitting_example(self)
        self.assertIsNotNone(
            re.search(r"fails both reference verifiers at stage `schema`", load_page()),
            f"{shown(PAGE_PATH)} does not say what both verifiers do with a snapshot file",
        )
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "snapshots" / "valid.json"
            target.parent.mkdir()
            target.write_bytes(VALID_EXAMPLE.read_bytes())
            for name, command in [
                ("verify.mjs", ["node", str(REPO_ROOT / "scripts" / "verify.mjs"), tmp]),
                ("verify.py", [sys.executable, str(REPO_ROOT / "scripts" / "verify.py"), tmp]),
            ]:
                with self.subTest(verifier=name):
                    run = subprocess.run(command, capture_output=True, text=True, timeout=120)
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    self.assertRegex(run.stdout, r"(?m)^FAIL\s+.*valid\.json\n\s+stage:\s+schema$")


if __name__ == "__main__":
    unittest.main()
