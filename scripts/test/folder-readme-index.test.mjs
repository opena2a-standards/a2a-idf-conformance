// Regression test for the READMEs of schemas/ and fixtures/. schemas/README.md
// says what each schema describes and fixtures/README.md what each fixture
// family holds, and check-doc-links.mjs only checks that the links a file has
// resolve, so a schema or a family added later and left out of its README
// would pass it. This test lists the *.json files directly under schemas/ and
// the folders directly under fixtures/, and fails with the name of each one
// its README does not name. Another case runs the same comparison on temporary
// folders with a planted, unlisted entry, so a missing one is seen to be
// reported. The last holds docs/tooling-tests.md, which says what each test
// file covers, to an entry for this file.
//
// The paths are resolved from this file, so the working directory does not
// matter, and nothing is written outside the temporary directory.
//
// Usage:  node --test scripts/test/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { assertReadmeNames, assertReports } from "./folder-readme-names.mjs";

const THIS_FILE = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(THIS_FILE), "..", "..");

// What each README has to name, as filters on the entries of its folder.
const isSchema = (entry) => entry.isFile() && entry.name.endsWith(".json");
const isFamily = (entry) => entry.isDirectory();

test("schemas/README.md names every *.json file directly under schemas/", () => {
  assertReadmeNames(join(REPO, "schemas"), isSchema);
});

test("fixtures/README.md names every folder directly under fixtures/", () => {
  assertReadmeNames(join(REPO, "fixtures"), isFamily);
});

test("the comparison reports an unlisted entry planted in a temporary folder", (t) => {
  const scratch = mkdtempSync(join(tmpdir(), "folder-readme-index-"));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));

  const schemas = join(scratch, "schemas");
  mkdirSync(schemas);
  writeFileSync(
    join(schemas, "README.md"),
    [
      "| [`alpha-v1.json`](./alpha-v1.json) | linked |",
      "",
      "`schemas/beta-v1.json` is named from the root, and gamma-v1.json in a sentence.",
      "",
      "`https://example.org/schemas/planted-v1.json` and `not-planted-v1.json` are other files.",
      "",
      "```",
      "cat planted-v1.json",
      "```",
      "",
    ].join("\n"),
  );
  for (const name of ["alpha-v1.json", "beta-v1.json", "gamma-v1.json", "notes.txt"]) {
    writeFileSync(join(schemas, name), "{}\n");
  }
  assertReadmeNames(schemas, isSchema);
  writeFileSync(join(schemas, "planted-v1.json"), "{}\n");
  assertReports(
    schemas,
    isSchema,
    "schemas/README.md does not name: planted-v1.json. Add an entry for each.",
  );

  const fixtures = join(scratch, "fixtures");
  mkdirSync(fixtures);
  writeFileSync(
    join(fixtures, "README.md"),
    [
      "- `alpha/`: named with a slash",
      "- [Beta](./beta/README.md): linked by its README",
      "",
      "The word planted is not a folder, and `planted/one.json` is a file in one.",
      "",
    ].join("\n"),
  );
  for (const name of ["alpha", "beta"]) mkdirSync(join(fixtures, name));
  writeFileSync(join(fixtures, "loose.json"), "{}\n");
  assertReadmeNames(fixtures, isFamily);
  mkdirSync(join(fixtures, "planted"));
  assertReports(
    fixtures,
    isFamily,
    "fixtures/README.md does not name: planted/. Add an entry for each.",
  );
});

test("docs/tooling-tests.md has an entry for this test file", () => {
  const link = `](../scripts/test/${basename(THIS_FILE)})`;
  assert.ok(
    readFileSync(join(REPO, "docs", "tooling-tests.md"), "utf8").includes(link),
    `docs/tooling-tests.md has no link to scripts/test/${basename(THIS_FILE)}. Add an entry for it.`,
  );
});
