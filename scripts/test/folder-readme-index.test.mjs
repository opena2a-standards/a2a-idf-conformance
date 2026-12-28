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
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const THIS_FILE = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(THIS_FILE), "..", "..");

// What each README has to name, as filters on the entries of its folder.
const isSchema = (entry) => entry.isFile() && entry.name.endsWith(".json");
const isFamily = (entry) => entry.isDirectory();

// Whether `text`, the README of a folder called `folder`, names `entry`. A file
// is named by its file name; a directory by its name with a "/" after it, since
// "levels" and "composition" are also plain words, or by the path of its own
// README.md. Either may start with "./" or with the name of the folder. A
// longer name or path that contains the entry does not name it: not a URL that
// ends in the same file name, nor a file inside the directory. Nor does a
// mention in a fenced block.
function names(text, folder, entry) {
  const escape = (string) => string.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const prose = text.replace(/^(`{3,}|~{3,})[^\n]*\n[\s\S]*?^\1[^\n]*$/gm, "");
  const name = escape(entry.name) + (entry.isDirectory() ? "/(?:README\\.md)?" : "");
  return new RegExp(`(?<![\\w./-])(?:\\./|${escape(folder)}/)?${name}(?![\\w/-]|\\.\\w)`).test(prose);
}

// Checks the entries directly under `dir` that `wanted` selects. Throws
// when there is none, or when the README.md of `dir` leaves one out; the
// message then gives each missing name and the README it is missing from.
function assertReadmeNames(dir, wanted) {
  const folder = basename(dir);
  const text = readFileSync(join(dir, "README.md"), "utf8");
  const entries = readdirSync(dir, { withFileTypes: true }).filter(wanted);
  assert.ok(entries.length > 0, `${folder}/ holds no entry for its README.md to name`);
  const missing = entries
    .filter((entry) => !names(text, folder, entry))
    .map((entry) => (entry.isDirectory() ? `${entry.name}/` : entry.name))
    .sort();
  assert.ok(
    missing.length === 0,
    `${folder}/README.md does not name: ${missing.join(", ")}. Add an entry for each.`,
  );
}

// Asserts that assertReadmeNames fails on `dir` with exactly this message.
function assertReports(dir, wanted, message) {
  assert.throws(() => assertReadmeNames(dir, wanted), { name: "AssertionError", message });
}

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
