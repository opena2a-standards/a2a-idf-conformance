// Regression test for the READMEs of vectors/ and scripts/. vectors/README.md
// says what each vector file holds and scripts/README.md what each script does,
// and check-doc-links.mjs only checks that the links a file has resolve, so a
// vector or a script added later and left out of its README would pass it. This
// test lists the *.json files directly under vectors/ and the *.mjs and *.py
// files directly under scripts/, and fails with the name of each one its README
// does not name. Another case gives the same comparison a README text that
// leaves out one name, for each name in turn, so a missing one is seen to be
// reported. The last holds docs/tooling-tests.md, which says what each test
// file covers, to an entry for this file.
//
// The paths are resolved from this file, so the working directory does not
// matter, and nothing is written.
//
// Usage:  node --test scripts/test/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { assertReadmeNames, assertReports } from "./folder-readme-names.mjs";

const THIS_FILE = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(THIS_FILE), "..", "..");
const VECTORS = join(REPO, "vectors");
const SCRIPTS = join(REPO, "scripts");

// What each README has to name, as filters on the entries of its folder.
const isVector = (entry) => entry.isFile() && entry.name.endsWith(".json");
const isScript = (entry) => entry.isFile() && /\.(?:mjs|py)$/.test(entry.name);

test("vectors/README.md names every *.json file directly under vectors/", () => {
  assertReadmeNames(VECTORS, isVector);
});

test("scripts/README.md names every *.mjs and *.py file directly under scripts/", () => {
  assertReadmeNames(SCRIPTS, isScript);
});

test("the comparison reports the one name a README text leaves out", () => {
  const listing = (names) => names.map((name) => `- [\`${name}\`](./${name}): listed\n`).join("");
  for (const [dir, wanted] of [[VECTORS, isVector], [SCRIPTS, isScript]]) {
    const names = readdirSync(dir, { withFileTypes: true })
      .filter(wanted)
      .map((entry) => entry.name);
    assertReadmeNames(dir, wanted, listing(names));
    for (const left of names) {
      assertReports(
        dir,
        wanted,
        `${basename(dir)}/README.md does not name: ${left}. Add an entry for each.`,
        listing(names.filter((name) => name !== left)),
      );
    }
  }
});

test("docs/tooling-tests.md has an entry for this test file", () => {
  const link = `](../scripts/test/${basename(THIS_FILE)})`;
  assert.ok(
    readFileSync(join(REPO, "docs", "tooling-tests.md"), "utf8").includes(link),
    `docs/tooling-tests.md has no link to scripts/test/${basename(THIS_FILE)}. Add an entry for it.`,
  );
});
