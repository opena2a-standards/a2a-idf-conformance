// Regression test for the index of docs/. docs/README.md says what each page
// of that folder covers and who it is for, and check-doc-links.mjs only checks
// that the links a file has resolve, so a page added to docs/ and left out of
// the index would pass it. This test lists the *.md files directly under
// docs/, other than README.md, and fails with the name of each one the index
// does not link to. A second case runs the same comparison on a made-up page
// list and index text, so a missing page is seen to be reported. A third
// holds docs/tooling-tests.md, which says what each test file covers, to an
// entry for this file.
//
// The paths are resolved from this file, so the working directory does not
// matter, and nothing is written.
//
// Usage:  node --test scripts/test/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const THIS_FILE = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(THIS_FILE), "..", "..");
const DOCS = join(REPO, "docs");

// The entries of `pages` that `indexText` has no Markdown link to. A page is
// a path relative to the folder of the index, such as "coverage.md". A link
// counts whether or not it starts with "./" or ends in a "#fragment"; a link
// to a file of the same name in another folder does not, nor does a name that
// is only mentioned, in running text, in a code span or in a fenced block.
function missingFromIndex(pages, indexText) {
  const prose = indexText
    .replace(/^(`{3,}|~{3,})[^\n]*\n[\s\S]*?^\1[^\n]*$/gm, "")
    .replace(/`[^`\n]*`/g, "");
  const linked = new Set();
  for (const [, bracketed, bare] of prose.matchAll(/\]\(\s*(?:<([^>\n]*)>|([^\s)]*))/g)) {
    const path = (bracketed ?? bare).replace(/[#?].*$/, "");
    if (path === "" || /^[a-z][a-z0-9+.-]*:/i.test(path)) continue;
    let decoded = path;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      // Not percent-encoding: compare the path as written.
    }
    linked.add(posix.normalize(decoded));
  }
  return pages.filter((page) => !linked.has(posix.normalize(page)));
}

// Throws unless `indexText`, the text of the file `indexName`, links to every
// entry of `pages`. The message names each page it has no link to.
function assertIndexed(pages, indexText, indexName) {
  const missing = missingFromIndex(pages, indexText);
  assert.deepEqual(
    missing,
    [],
    `${indexName} has no link to: ${missing.join(", ")}. Add an entry for each.`,
  );
}

test("docs/README.md links to every page directly under docs/", () => {
  const pages = readdirSync(DOCS, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".md") && entry.name !== "README.md")
    .map((entry) => entry.name)
    .sort();
  assert.ok(pages.length > 0, "docs/ holds no page other than README.md");
  assertIndexed(pages, readFileSync(join(DOCS, "README.md"), "utf8"), "docs/README.md");
});

test("the comparison reports each page a made-up index does not link to", () => {
  const pages = ["alpha.md", "beta.md", "gamma.md", "delta.md", "epsilon.md", "zeta.md"];
  const index = [
    "# Pages",
    "",
    "- [alpha.md](./alpha.md): linked with a leading ./",
    "- [beta](beta.md#setup): linked without one, to a heading",
    "- gamma.md: named, not linked",
    "- [delta.md](../delta.md): a file of that name in another folder",
    "- `[epsilon.md](./epsilon.md)`: a link written out in a code span",
    "",
    "```",
    "[zeta.md](./zeta.md)",
    "```",
    "",
  ].join("\n");

  assert.deepEqual(missingFromIndex(pages, index), ["gamma.md", "delta.md", "epsilon.md", "zeta.md"]);
  assert.deepEqual(missingFromIndex(["alpha.md", "beta.md"], index), []);
  assert.deepEqual(missingFromIndex(["alpha.md"], ""), ["alpha.md"]);

  assert.doesNotThrow(() => assertIndexed(["alpha.md", "beta.md"], index, "made-up/README.md"));
  assert.throws(
    () => assertIndexed(pages, index, "made-up/README.md"),
    (error) => {
      assert.ok(error instanceof assert.AssertionError, `expected an AssertionError, got ${error}`);
      for (const expected of ["made-up/README.md", "gamma.md", "delta.md", "epsilon.md", "zeta.md"]) {
        assert.ok(error.message.includes(expected), `the message does not name ${expected}: ${error.message}`);
      }
      for (const linked of ["alpha.md", "beta.md"]) {
        assert.ok(!error.message.includes(linked), `the message names ${linked}, which is linked: ${error.message}`);
      }
      return true;
    },
  );
});

test("docs/tooling-tests.md has an entry for this test file", () => {
  assertIndexed(
    [`../scripts/test/${basename(THIS_FILE)}`],
    readFileSync(join(DOCS, "tooling-tests.md"), "utf8"),
    "docs/tooling-tests.md",
  );
});
