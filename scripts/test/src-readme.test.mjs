// Regression test for the README of src/. src/README.md says what each file of
// the console script package holds, and check-doc-links.mjs only checks that
// the links a file has resolve, so a module added to src/a2a_idf_conformance/
// and left out of the README would pass it, and so would a name in a code span
// left behind for a file that was renamed or removed. This test lists the
// files git tracks under src/ and fails with the name of each one of the
// package the README does not name, and of each one the README names that does
// not exist. The other cases run the same comparison on made-up listings and
// README texts, so a missing and a stale name are each seen to be reported
// without a change to src/. The last holds docs/tooling-tests.md, which says
// what each test file covers, to an entry for this file.
//
// folder-readme-names.mjs compares one way only, a directory with the README
// directly in it, so the comparison is written here. The files come from
// `git ls-files`, as in readme-layout.test.mjs, so a cache or a build leftover,
// such as __pycache__/, is not judged. The paths are resolved from this file,
// so the working directory does not matter, and nothing is written.
//
// Usage:  node --test scripts/test/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const THIS_FILE = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(THIS_FILE), "..", "..");
const PACKAGE = "src/a2a_idf_conformance/";

// The files git tracks under src/ and the checkout has, as paths from the root
// of the repository.
function trackedSources() {
  return execFileSync("git", ["ls-files", "-z", "--", "src"], { cwd: REPO, encoding: "utf8" })
    .split("\0")
    .filter((path) => path !== "" && existsSync(join(REPO, path)));
}

// The paths under src/ that `text`, the README of src/, names, from the root of
// the repository. A path is named by a Markdown link to it, or by being written
// out, in a code span or not, from "src/" or from "a2a_idf_conformance/". A
// file name on its own names none, since it does not say which folder it is in,
// and nor does a mention in a fenced block. A path that ends in "/" is a folder
// and is left out, and so is one written from "a2a_idf_conformance/suite/",
// which is a place in the wheel and not in the repository.
function namedPaths(text) {
  const prose = text.replace(/^(`{3,}|~{3,})[^\n]*\n[\s\S]*?^\1[^\n]*$/gm, "");
  const link = /\]\(\s*(?:<([^>\n]*)>|([^\s)]*))/g;
  const paths = [];
  for (const [, bracketed, bare] of prose.replace(/`[^`\n]*`/g, "").matchAll(link)) {
    const target = (bracketed ?? bare).replace(/[#?].*$/, "");
    if (target === "" || /^(?:[a-z][a-z0-9+.-]*:|\/)/i.test(target)) continue;
    let decoded = target;
    try {
      decoded = decodeURIComponent(target);
    } catch {
      // Not percent-encoding: take the path as written.
    }
    paths.push(posix.normalize(`src/${decoded}`));
  }
  const written = /(?<![\w./-])(?:\.\/)?((?:src|a2a_idf_conformance)\/[\w./-]*)/g;
  for (const [, path] of prose.replace(link, "](").matchAll(written)) {
    if (path.startsWith("a2a_idf_conformance/suite/")) continue;
    // A full stop at the end is the sentence's.
    const name = path.replace(/\.+$/, "");
    paths.push(posix.normalize(name.startsWith("src/") ? name : `src/${name}`));
  }
  return new Set(paths.filter((path) => path.startsWith("src/") && !path.endsWith("/")));
}

// Compares `files`, the files under src/ as paths from the root of the
// repository, with `text`, the README of src/. `missing` holds the files of the
// package the text does not name, and `stale` the paths it names that are
// neither one of the files nor a folder that holds one.
function compare(files, text) {
  const named = namedPaths(text);
  return {
    missing: files.filter((file) => file.startsWith(PACKAGE) && !named.has(file)).sort(),
    stale: [...named].filter((path) => !files.some((file) => file === path || file.startsWith(`${path}/`))).sort(),
  };
}

// Throws unless the two agree. The message gives each name they differ on.
function assertAgree(files, text) {
  const { missing, stale } = compare(files, text);
  const problems = [];
  if (missing.length > 0) {
    problems.push(`src/README.md does not name: ${missing.join(", ")}. Add an entry for each.`);
  }
  if (stale.length > 0) {
    problems.push(`src/README.md names what does not exist: ${stale.join(", ")}. Correct or remove each.`);
  }
  assert.ok(problems.length === 0, problems.join(" "));
}

// A made-up listing, and a README text that agrees with it.
const FILES = ["src/README.md", `${PACKAGE}__init__.py`, `${PACKAGE}gate.py`];
const TEXT = [
  "This folder holds [`a2a_idf_conformance/`](./a2a_idf_conformance/).",
  "",
  "- [`a2a_idf_conformance/__init__.py`](./a2a_idf_conformance/__init__.py): linked",
  "- `a2a_idf_conformance/gate.py`: named in a code span",
  "",
].join("\n");

test("src/README.md names every file of the package, and no file that does not exist", () => {
  const files = trackedSources();
  assert.ok(files.some((file) => file.startsWith(PACKAGE)), `git tracks no file under ${PACKAGE}`);
  assertAgree(files, readFileSync(join(REPO, "src", "README.md"), "utf8"));
});

test("the comparison reports a file the README does not name", () => {
  assert.doesNotThrow(() => assertAgree(FILES, TEXT));
  assert.throws(() => assertAgree([...FILES, `${PACKAGE}planted.py`], TEXT), {
    name: "AssertionError",
    message: "src/README.md does not name: src/a2a_idf_conformance/planted.py. Add an entry for each.",
  });

  // A file in a folder of the package is one of its files, and the same file
  // name in another folder does not name it.
  const nested = `${PACKAGE}inner/gate.py`;
  assert.deepEqual(compare([...FILES, nested], TEXT), { missing: [nested], stale: [] });

  // None of these names planted.py.
  for (const mention of [
    "`planted.py` on its own",
    "[`planted.py`](https://example.org/src/a2a_idf_conformance/planted.py)",
    "[`planted.py`](../scripts/planted.py)",
    "```\ncat src/a2a_idf_conformance/planted.py\n```",
  ]) {
    assert.deepEqual(
      compare([...FILES, `${PACKAGE}planted.py`], `${TEXT}\n${mention}\n`),
      { missing: [`${PACKAGE}planted.py`], stale: [] },
      mention,
    );
  }
});

test("the comparison reports a name in the README that has no file", () => {
  assert.throws(() => assertAgree(FILES, `${TEXT}\n- \`a2a_idf_conformance/gone.py\`: made up\n`), {
    name: "AssertionError",
    message: "src/README.md names what does not exist: src/a2a_idf_conformance/gone.py. Correct or remove each.",
  });

  // Each way of naming a file.
  for (const mention of [
    "[the gate](./a2a_idf_conformance/gone.py)",
    "[the gate](a2a_idf_conformance/gone.py#L1)",
    "[the gate](<../src/a2a_idf_conformance/gone.py>)",
    "`python3 src/a2a_idf_conformance/gone.py`",
    "It is in a2a_idf_conformance/gone.py.",
  ]) {
    assert.deepEqual(
      compare(FILES, `${TEXT}\n${mention}\n`),
      { missing: [], stale: [`${PACKAGE}gone.py`] },
      mention,
    );
  }
  assert.deepEqual(compare(FILES, `${TEXT}\n[gone](./gone.py)\n`), { missing: [], stale: ["src/gone.py"] });

  // A renamed file is both: its new name is missing and its old one is stale.
  const renamed = FILES.map((file) => file.replace("gate.py", "run.py"));
  assert.throws(() => assertAgree(renamed, TEXT), {
    name: "AssertionError",
    message:
      "src/README.md does not name: src/a2a_idf_conformance/run.py. Add an entry for each. " +
      "src/README.md names what does not exist: src/a2a_idf_conformance/gate.py. Correct or remove each.",
  });

  // A folder, a file outside src/ and a place in the wheel are not judged.
  for (const mention of [
    '`packages = ["src/a2a_idf_conformance"]`, with `src/` on the path',
    "[`gone.py`](../scripts/gone.py), and `scripts/gone.py`",
    "`a2a_idf_conformance/suite/scripts/verify.py` in the wheel",
  ]) {
    assert.deepEqual(compare(FILES, `${TEXT}\n${mention}\n`), { missing: [], stale: [] }, mention);
  }
});

test("docs/tooling-tests.md has an entry for this test file", () => {
  const link = `](../scripts/test/${basename(THIS_FILE)})`;
  assert.ok(
    readFileSync(join(REPO, "docs", "tooling-tests.md"), "utf8").includes(link),
    `docs/tooling-tests.md has no link to scripts/test/${basename(THIS_FILE)}. Add an entry for it.`,
  );
});
