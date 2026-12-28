// Regression test for stale entries in the Layout block of the top-level
// README.md. The fenced block under "## Layout" names folders and files, and
// check-doc-links.mjs reads links, not the lines of a fenced block, so an entry
// left behind for a path that was renamed or removed would pass it.
// readme-layout.test.mjs compares only the lines that are not indented with
// what git tracks, so an indented line, such as "levels/" under "fixtures/",
// is not judged there. This test takes the first word of every line of the
// block as a path and fails, naming the entry, when the repository has no such
// path, or has a file where the block names a folder, or a folder where it
// names a file.
//
// A line that is not indented names a path from the root of the repository. An
// indented line names a path under the nearest folder above it that is
// indented less. A name that ends in "/" is a folder, and any other name is a
// file. Each white-space character at the start of a line counts as one column.
//
// The other cases run the same check on made-up blocks, with the repository or
// a made-up tree of names as what exists, so a stale entry is seen to be
// reported without a change to README.md. The last case holds
// docs/tooling-tests.md to an entry for this file.
//
// readme-layout.test.mjs exports nothing, and importing a test file would run
// its cases a second time, so the block is found and read here. The paths are
// resolved from this file, so the working directory does not matter, and
// nothing is written.
//
// Usage:  node --test scripts/test/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const THIS_FILE = fileURLToPath(import.meta.url);
const REPO = resolve(dirname(THIS_FILE), "..", "..");
const README = join(REPO, "README.md");

// The lines of the first fenced block under the heading "## Layout" of
// `readmeText`, without its two fences. Throws when the text has no such
// heading outside a fenced block, or when the section ends, at the next
// heading of that level or above, without a fenced block that closes.
function layoutLines(readmeText) {
  const lines = readmeText.split(/\r?\n/);
  let fence = null;
  let inSection = false;
  let first = null;
  for (const [at, line] of lines.entries()) {
    const mark = /^ {0,3}(`{3,}|~{3,})/.exec(line)?.[1];
    if (fence !== null) {
      if (mark !== undefined && mark[0] === fence[0] && mark.length >= fence.length && line.trim() === mark) {
        if (first !== null) return lines.slice(first, at);
        fence = null;
      }
    } else if (mark !== undefined) {
      fence = mark;
      if (inSection) first = at + 1;
    } else if (/^## +Layout\s*$/.test(line)) {
      inSection = true;
    } else if (inSection && /^#{1,2} /.test(line)) {
      break;
    }
  }
  assert.ok(inSection, 'README.md has no "## Layout" heading');
  assert.fail('README.md has no fenced block under "## Layout"');
}

// The path each line of the block names, from the root of the repository, in
// the order of the lines. An empty line names nothing. A folder keeps the "/"
// after its name.
function layoutPaths(readmeText) {
  const paths = [];
  // The folders the next line may be under: each one is indented more than the
  // one before it.
  const above = [];
  for (const line of layoutLines(readmeText)) {
    if (line.trim() === "") continue;
    const indent = line.length - line.trimStart().length;
    const name = line.trim().split(/\s+/, 1)[0];
    while (above.length > 0 && above.at(-1).indent >= indent) above.pop();
    const path = (above.at(-1)?.path ?? "") + name;
    paths.push(path);
    if (name.endsWith("/")) above.push({ indent, path });
  }
  return paths;
}

// What `path`, written without a "/" after it, is under the directory `root`:
// "folder", "file", or null when there is no such path. Each part of the path
// has to be a name its folder lists, so the letters match by case on every
// file system, and "..", "." and an empty part name nothing.
function kindOnDisk(root, path) {
  let at = root;
  for (const part of path.split("/")) {
    let names;
    try {
      names = readdirSync(at);
    } catch {
      return null;
    }
    if (!names.includes(part)) return null;
    at = join(at, part);
  }
  return statSync(at).isDirectory() ? "folder" : "file";
}

// The stale entries of the Layout block of `readmeText`: for each path the
// block names that `kindOf` does not know, or knows as the other kind, the
// path and what is wrong with it. `kindOf` takes a path without a "/" after it
// and gives "folder", "file" or null.
function staleEntries(readmeText, kindOf) {
  const stale = [];
  for (const path of layoutPaths(readmeText)) {
    const wanted = path.endsWith("/") ? "folder" : "file";
    const found = kindOf(path.replace(/\/$/, ""));
    if (found === wanted) continue;
    stale.push(found === null ? `${path} (no such ${wanted})` : `${path} (a ${found}, not a ${wanted})`);
  }
  return stale;
}

// Throws unless every path the Layout block of `readmeText` names is under
// the directory `root`, a folder where the name ends in "/" and a file where
// it does not. The message names each entry that is not.
function assertNoStaleEntry(readmeText, root) {
  const stale = staleEntries(readmeText, (path) => kindOnDisk(root, path));
  assert.ok(
    stale.length === 0,
    `The Layout block of README.md names what the repository does not have: ${stale.join(", ")}. ` +
      "Correct or remove the line of each.",
  );
}

// A README text whose Layout block holds these lines.
const readmeWith = (lines) => ["# Title", "", "## Layout", "", "```", ...lines, "```", "", "## Next", ""].join("\n");

// A `kindOf` for a made-up tree: the names that end in "/" are its folders and
// the others its files.
const treeOf = (names) => (path) =>
  names.includes(`${path}/`) ? "folder" : names.includes(path) ? "file" : null;

test("every path the Layout block of README.md names exists, as a folder or as a file", () => {
  const text = readFileSync(README, "utf8");
  assert.ok(layoutPaths(text).length > 0, "the Layout block of README.md names no path");
  assertNoStaleEntry(text, REPO);
});

test("the check reports a made-up entry that does not exist, and no other", () => {
  // This file is where the block says it is, and the two made-up names are not.
  const here = basename(THIS_FILE);
  const block = (extra) =>
    readmeWith([
      "scripts/          Tools",
      "  test/           Tests for them",
      `    ${here}   This file`,
      ...extra,
      "README.md         This page",
    ]);
  assert.doesNotThrow(() => assertNoStaleEntry(block([]), REPO));

  assert.throws(() => assertNoStaleEntry(block(["  no-such-folder/   Made up"]), REPO), {
    name: "AssertionError",
    message:
      "The Layout block of README.md names what the repository does not have: " +
      "scripts/no-such-folder/ (no such folder). Correct or remove the line of each.",
  });
  assert.throws(() => assertNoStaleEntry(block(["no-such-file.json   Made up"]), REPO), {
    name: "AssertionError",
    message:
      "The Layout block of README.md names what the repository does not have: " +
      "no-such-file.json (no such file). Correct or remove the line of each.",
  });
});

test("the check reports a folder named as a file, a file named as a folder, and a name in another case", () => {
  const stale = (lines) => staleEntries(readmeWith(lines), (path) => kindOnDisk(REPO, path));
  assert.deepEqual(stale(["scripts/", "  test/", "README.md"]), []);
  assert.deepEqual(stale(["scripts", "  test/"]), ["scripts (a folder, not a file)", "test/ (no such folder)"]);
  assert.deepEqual(stale(["scripts/", "  test"]), ["scripts/test (a folder, not a file)"]);
  assert.deepEqual(stale(["README.md/"]), ["README.md/ (a file, not a folder)"]);
  assert.deepEqual(stale(["Scripts/", "readme.md"]), ["Scripts/ (no such folder)", "readme.md (no such file)"]);
  // A path of more than one part, and parts that name nothing.
  assert.deepEqual(stale(["scripts/test/", `scripts/test/${basename(THIS_FILE)}`]), []);
  assert.deepEqual(stale(["scripts/../scripts/", "./scripts/", "scripts//", "/scripts/"]), [
    "scripts/../scripts/ (no such folder)",
    "./scripts/ (no such folder)",
    "scripts// (no such folder)",
    "/scripts/ (no such folder)",
  ]);
});

test("an indented line names a path under the nearest less-indented folder above it", () => {
  const block = [
    "alpha/           A folder",
    "  inner/         A folder inside alpha/",
    "    deep.json    A file inside alpha/inner/",
    "  side.json      A file inside alpha/",
    "    under/       A file holds nothing, so this one is inside alpha/",
    "",
    "\tbeta/          A line indented with a tab, inside alpha/",
    "gamma.json       A file at the root",
    "  delta/         No folder above it is indented less, so this one is at the root",
    "alpha/inner/     A path of two parts",
  ];
  const paths = [
    "alpha/",
    "alpha/inner/",
    "alpha/inner/deep.json",
    "alpha/side.json",
    "alpha/under/",
    "alpha/beta/",
    "gamma.json",
    "delta/",
    "alpha/inner/",
  ];
  for (const text of [readmeWith(block), readmeWith(block).replaceAll("\n", "\r\n")]) {
    assert.deepEqual(layoutPaths(text), paths);
    assert.deepEqual(staleEntries(text, treeOf(paths)), []);
    // Each path in turn is reported when the tree does not have it, and so is
    // every path under it.
    for (const gone of new Set(paths)) {
      assert.deepEqual(
        staleEntries(text, treeOf(paths.filter((path) => !path.startsWith(gone)))),
        paths.filter((path) => path.startsWith(gone)).map((path) => `${path} (no such ${path.endsWith("/") ? "folder" : "file"})`),
      );
    }
  }

  // The same name at the root and inside a folder are two paths.
  const twice = readmeWith(["alpha/", "  gamma.json", "gamma.json"]);
  assert.deepEqual(staleEntries(twice, treeOf(["alpha/", "gamma.json"])), ["alpha/gamma.json (no such file)"]);
  assert.deepEqual(staleEntries(twice, treeOf(["alpha/", "alpha/gamma.json"])), ["gamma.json (no such file)"]);
  // A block with no line names nothing.
  assert.deepEqual(staleEntries(readmeWith([]), treeOf([])), []);
});

test("the check reads the block under the heading, and fails on a README without one", () => {
  const tree = treeOf(["alpha/"]);
  const block = ["```", "alpha/", "```"];
  // Prose around the block, a fenced block of an earlier section, a deeper
  // heading and a ~~~ block.
  const around = ["## Layout", "", "gone/ is prose.", "", ...block, "", "gone/ again.", "", "## Next", "", "```", "gone/", "```"];
  assert.deepEqual(staleEntries(around.join("\n"), tree), []);
  assert.deepEqual(staleEntries(["```", "## Layout", "gone/", "```", "", "## Layout", "", ...block].join("\n"), tree), []);
  assert.deepEqual(staleEntries(["## Layout", "", "### Tree", "", ...block, ""].join("\n"), tree), []);
  assert.deepEqual(staleEntries(["## Layout", "", "~~~text", "alpha/", "gone/", "~~~", ""].join("\n"), tree), [
    "gone/ (no such folder)",
  ]);

  assert.throws(() => staleEntries(["# Title", "", ...block, ""].join("\n"), tree), {
    name: "AssertionError",
    message: 'README.md has no "## Layout" heading',
  });
  for (const next of ["## Next", "# Next"]) {
    assert.throws(() => staleEntries(["## Layout", "", "Text.", "", next, "", ...block, ""].join("\n"), tree), {
      name: "AssertionError",
      message: 'README.md has no fenced block under "## Layout"',
    });
  }
});

test("docs/tooling-tests.md has an entry for this test file", () => {
  const link = `](../scripts/test/${basename(THIS_FILE)})`;
  assert.ok(
    readFileSync(join(REPO, "docs", "tooling-tests.md"), "utf8").includes(link),
    `docs/tooling-tests.md has no link to scripts/test/${basename(THIS_FILE)}. Add an entry for it.`,
  );
});
