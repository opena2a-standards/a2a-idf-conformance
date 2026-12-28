// The comparison folder-readme-index.test.mjs and vectors-scripts-readme.test.mjs
// share: whether the README.md of a folder names the entries of that folder.
// It holds no test of its own, and its name keeps it out of the
// scripts/test/*.test.mjs that `node --test` is given.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";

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
// `text` is what the README says, read from the file unless it is given.
export function assertReadmeNames(
  dir,
  wanted,
  text = readFileSync(join(dir, "README.md"), "utf8"),
) {
  const folder = basename(dir);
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
export function assertReports(dir, wanted, message, text) {
  assert.throws(() => assertReadmeNames(dir, wanted, text), { name: "AssertionError", message });
}
