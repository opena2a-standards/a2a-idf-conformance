# Console script package

This folder holds one Python package, [`a2a_idf_conformance/`](./a2a_idf_conformance/). It is the `a2a-idf-conformance` console script, which runs the parity gate from an installed copy of the suite.

The package holds no verifier and no gate of its own. It finds [`scripts/parity/parity.py`](../scripts/parity/parity.py), runs it with the arguments on the command line, and exits with the gate's exit code.

## Files

- [`a2a_idf_conformance/__init__.py`](./a2a_idf_conformance/__init__.py): the entry point.
  - `main()` loads the gate's file, calls the gate's `main()` and exits with its exit code.
  - `suite_root()` chooses the copy of the suite to run.
  - `suite_version()` gives the version that `--version` prints; `project_version()` reads it from the text of a `pyproject.toml`.
- [`a2a_idf_conformance/__main__.py`](./a2a_idf_conformance/__main__.py): makes `python3 -m a2a_idf_conformance` do the same as the console script. It calls `main()` with the program name to print in usage and error lines: the interpreter and the package, as in `python3.14 -m a2a_idf_conformance`.

## Entry point

[`pyproject.toml`](../pyproject.toml) declares the console script in its `[project.scripts]` table:

```toml
a2a-idf-conformance = "a2a_idf_conformance:main"
```

The same file names this folder's package as the wheel's one package (`packages = ["src/a2a_idf_conformance"]`) and `cryptography`, the Python verifier's one dependency, as the package's one dependency.

[`hatch_build.py`](../hatch_build.py) is the build's metadata hook. It sets the package's description and adds nothing to this package ([how the package is built](../docs/install.md#how-the-package-is-built)).

## How an installed copy finds the suite

The wheel carries the suite inside the package, under `a2a_idf_conformance/suite/`. The `force-include` table of `pyproject.toml` lists what goes there:

| In the repository | In the wheel, under `a2a_idf_conformance/suite/` |
|---|---|
| [`fixtures/`](../fixtures/) | `fixtures/` |
| [`schemas/`](../schemas/) | `schemas/` |
| [`vectors/`](../vectors/) | `vectors/` |
| [`MANIFEST.sha256`](../MANIFEST.sha256) | `MANIFEST.sha256` |
| [`scripts/verify.mjs`](../scripts/verify.mjs) | `scripts/verify.mjs` |
| [`scripts/verify.py`](../scripts/verify.py) | `scripts/verify.py` |
| [`scripts/parity/parity.py`](../scripts/parity/parity.py) | `scripts/parity/parity.py` |

`suite/` keeps the repository's layout, so the scripts find their files as they do in a clone: each verifier reads `schemas/` next to its `scripts/` directory, and the gate reads `fixtures/` two levels above `scripts/parity/`. The three scripts are listed one by one so that a `__pycache__/` left by a local test run is not packaged.

`suite_root()` looks for a `suite/` directory next to `__init__.py`:

- In an installed copy the directory exists, and `main()` runs `suite/scripts/parity/parity.py`.
- In a clone nothing is installed and there is no `suite/` directory. `suite_root()` then gives the repository root, two levels above the package, so `python3 -m a2a_idf_conformance` with `src/` on `PYTHONPATH` runs the gate of the clone itself.

## Console script and `parity.py` in a clone

Both run the same gate, with the same options (`--json`, `--verifier`) and the same exit code. They differ in four ways:

| | `a2a-idf-conformance` | `python3 scripts/parity/parity.py` |
|---|---|---|
| Suite it runs | The copy the wheel carries | The clone it is in |
| `cryptography` | Installed with the package, as its dependency | Nothing is installed; the reader provides it ([install](../docs/install.md#python)) |
| `--version` (`-V`, or the word `version` on its own) | Prints `a2a-idf-conformance` and the version | No such option |
| Name in usage and error lines | `a2a-idf-conformance` | `parity.py` |

The version printed is the installed distribution's when the package runs the copy it carries. Run from a clone with `python3 -m a2a_idf_conformance`, it is the `version` of the `[project]` table in the clone's `pyproject.toml`.

## Read next

- [Testing an implementation](../README.md#testing-an-implementation) in the top-level README: the command that runs the console script, and how to add your own implementation to the gate.
- [Reference verifiers and suite tooling](../scripts/README.md): the parity gate, the two verifiers and the rest of the tooling. Its [Install](../scripts/README.md#install) section links to the install instructions.
