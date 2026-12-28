# Documentation pages

An index of this folder: what each page covers and who it is for. The [top-level README](../README.md) introduces the suite and gives the command that runs it.

## Reading what the suite covers

- [coverage.md](./coverage.md): what the suite pins, fixture family by fixture family, where it sits beside the adjacent conformance suites, and where the test vectors come from. For someone who wants to know what the suite does and does not cover.

## Testing an implementation

- [install.md](./install.md): Node and Python setup, the pipx command that needs no clone, and how the package is built. For anyone who runs the suite; the section on the package build is for someone changing it.
- [testing-another-implementation.md](./testing-another-implementation.md): the interface an implementation provides to join the parity gate, and what the gate reports. For someone testing their own A2A-IDF implementation.
- [verifiers.md](./verifiers.md): what the two reference verifiers check, the arguments they read, and their output and exit codes. For someone who reads a verifier's report, or whose implementation has to print the same per-fixture blocks.

## Changing the suite

- [CONTRIBUTING.md](./CONTRIBUTING.md): which fixtures belong in this repository and which in an implementation's own, and the requirements a new fixture meets. For someone about to open a pull request.
- [chain-state-snapshots.md](./chain-state-snapshots.md): the shape of a committed read of chain state, the revision of ERC-8004 it is pinned to, and what a contributor sends. For someone working on a fixture family that depends on chain state; no fixture uses a snapshot yet.
- [contributor-tools.md](./contributor-tools.md): the fixture generator, the conformance profile script and the documentation path check. For someone who changes fixtures or documentation and runs these from a checkout.
- [tooling-tests.md](./tooling-tests.md): the two commands that run the tooling tests, what they need, and what each test file covers. For someone changing the verifiers, the parity gate or the other scripts.

## Captured output

[captures/](./captures/) holds one captured run of the parity gate over the committed fixtures: [parity.txt](./captures/parity.txt) is what the gate prints, and [parity.json](./captures/parity.json) is the report it writes with `--json`. The top-level README's excerpt is trimmed from `parity.txt`. [CONTRIBUTING.md](./CONTRIBUTING.md#requirements) gives the command that refreshes both files.
