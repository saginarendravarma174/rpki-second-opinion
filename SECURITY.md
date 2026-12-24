# Security policy

second-opinion is a test tool. It generates its own test keys, reads files from a folder you point it at, and writes reports. It holds no secrets and opens no network connections.

## Status

Version 0.1.0. Nobody outside the project has reviewed the code. It is not a production relying party, and its output must not be used to make routing decisions.

## Reporting a problem

For a problem in this tool, open an issue. A failing test or a small tree that shows the problem is the best report.

Two kinds of report should stay private first, through the "Report a vulnerability" button on the repository's Security tab:

- A way to make `so check` accept a file that the RPKI profile forbids, if the same file is also accepted by a released version of a production checker. That is a problem in the production checker, and its maintainers should hear about it before the public does.
- A file that makes `so check` run code, write outside its output paths, or hang without limit.

This is a personal project maintained in spare time. Expect a first answer within a week.

## What counts

- `so check` accepts a file that the RFCs or the draft forbid, or rejects one they allow.
- `so forge` or `so damage` writes an answer sheet that does not match what a correct checker must output.
- `so diff` reports agreement between lists that differ.

## Known limits, already documented

These are in the README under "Honest limits" and are not new findings: the tree is synthetic, nothing is fetched over the network, and only the rules that a test case exercises are covered.

## Findings about other software

The disagreements in [FINDINGS.md](FINDINGS.md) concern experimental patches in a research lab, not released software. They are reported to that lab's authors as ordinary issues.
