# Security Policy

This repository is **unreviewed research code**, an experimental fork for regtest and signet. It is not suitable for real funds and carries no security guarantees. Mainnet never activates in this fork.

## Reporting a vulnerability in this fork

Report privately through GitHub private vulnerability reporting:
https://github.com/exocognosis/bitcoin-pq-hybrid/security/advisories/new

Please include affected files or commits, impact, and a reproduction (regtest preferred). We will acknowledge reports as capacity allows; there is no bug bounty and no response-time guarantee. Please do not open public issues for undisclosed vulnerabilities.

Because the project is a prototype, many weaknesses are already known and listed in the deferred items under `docs/superpowers/plans/`. Reports on those are still welcome; consensus-relevant bugs and key-handling flaws are the most valuable.

## Do not report fork issues to Bitcoin Core

Do **not** send issues in this fork to the Bitcoin Core security contact. This project is unofficial and unaffiliated.

## Issues in upstream Bitcoin Core

If you find a vulnerability that exists in upstream Bitcoin Core itself (not in the hybrid ML-DSA/P2MR changes), report it to upstream following [doc/upstream/SECURITY.md](doc/upstream/SECURITY.md).
