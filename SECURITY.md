# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.2.x   | ✅         |
| 1.1.x   | ⚠️ critical fixes only |
| < 1.1   | ❌         |

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Use GitHub's private reporting: **Security → Report a vulnerability** tab
(GitHub Private Vulnerability Reporting). Alternatively, contact the project
owner privately.

In the report, include:

- a description of the problem and its possible impact;
- the steps to reproduce it (a proof of concept if possible);
- the affected version and environment.

Indicative timing: acknowledgment within a few days, periodic updates until
resolution.

## Scope

AXCrypt uses standard, well-reviewed cryptographic primitives
(XChaCha20-Poly1305, Argon2id, Ed25519, BLAKE3). Reports are especially welcome
on:

- errors in the format construction or in the use of the AEAD (nonces, AAD,
  tags);
- problems in key derivation or handling (key slots, MFK, zeroize);
- parsing bugs that can be exploited by opening a malicious archive;
- bypasses of signature verification or integrity checks.

Out of scope: the strength of weak passwords chosen by the user, attacks that
require possessing both the password and the keyfile at the same time, and
compromise of the operating system the program runs on.
