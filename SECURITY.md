# Security policy

**Repository:** `loquitur-producer`  
**Role:** Evidence producer  
**Status:** alpha preview security policy of the reference producer of evidence bundles.

No independent cryptographic review of this producer, of the protocol, or of its reference
verifiers has been done yet.

## Scope

This repository holds the producer: the package `loquitur.produce` under `src/`, its command line
`loquitur-produce`, the build of its wheel and source distribution, and its test fixtures. Report
security issues that affect that surface, including:

- an output the specification does not allow: a bundle, receipt or registry entry a reference
  verifier accepts but should not, or a verdict the policy pack does not give for the input;
- an input (evidence set, policy pack, signature response, salt file) that crashes the producer,
  hangs it, makes it write outside its output directory, or makes it read outside the evidence set;
- a salt, nonce or identifier that is predictable, repeated, or written where it should not be;
- a signature the producer accepts without checking what its documents say it checks;
- private evidence or bundle material disclosure risks;
- unsafe handling of credentials, tokens, headers, cookies, API keys, or private URLs;
- public/private boundary leakage;
- package supply-chain or build/release risks;
- documentation wording that could cause unsafe integration or unsupported trust assumptions.

## Out of scope for this repository

This repository does not by itself prove that evidence is genuine, that a value is correct, that a
key is authorized, who signed, when something was issued, or that any external party reviewed it.
The producer holds no private key: the signing step happens outside it.

Issues that belong to another Loquitur repository are reported against that repository: a defect of
the specification against `loquitur-protocol`, of a schema against `loquitur-schemas`, of a policy
pack against `loquitur-profiles`, of a verifier against `loquitur-verify-py` or `loquitur-verify-ts`.
When an issue affects this producer and another repository, report it here and say so; the
maintainer coordinates the fixes.

## Do not disclose sensitive material

Do not include real issuer evidence, private bundles, private keys, salt files, credentials, tokens,
personal data, or confidential third-party artifacts in public issues, pull requests, discussions,
or unencrypted reports.

## Reporting channel

**Use GitHub's private vulnerability reporting on this repository**: open the *Security* tab and
choose *Report a vulnerability*. The report is visible only to the maintainer, it carries no
address that can be scraped or spoofed, and it produces an advisory record with a fixed identifier
both sides can cite later. It is the primary channel and needs nothing set up on your side.

If private reporting is unavailable to you, write to **security@loquitur.dev**. Keep the details of
the vulnerability out of the first message if you prefer: the maintainer replies and agrees a
private channel for them. Do not describe a vulnerability in a public issue.

## What to expect

- Acknowledgement within 5 working days.
- An assessment, including whether the maintainer considers it in scope, within 10 working days.
- Coordinated disclosure: the maintainer agrees a publication date with you first, and credits you
  unless you ask not to be credited.
- The maintainer aims to publish a fix and an advisory within 90 days of the day the report is
  received, and may agree a different date with you.

These times are set for a project that one person maintains, with no one who stands in for the
maintainer. A report that arrives while the maintainer is away waits for their return, so its
acknowledgement and assessment can come later than the times above; the 90 days still count from the
day the report is received. The 90 days follow the deadline that Google Project Zero's vulnerability
disclosure policy set when it was read on 20 November 2026
(<https://projectzero.google/vulnerability-disclosure-policy.html>). That page announces shorter
deadlines from 2 February 2027, which this policy has not adopted. The steps of receiving,
assessing, fixing and disclosing a report are based on ISO/IEC 29147 (vulnerability disclosure) and
ISO/IEC 30111 (vulnerability handling processes); this is not a claim of conformance to either
standard.

## Advisories and identifiers

A confirmed vulnerability is published as a GitHub security advisory of this repository, which
carries a `GHSA-` identifier. When it affects a released version, the maintainer requests a CVE
identifier for it through GitHub. The advisory names the affected versions and the version or
commit that fixes it, and the fix is listed in `CHANGELOG.md` under `Security`.

## Checking a release

Releases are built by `.github/workflows/release.yml`, which attaches `SHA256SUMS` and a
CycloneDX SBOM to the release files and records a GitHub artifact attestation for each of them;
[`docs/maintainers/releasing.md`](docs/maintainers/releasing.md) says how to check them.

## Supported versions

| Version | Security fixes |
| --- | --- |
| 0.1.x | on the default branch only |

This is an alpha preview with no security-supported release line. Fixes land on the default branch;
there are no backports, because there is no earlier release line to backport to.
