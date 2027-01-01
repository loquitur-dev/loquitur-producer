# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The date of a version is
the date of its publication.

## [0.1.0] - 2027-01-01

Preview (Alpha). Verification is internal and AI-assisted; no external review.

### Added

- `build` and `finish` commands: a bundle from a directory of evidence and a policy pack, the
  unsigned registry entry, the bytes to sign, and the signed entry from an external signature,
  verified with the public key before it is written. A public key given with `--public-key-hex`
  that differs from the one in the signer's response is refused.
  The signature response is a closed object labelled `loquitur.produce.signature_response.v1`, as
  the README describes; one with another label or another member is refused.
- Rules of the `fund_nav` profile, release 1.0.0-preview.3, and of the `property` profile, release
  1.0.0-preview.2, read from a pack of format `loquitur.policy_pack.v2` by path. A pack that names
  one of these releases is applied only with its digest; with `--release-index`, a release that the
  index does not mark current is refused; a pack of any other version is refused unless
  `--pack-sha256` or `--release-index` pins it. A version is `MAJOR.MINOR.PATCH` or
  `MAJOR.MINOR.PATCH-preview.N`. The drafts labelled 1.0.0, the previews labelled 1.0.0-preview.1
  and the `fund_nav` preview labelled 1.0.0-preview.2, never published, are retired: a pack with one
  of their digests, or with one of those preview labels under any digest, is refused
  (`pack_retired`).
- Every number of a rule comes from the parameter set the canonical input names (`parameter_set`;
  an unknown id is refused as `parameter_set_unknown`), and the input is validated against the
  input schema the pack pins by digest, read from `input.schema.json` beside the pack, with the
  producer's own validator of the closed keyword subset. The verification summary records the set
  in `policy_surface`, whose `material_change_detected` is `null` when the predecessor does not
  state a value the comparison needs.
- No file named on the command line and no canonical input is read above 20 MiB, and a JSON file
  that changes while it is read is refused (`input_too_large`, `member_too_large`,
  `input_changed`).
- The arithmetic of the rules is exact integers: agreement, the reconciliation, the material change
  and the ratio and part-of-whole rules use no decimal context and no division on the path of the
  verdict.
- The rule kinds the packs name, among them `part_of_whole`, `ratio_consistency`,
  `conditional_exclusion` and `claim_conflict`; `required_when` on claims and classes with `in` or
  `not_in`, failing closed; lists of date rules; the lineage date as the pack names it. The basis
  of a material change is the first material move in the pack's order. A move is measured as its
  `measure` in the pack states: in basis points of the predecessor value, or, for the property
  occupancy, as the difference in points of occupancy, and a move in points is written in points.
  The rules read from the pack which claim plays which part (`roles`, `identity_claim`,
  `mark_claim`, `reconciliation`, `input_refusal`, `predecessor_workflows`) and name no claim of
  their own; a pack whose roles they cannot follow is refused as `pack_malformed`.
- Values agree by the type the pack declares for the claim: only decimal claims are compared within
  the half unit of the coarser value, identifiers and other strings by bytes. The sources of a key
  claim are compared in pairs, every entry with every entry of another document, so the result does
  not depend on their order. A reconciliation that does not hold keeps its claims from
  `consistent`. A comparison with the predecessor whose value is missing or cannot be read is not
  evaluable: the rule is a review that names the claims, never a silent pass, and
  `material_change` is `null` when nothing else is material. A predecessor whose `claims` state a
  date other than its header is refused as `input_shape`.
- Deterministic output, a run record, and an optional ZIP of the bundle. `build --replay` reproduces
  a run byte for byte and refuses when the inputs, the salt or any recorded option differ (`--zip`
  included), when the pack, the notes, the producer version or the vocabularies differ, or when the
  bundle or the unsigned entry would differ from the digests the record holds; every member is
  compared with its type, and a malformed record is a refusal.
- `build --fail-on`, which exits 1 for a verdict at or above a threshold and writes the output.
- A new subject salt from the operating system's random source (`new-salt`), in a file created with
  mode 0600; on a POSIX host a salt file that others could still read is removed and refused.
- Refusals of an input the producer cannot make a sound bundle from, each with a stable code: a
  document named like a member the producer writes is refused as `document_name_taken`, and a
  predecessor whose bundle id, date or manifest digest has the wrong form as `input_shape`. Each
  summary is validated against its published schema before it is written (`summary_invalid`).
  An issuer key id or a bundle id made only of whitespace, U+FEFF included, is refused.
  The verification summary is held to VG-1 to VG-7 before it is written
  (`summary_verdict_grounds`), and a rule gives its context to the codes the pack cites for the
  outcome.
  A pack whose input contract names other members than the ones the producer reads, or that
  carries no evidence model digest, is refused as `pack_malformed`, and so is a pack whose
  `value_types`, `class_precedence`, `freshness_rules`, `agreement` or technical limits are not the
  ones the profile format fixes, or whose `integer_string` claim has no range. An internal error of
  the producer exits 3 with an `internal error:` line, never 1 with a traceback.
  A mark that moved by a ratio of 2^53 or more, which the change summary cannot state, is refused
  as `input_value_range`.
  An unsigned entry that breaks the contract of a registry entry (an empty free string or a verdict
  its codes do not derive included) or carries an anchor, which `build` never writes and the
  signature does not cover, and a request that is not the one the entry gives, are refused
  at `finish` (`signature_request_malformed`, `signature_request_stale`).
  An `asset_type` or `workflow` the vocabulary does not register is refused; with
  `--allow-unknown-vocabulary` the run cites `VOCABULARY_VALUE_UNKNOWN` and is a review.
  A staging directory left by an interrupted run is never reused (`staging_exists`).
- Tests against `loquitur-verify` and `@loquitur/verify` at `v0.1.1`, and against the conformance
  corpus.
- The `cryptography` floor is 50.0.0, as in the other Loquitur packages, the first release with no
  known advisory: releases before it are affected by GHSA-m2h6-j472-rp4c and GHSA-jwv3-5hgf-82ww
  (X.509 verification, fixed in 49.0.0) and GHSA-g6cj-pr64-35w5 (PKCS#7 decryption, fixed in
  50.0.0); the producer calls none of those functions. The `dependency-advisories` job of `ci.yml`
  runs `pip_audit` over the dependencies an install resolves from an index and fails on a known
  advisory.
- The rule vectors of `loquitur-profiles`, copied under `tests/rule-vectors/` and run by the tests.
