# Governance

**Repository:** `loquitur-producer`  
**Role:** Evidence producer: applies a policy pack to evidence and writes the bundle and receipt  
**Status:** alpha preview governance note.

This repository is maintained by one person, the copyright holder `NOTICE` names; "the maintainer"
in its documents is that person, not a team. Governance must preserve repository ownership, release
boundaries, and the distinction between public commitment material and private evidence material.

## Change control

Changes that affect public semantics, release artifacts, the bundle layout this package writes,
security posture, or public documentation claims require explicit review.

The maintainer rejects changes that:

- blur this repository's ownership boundary (the producer reads policy packs from the profiles
  repository and never carries a signing key);
- expose private evidence or material of an unpublished repository;
- add unsupported claims of readiness, external review, legal standing, finality, or valuation;
- silently change the bytes the producer writes without tests and documentation.

## Repository split

Loquitur is maintained as multiple independent repositories. This repository should not absorb code
or documents owned by sibling repositories unless a dedicated migration decision explicitly changes
ownership and updates tests.
