# Documentation

The normative text is the Loquitur specification, in the `loquitur-protocol` repository:
[`docs/specification/`](https://github.com/loquitur-dev/loquitur-protocol/tree/v0.1.1/docs/specification).
The producer writes what that text defines (bundle members, the verification receipt, the registry
entry and its signing payload) and applies the policy packs and evidence models of the
`loquitur-profiles` repository. This page describes the code as it is.

## Modules

The package is `loquitur.produce`, under `src/loquitur/produce/`.

- `cli.py`: the command line (`build`, `finish`, `new-salt`, `pack-digest`); the one module that
  reads the clock.
- `pipeline.py`: the stages of a build, the run record and the replay guard, the atomic write of
  the output, and `finish`.
- `pack.py`: reading a policy pack: strict JSON, structure, digest, the digests of the released
  packs of the profiles, and the release index.
- `inputschema.py`: the closed keyword subset of the canonical input schema a release pins, the
  producer's own validator of it, and the refusal code of a violation.
- `rules.py`: the shape check of the canonical input and the rule kinds the packs name, driven by
  the pack's data.
- `verdict.py`: from the codes the rules raised to the codes, status and verdict a bundle cites.
- `summaries.py`: the coverage, lineage, change and verification summaries.
- `bundle.py`: P1, the manifest, the sidecars and the producer's own recomputation of a staged
  bundle.
- `receipt.py`: the verification receipt.
- `entry.py`: the registry entry and the subject reference hash.
- `envelope.py`: the bundle envelope; no other module builds it.
- `signing.py`: the signing request and the acceptance of an external signature, with public-key
  checks only.
- `entropy.py`: the only randomness: the run ids and the subject salt.
- `jsonio.py`: strict JSON loading and canonical bytes, both from `loquitur-schemas`, digests, and
  the whitespace set W of the specification, against which every free string is tested for
  emptiness.
- `names.py`: portable, structural and reserved member names.
- `archive.py`: the deterministic ZIP archive of a bundle.
- `errors.py`: `Refusal`, the one exception a run ends in on purpose.

## Maintainer documents

- [`maintainers/REPOSITORY_LAYOUT.md`](maintainers/REPOSITORY_LAYOUT.md): the layout of the
  repository and the tools that check it.
- [`maintainers/releasing.md`](maintainers/releasing.md): how a release is made and checked.
