# Stability of the preview

`loquitur-producer` is an alpha preview, version 0.1.0. Every release before 1.0.0 is a preview: a
later 0.x release may change the command line, its options and exit codes, the run record, the
signing request and the signature response, the refusal codes, and which pack formats and profile
releases the producer reads. A 0.x release does not promise that what it contains will be kept.

What the producer writes is defined by the Loquitur specification it implements, not by this
repository: the bundle, the verification receipt and the registry entry change only with that
specification. How the specification and its reference packages may change, and how a change is
announced, is in
[`STABILITY.md` of `loquitur-protocol`](https://github.com/loquitur-dev/loquitur-protocol/blob/main/STABILITY.md).

Each release of this repository lists its changes in [`CHANGELOG.md`](CHANGELOG.md) and has
release notes on its GitHub release. A release tag is never moved or deleted.

The profiles the producer reads have versions of their own, released in `loquitur-profiles`; the
version of a profile says nothing about the version of the producer.
