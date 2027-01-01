# loquitur-producer

The reference producer of Loquitur evidence bundles. It applies a profile's policy pack to a body of
evidence and writes the verification receipt and the bundle that `loquitur-verify` (Python) and
`@loquitur/verify` (TypeScript) check offline. It implements the Loquitur specification of
[`loquitur-protocol`](https://github.com/loquitur-dev/loquitur-protocol/tree/v0.1.1/docs/specification).
Preview (Alpha), version 0.1.0.

## Status

- **Preview (Alpha), version 0.1.0.** The command line, the run record, the signing request and
  the signature response can change in any 0.x release; [`STABILITY.md`](STABILITY.md) says what
  may change.
- **Not published to a package index.** The producer installs from a clone, and so does
  `loquitur-schemas`, which it needs.
- **No independent cryptographic review of this producer, of the protocol or of its reference
  verifiers has been done yet.** No external review has taken place. The signature and salt code
  (`signing.py`, `entry.py`, `entropy.py`) has been read and tested by the maintainer with AI tools
  only. No one outside has examined it. Read it yourself before relying on it.
- **One maintainer, AI tools.** One person maintains the project. The producer, its tools and its
  tests were written by the maintainer with the help of AI tools; the maintainer's own testing is
  internal verification and not an audit.
- **Names:** the repository is `loquitur-producer`; the distribution and the import are
  `loquitur-produce` and `loquitur.produce`.

## How this project is built

- One person, the maintainer, maintains this repository.
- The producer, its tools and its tests were written by the maintainer with the help of AI tools.
  Its tests, round trips against the two reference verifiers, adversarial controls and fuzzing are
  the maintainer's own, carried out with the help of the same tools.
- The maintainer reads every change before it is merged and is responsible for it. Each commit
  the maintainer makes carries the maintainer's Developer Certificate of Origin sign-off, which
  records that responsibility, and uses the no-reply address GitHub gives the maintainer's
  account, so that no personal address is published. A commit made by Dependabot, which proposes
  updates of pinned dependencies, carries Dependabot's own sign-off instead, and is merged only
  after the maintainer has read it.
- Continuous integration runs the tests and checks of this repository on every pull request and on
  every push to the default branch, among them the acceptance tests against the reference
  verifiers and the profiles at pinned tags and commits, and the publication scanner over the
  files and the commits.
- Strict JSON loading and canonical JSON (RFC 8785) come from `loquitur-schemas`, and signature
  checks from `cryptography`. The verdict path of the producer (from the evidence to the verdict)
  contains no AI and no network access; `tools/check_verdict_path_isolation.py` checks this.
- The producer is compared with the two reference verifiers. The maintainer wrote the producer and
  both verifiers, so their agreement is not independent evidence.
- No independent security or cryptographic review of the producer has been done.

## What it does

- Reads a directory with `canonical_input.json` and the documents the input names. It includes the
  documents in the bundle verbatim, byte for byte, and never opens, extracts or interprets their
  contents: every value a rule reads comes from `canonical_input.json`.
- Applies the rules of a pack. The rules are data; there is no code, no expression language and no
  model on the path to the verdict. The verdict follows from the reason codes the rules cite.
- Writes the bundle: canonical input, documents, the pack, the summaries, P1, manifest, sidecars,
  the receipt and the envelope. The summaries are the coverage, lineage and verification summaries,
  plus the change summary when the input has a predecessor; an initial workflow writes three. It
  builds the registry entry and the exact bytes to sign.
- Accepts a signature from the issuer's own signer and writes the signed entry. The producer holds
  no private key and links no key custody code. It checks the signature with the public key before
  it writes. It always needs the public key, from the signer's response or from `--public-key-hex`,
  and refuses without it, or when both are given and differ.
- Is deterministic: with the same inputs and the same run record, the tests show every byte it
  writes to be the same.
- Reads every JSON document with the strict loader of `loquitur-schemas`, which applies the input
  strictness rules of the specification, and writes nothing when it refuses. Each verifier has a
  loader of its own for the same rules. Tests compare the producer with the two reference verifiers
  on generated inputs; that is not a proof that it refuses everything they refuse.

## What it does not do

It does not read the contents of the documents, extract values from them or check that they state
what `canonical_input.json` says they state: the input is prepared upstream, and the producer reads
each document only to include its bytes. It evaluates no trust registry, so it never cites an
authorization code. It does not anchor, publish or run a service. It says nothing about whether a
figure is right or a document genuine, and nothing about whether a ratio is high or low. It does not
compute the freshness horizon of a verdict, nor check which parameter sets a relying party accepts:
both belong to the reader of the relying party.

Nothing ties the subject of a bundle to its evidence. No rule compares `subject.id`, which the
public `subject_ref_hash` commits to, with the identity claim the documents support (`property_ref`
or `share_class_id`), and the predecessor carries no subject: a bundle whose subject names one asset
and whose canonical input is about another is evaluated on that input like any other.

## One implementation of the profile rules

The rules of a profile have **one implementation**, this producer. The verifiers (`loquitur-verify`
and the TypeScript verifier) check the bundle, the receipt and the entry, but do not rerun the rules
of a profile. The rule vectors of `loquitur-profiles` (`tests/rule-vectors/`, copied under the same
path here) are written for a second, independent evaluator, planned in
TypeScript after protocol 0.2; until it exists the rules are evaluated by one implementation, with
public vectors. The arithmetic is defined on integers (no floating point, no decimal context, no
division, no rounding on the path of the verdict), so that a second evaluator can agree exactly.

## Versions

This repository is at version 0.1.0. Its CI reads `loquitur-protocol`, `loquitur-schemas`,
`loquitur-verify-py` and `loquitur-verify-ts` at their tags `v0.1.1`, and `loquitur-profiles` at its
tag `v0.1.0`, each held to the full commit the tag names (`.github/workflows/ci.yml`); the package
depends on `loquitur-schemas` 0.1.x. The profiles it reads (`fund_nav` release 1.0.0-preview.3 and
`property` release 1.0.0-preview.2, pack format `loquitur.policy_pack.v2`) have their own version,
the version of their rules, which says nothing about the producer; a receipt cites its major number,
1, as `policy_version`. The receipt is unchanged in shape. The producer reads a pack from a path,
and the input schema the pack pins from `input.schema.json` beside it; it ships no pack. It knows
the digest of the one release of each profile, `fund_nav` 1.0.0-preview.3 and `property`
1.0.0-preview.2: a pack that names that version is applied only with that release's digest, pinned
or not. A pack of any other version is refused unless `--pack-sha256` or `--release-index` pins it,
and a version with a label other than `-preview.N` is refused. A pack that is not a release of
`loquitur-profiles` must pass that repository's `tools/profilecheck.py` before it is pinned: the
producer refuses a pack whose members that the profile format fixes (`value_types`,
`class_precedence`, `freshness_rules`, `agreement`, and the names of the technical limits) state
anything else, and an `integer_string` claim without a range, but it does not repeat every check of
`profilecheck.py`. The drafts labelled `1.0.0`, the previews labelled `1.0.0-preview.1` and the
`fund_nav` preview labelled `1.0.0-preview.2`, never published, are retired: a pack with one of
their digests, or with one of those preview labels under any digest, is refused (`pack_retired`),
pinned or not. Whether a release has been superseded is
known from its release index: with `--release-index`, a release that the index does not mark
`current` is refused. Without it, the producer refuses only the superseded releases it lists itself,
and this version lists none, because each profile has one release; a release superseded after this
version is applied unless the index is given.

The canonical input names its parameter set (`parameter_set`); every number a rule uses comes from
that set. A missing member is refused (`input_shape`), and a name that is not a set of the pack,
byte for byte, is refused (`parameter_set_unknown`). The input is checked against the input schema
before any rule runs (the producer's own validator of the closed keyword subset, `inputschema.py`).
The set is bound by the receipt through the manifest, and the verification summary records it in
`policy_surface`. Its member `material_change_detected` is `true` or `false`, and `null` when there
is a predecessor and a value to compare is missing or cannot be read; without a predecessor it is
`false`.

## Installation

You need Python 3.11 or newer, git, and network access to download `cryptography` and `rfc8785` when
they are not cached. `loquitur-schemas` is not on PyPI, so it is installed from a clone first. The
project publishes none of its packages to a package index: a package found on PyPI or another index
under the name `loquitur-schemas`, `loquitur-verify` or `loquitur-produce` is not one of the
project's. Installing `loquitur-schemas` from its clone before the producer, as below, means pip
finds the dependency already installed and does not look that name up. In an empty directory, with
a checkout of this repository in it as `loquitur-producer`:

```bash
git clone --branch v0.1.1 https://github.com/loquitur-dev/loquitur-schemas.git
git clone --branch v0.1.1 https://github.com/loquitur-dev/loquitur-verify-py.git
python -m pip install ./loquitur-schemas
python -m pip install ./loquitur-verify-py ./loquitur-producer
loquitur-produce --version
loquitur-verify --version
```

`loquitur-verify-py` installs `loquitur-verify`, the Python verifier the quickstart below runs. The
producer does not need it.

## Quickstart

`<evidence-dir>` holds `canonical_input.json` and the documents it names. `policy-pack.json`,
`input.schema.json`, `index.json` and `evidence-model.md` are the files of a profile release of
`loquitur-profiles` (`profiles/<asset_type>/<version>/` and `profiles/<asset_type>/index.json`); the
input schema is read from beside the pack.

```bash
loquitur-produce new-salt --out salt.txt     # 32 random bytes; keep the file secret
loquitur-produce build --evidence <evidence-dir> --pack policy-pack.json \
    --release-index index.json --evidence-model evidence-model.md \
    --issuer-id issuer_example --issuer-key-id key-1 --salt-file salt.txt --out out --zip
# take out/signing-request.json to the signer, bring back its response, then:
loquitur-produce finish --out out --signature response.json
loquitur-verify out/bundle --registry-entry out/registry_entry.json
```

`loquitur-verify` reads the directory `out/bundle` and the archive `out/bundle.zip`. The TypeScript
verifier, `@loquitur/verify`, reads directory bundles only: give it `out/bundle`, not
`out/bundle.zip`.

## Usage

`build` writes `out/bundle`, `out/bundle.zip` (with `--zip`), the unsigned entry, the signing
request and a run record. `build --replay out/run-record.json` reproduces a run byte for byte. It
refuses, and writes nothing, if the inputs, the salt or any option the run record holds changed
(`--zip` included), if the pack, the notes, the producer version or the vocabularies differ from the
recorded ones, or if the bundle or the unsigned entry would differ from the recorded digests, as
they do when an id of the record was edited. Every member of the record is compared with its type,
so `0` is not `false`. A record of another format, with an id of another form or with a member a
run does not record is refused too.

`build --fail-on WARN|REVIEW|FAIL` (default `none`) makes `build` exit 1 when the verdict is that
level or worse. The output is written all the same, and the command prints a `fail-on:` line on
standard error.

An `asset_type` or a `workflow` that the producer's registered vocabulary does not hold is refused
(`vocabulary_value_unknown`). `build --allow-unknown-vocabulary` builds the bundle all the same, and
then the bundle, the receipt and the entry cite `VOCABULARY_VALUE_UNKNOWN`, of severity `review`,
with a context that names the member, the value and the vocabulary held: such a run is a review,
never a plain pass.

Exit codes:

- `0`: done; the output is written.
- `1`: refused; nothing is written, and standard error starts with `refused:`. A file named on the
  command line that is missing, cannot be read, or is above 20 MiB is refused too, the salt file
  included. With `--fail-on`,
  also a verdict at or above the threshold; then the output is written and standard error carries a
  `fail-on:` line.
- `3`: internal error of the producer, a defect and not a refusal; nothing is written, and standard
  error starts with `internal error:`.
- `5`: host failure on the output side, for example an output directory that cannot be written.
- `64`: malformed command line.

`loquitur-produce --help` and `loquitur-produce <command> --help` list every option.

### The signature response

`out/signing-request.json` carries `request_schema` (`loquitur.produce.signing_request.v1`), the
algorithm and key type, the `key_id`, the exact bytes to sign as `message_hex`, their SHA-256 as
`digest_hex`, and a readable `preview` of the entry. The signer signs the SHA-256 of the message
once (a signer that takes a digest signs `digest_hex` as given and does not hash it again). `finish
--signature` reads a JSON object with these members and no others:

- `response_schema`: `loquitur.produce.signature_response.v1`; required;
- `key_id`: the `key_id` of the request; required;
- exactly one of `signature_hex`, the compact `r || s` in 128 lowercase hexadecimal characters, and
  `signature_der_hex`, a DER `ECDSA-Sig-Value` in lowercase hexadecimal; a high-S value is turned
  into its low-S twin;
- `digest_hex`: optional; when present it must equal the request's `digest_hex`. A member written
  as `null` is present, and is refused here as in the other members;
- `public_key_hex`: optional, the uncompressed SEC1 key (`04` and 128 lowercase hexadecimal
  characters); without it `--public-key-hex` is required.

For example:

```json
{
  "response_schema": "loquitur.produce.signature_response.v1",
  "key_id": "key-1",
  "signature_hex": "<128 lowercase hexadecimal characters>",
  "public_key_hex": "04<128 lowercase hexadecimal characters>"
}
```

A response with another or no `response_schema`, or with any other member, is refused.

## Tests

From the directory that holds the clones of the installation:

```bash
python -m pip install ./loquitur-schemas
python -m pip install -e "./loquitur-producer[dev]"
cd loquitur-producer
pytest
```

Without the variables below, the tests that need the sibling repositories are skipped, and each says
why; a test that cannot run is counted as skipped, never as passed. The full suite needs:

- `LOQUITUR_REF_DIR`: a directory holding `loquitur-protocol`, `loquitur-schemas`,
  `loquitur-verify-py` and `loquitur-verify-ts`, each at `v0.1.1`, with `loquitur-verify-py`
  installed in the environment and `loquitur-verify-ts` built (`npm ci && npm run build` in its
  directory, which needs Node.js);
- `LOQUITUR_PROFILES_DIR`: a checkout of `loquitur-profiles`;
- `LOQUITUR_EXTRA_PYTHONS`: other interpreters, separated by the path separator of the host (`;` on
  Windows, `:` elsewhere), each with `loquitur-schemas` and `cryptography` installed; the
  determinism test runs the producer from `src` under each and compares the bytes.

The checks the CI runs besides the tests are listed in `CONTRIBUTING.md`.

## Compatibility

- **Python:** 3.11 or newer. The suite is run on 3.11, 3.12, 3.13 and 3.14.
- **Platforms:** continuous integration runs the suite on Linux only (`.github/workflows/`). The
  maintainer also runs it on Windows, with no published record of those runs. macOS is not tested.
- **Dependencies:** `loquitur-schemas` (0.1.x) and `cryptography`.

## Release files

A release is a draft GitHub release made by `.github/workflows/release.yml` from a signed tag: the
sdist, the wheel, a CycloneDX SBOM and `SHA256SUMS`. Each file carries a provenance attestation,
made only for a pushed tag, never by a dry run. To check one, pin the tag and the workflow as well
as the repository:

```bash
gh attestation verify loquitur_produce-0.1.0-py3-none-any.whl --repo loquitur-dev/loquitur-producer \
    --source-ref refs/tags/v0.1.0 \
    --signer-workflow loquitur-dev/loquitur-producer/.github/workflows/release.yml
```

The attestation says which workflow built the file from which tag; it says nothing about whether
the producer is right. The tag's signature is checked in a clone with `git tag -v` against
[`allowed_signers`](allowed_signers);
[`docs/maintainers/releasing.md`](docs/maintainers/releasing.md) says how a release is made and
checked.

## Links

- Specification: [`loquitur-protocol`,
  `docs/specification/`](https://github.com/loquitur-dev/loquitur-protocol/tree/v0.1.1/docs/specification)
- The code: [`docs/README.md`](docs/README.md); the layout and the tools:
  [`docs/maintainers/REPOSITORY_LAYOUT.md`](docs/maintainers/REPOSITORY_LAYOUT.md)
- Security policy: [`SECURITY.md`](SECURITY.md)
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md),
  [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- Stability: [`STABILITY.md`](STABILITY.md)
- Releases: [`docs/maintainers/releasing.md`](docs/maintainers/releasing.md)

## License

Licensed under either of

- the Apache License, Version 2.0,
  [`LICENSE-APACHE`](https://github.com/loquitur-dev/loquitur-producer/blob/main/LICENSE-APACHE),
  or
- the MIT License,
  [`LICENSE-MIT`](https://github.com/loquitur-dev/loquitur-producer/blob/main/LICENSE-MIT),

at your option. The license covers the code, the JSON documents, the test fixtures, the rule
vectors, the tools and the tests. The two evidence models under `tests/fixtures/` are copies of
files of `loquitur-profiles` and keep their license, CC BY 4.0, as
[`NOTICE`](https://github.com/loquitur-dev/loquitur-producer/blob/main/NOTICE) states.

Patents: the Apache License, Version 2.0 includes a patent license from each contributor (its
section 3). The MIT license contains no express patent license, so a recipient who chooses MIT
does not receive that patent license. The project makes no patent commitment beyond the licenses
themselves.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this repository, as defined in the Apache License, Version 2.0, is dual licensed as above, without
any additional terms or conditions, and carries the Developer Certificate of Origin sign-off that
[`CONTRIBUTING.md`](https://github.com/loquitur-dev/loquitur-producer/blob/main/CONTRIBUTING.md)
describes.
