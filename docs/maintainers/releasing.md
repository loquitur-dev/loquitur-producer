# Releasing

A release of `loquitur-produce` is built by
[`.github/workflows/release.yml`](../../.github/workflows/release.yml) from a version tag. The
workflow creates the GitHub release as a draft; the maintainer checks the draft and publishes it by
hand. Nothing in this repository publishes a release, and nothing uploads to a package index.

## Tag rules

- A release tag is `vX.Y.Z`, three numbers and nothing else. The workflow runs on no other tag.
- It is annotated and signed with the maintainer's key:
  `git tag -s vX.Y.Z -m "loquitur-produce X.Y.Z"`. The key is registered as a signing key of the
  maintainer's GitHub account, so GitHub marks the tag verified; the workflow refuses a lightweight
  tag, an unsigned one, and one GitHub does not mark verified.
- It points at a commit of the default branch whose `pyproject.toml` declares `X.Y.Z` (the tests
  hold `__version__` of `src/loquitur/produce/__init__.py` to the same) and whose `CHANGELOG.md`
  has a section headed `## [X.Y.Z] - YYYY-MM-DD` with a real date. `tools/check_dist.py` refuses
  a tag that is not `v` and that version, and the placeholder `(date set at publication)`.
- A pushed release tag is never moved or deleted. A mistake is fixed by a new version.

## What the workflow does

On a pushed tag:

1. `verify` asks GitHub whether the tag is annotated, points at the commit the run checked out and
   carries a signature GitHub verifies, and checks in the clone that the commit is on the default
   branch.
2. `ci`, after `verify`, runs every job of
   [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) on the tagged commit, the
   acceptance job with the reference verifiers and the profiles among them, and the publication
   scanner over every commit reachable from the tag.
3. `build`, after both, builds the sdist and the wheel with the pinned `build`, a fixed
   `SOURCE_DATE_EPOCH` and `PYTHONHASHSEED`, checks them with `tools/check_dist.py` against the
   tag, writes a CycloneDX SBOM of an environment holding the wheel, installed from local files
   only, and writes `SHA256SUMS` over the files.
4. `attest`, after `build`, checks out nothing and installs nothing. It checks the files against
   `SHA256SUMS` and attests the provenance of each of them with GitHub artifact attestations.
5. `release`, after `build` and `attest`, checks the files against `SHA256SUMS` again and creates
   the draft release with the files attached.

Every action is pinned by a full commit SHA, with its tag in a comment. The workflow grants no
permission by default; `attest` alone may request an OIDC token and write attestations, and
`release` alone may write the repository's contents. Every other job may only read the repository.

A dry run is started by hand (`workflow_dispatch`) on a branch; `verify` refuses one started on a
tag, since a tag is released by pushing it. It builds, checks and sums the same files and keeps them
as an artifact of the run; it attests nothing and creates no release.

## The first publication

The repository the work was done in is never pushed: its history holds drafts and commits that were
never reviewed for publication. The public repository starts from **one commit** whose tree is
exactly the reviewed tree.

1. The reviewed tip is a commit `R` of the working repository whose tree was reviewed and whose
   checks pass (the tests with the sibling repositories,
   `python tools/check_verdict_path_isolation.py`, `python tools/scan_publication.py`).
2. A new, empty directory receives that tree and nothing else:

   ```bash
   git init -b main PUBLIC
   git -C WORK archive R | tar -x -C PUBLIC
   ```

   No file of the repository carries the `export-ignore` attribute, so the archive holds every
   tracked file; the comparison of step 4 would show one that is missing.
3. The tree is committed once, authored and committed by the maintainer, with exactly one sign-off
   of the same identity and no other trailer:

   ```bash
   cd PUBLIC
   git add -A
   git -c user.name="Andrea Venè" -c user.email="159710238+anvendev@users.noreply.github.com" \
     commit -s -m "Add loquitur-producer 0.1.0"
   ```

4. Before anything is pushed:

   ```bash
   git rev-list --count HEAD                      # prints: 1
   python tools/scan_publication.py --history     # no finding over that one-commit history
   test "$(git rev-parse HEAD^{tree})" = "$(git -C WORK rev-parse R^{tree})"
   ```

   Equal tree ids mean the same paths, the same bytes and the same modes as the reviewed tip.
5. Only then is the remote of the public repository added and `main` pushed; `PROFILES_COMMIT` is
   set as the next section says before the release tag. The working repository keeps its own
   history, and no commit of it is pushed.

## Before the first release tag

The acceptance job reads `loquitur-profiles` at the tag `PROFILES_TAG` under the canonical account,
`loquitur-dev`, and compares the commit the tag names with `PROFILES_COMMIT` of `ci.yml`. So
`loquitur-profiles` is published and tagged first, and `PROFILES_COMMIT` is set to the commit its
tag names, in the last commit before the tag of this repository.

## How a third party checks a release

With the [GitHub CLI](https://cli.github.com/), for the release `vX.Y.Z`:

```bash
gh release download vX.Y.Z --repo loquitur-dev/loquitur-producer --dir loquitur-produce-X.Y.Z
cd loquitur-produce-X.Y.Z
sha256sum -c SHA256SUMS
gh attestation verify loquitur_produce-X.Y.Z-py3-none-any.whl --repo loquitur-dev/loquitur-producer \
  --signer-workflow loquitur-dev/loquitur-producer/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
```

The same `gh attestation verify` line, with the file name changed, checks the sdist, the SBOM and
`SHA256SUMS`. Every command names the workflow, the tag and a GitHub-hosted runner: a file of the
same bytes built by a dry run on a branch is never attested, and an attestation made from a branch
does not name the tag.

## What is not claimed

- An attestation shows where a file was built: which repository, workflow, commit and tag produced
  it on a GitHub-hosted runner. It says nothing about whether the producer is right.
- `SHA256SUMS` sits beside the files it sums. It detects a damaged download, not a substituted
  one; the attestations are what tie the files to this workflow.
- The SBOM lists the environment the build job installed the wheel into, with the dependency
  versions pip resolved during that run. It is an inventory, not a statement about
  vulnerabilities.

## The tag signing key

Release tags are signed with an SSH key of type Ed25519. Git signs and checks tags with SSH keys
(`gpg.format ssh`), and GitHub marks a tag verified when the key is registered as a signing key of
the tagger's account, so checking a tag needs OpenSSH and no separate keyring. Ed25519 is the
default key type of `ssh-keygen` since OpenSSH 9.5; its keys are short and its signatures
deterministic.

The public key is in [`allowed_signers`](../../allowed_signers) at the root of the repository, in
the format `ssh-keygen -Y verify` reads, with the fingerprint
`SHA256:4WAMelc+PPO06QWEHksu8jL1ws8VugHQGB9lBaq8/Fg`. The same file is in each Loquitur repository
whose release tags are signed. A tag is checked in a clone with:

```bash
git -c gpg.ssh.allowedSignersFile=allowed_signers tag -v vX.Y.Z
```

A copy of `allowed_signers` taken from the same clone as the tag shows only that the two agree.
Compare the fingerprint with the one in another repository of the project, or with the key GitHub
lists for the maintainer's account, before relying on it.

### If the signing key is compromised

1. The maintainer removes the key from the signing keys of the GitHub account, so that a new tag
   signed with it is no longer shown as verified. GitHub keeps the verification it recorded when
   an earlier tag or commit was pushed, so tags made before the removal may still show as
   verified: the list of step 3 is what a reader relies on.
2. The maintainer announces the compromise on loquitur.dev and in a security advisory on each
   repository, with the date from which the key is no longer trusted and the fingerprint of the key.
3. The announcement lists every release tag signed with the key, in every repository, and says
   for each whether it was made before that date.
4. A new key is added to `allowed_signers` of every repository, in a commit that names both
   fingerprints. The old key stays in the file with the option `valid-before="YYYYMMDD"`, the date
   from which it is no longer trusted, so that `git tag -v` still checks the tags made before that
   date. Git compares that date with the date the tag states, which whoever signs the tag chooses,
   so the option does not prove when a tag was made: the list of step 3 is what tells a reader
   which tags to trust.
5. Tags are never moved, deleted or signed again: a release whose tag is in doubt is followed by a
   new patch release signed with the new key, and the changelog says why.
