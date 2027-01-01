# Contributing to loquitur-producer

**Role:** Evidence producer  
**Status:** alpha preview contributor guide.

## Contribution discipline

Contributions should be small, reviewable, and limited to this repository's owned surface. Do not
use this repository to introduce runtime behavior another repository owns, private evidence
material, unrelated package code, or undocumented public claims.

A good contribution states:

1. what repository-owned surface changes;
2. whether any public claim changes, or any byte the producer writes;
3. what public/private boundary risk was considered;
4. what checks were run;
5. what remains unverified.

## Boundary rules

Do not add:

- private evidence bundles;
- real issuer material, or third-party material whose license does not permit redistribution;
- credentials, tokens, headers, cookies, API keys, private keys, salts, or private URLs;
- unsupported claims of readiness, external review, legal truth, finality or valuation correctness;
- policy packs (they live in `loquitur-profiles`; only test fixtures live here);
- code, routes or runtime internals that another repository owns.

## Local checks

```bash
python -m pip install ../loquitur-schemas   # a clone at v0.1.1 beside this one; not on PyPI
python -m pip install -e ".[dev]"
ruff check src tests tools
ruff format --check src tests tools
mypy
pytest -q
python tools/check_verdict_path_isolation.py
python tools/scan_publication.py            # the tracked files
python tools/scan_publication.py --history  # and every commit reachable from HEAD
```

Tests that need the sibling repositories read them from the directories named by
`LOQUITUR_REF_DIR` and `LOQUITUR_PROFILES_DIR`; without them those tests are skipped and say so.

## Contributions during the preview

External contributions start with an issue. A pull request is welcome under the Developer
Certificate of Origin when it is tied to an issue the maintainer has accepted. A normative change
to the protocol goes through the LCP change-proposal register of `loquitur-protocol`,
`docs/change-proposals.md`.

## Merging

Pull requests are merged with **"Rebase and merge" only**, Dependabot's included. The commits land
on `main` as they were checked, each with its own author and one sign-off. GitHub's other two
buttons write a commit nobody checked: "Create a merge commit" writes one with no sign-off, and
"Squash and merge" repeats the author's sign-off once per commit and adds a co-author trailer for
each other author. The sign-off job and the publication scanner of CI refuse each of them with a
message that says so, on a push to `main` and, because a tag is checked over its whole history, for
every later release. The checks stay strict, so the merge method follows them: "Allow merge
commits" and "Allow squash merging" are turned off in the repository settings (Settings, General,
Pull Requests), and "Allow rebase merging" is kept. A pull request whose commits should be
combined is squashed by its author before the merge, each resulting commit signed off once.

## Developer Certificate of Origin

Contributions are made under the Developer Certificate of Origin 1.1
(https://developercertificate.org/). Every commit, the maintainer's own included, carries one
sign-off line whose name and address match the commit's author, and CI checks every commit of a
push or pull request for it. One exception: Dependabot signs off its commits as
`dependabot[bot] <support@github.com>`, not with its author address, so the sign-off job does not
hold to the rule a commit whose author, name and address together, is
`dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>`; the publication scanner
still reads its message for keys, tokens, secrets, email
addresses and local paths. Git does not authenticate an author, so the
maintainer reads each such pull request and checks that it comes from Dependabot before it is
merged. `git commit -s` adds the line:

```
Signed-off-by: Your Name <your.email@example.com>
```

The sign-off certifies that the contributor wrote the change or otherwise has the right to submit
it under the licenses of this repository. There is no separate contributor agreement.

## License

This repository is licensed under either of the Apache License, Version 2.0
([`LICENSE-APACHE`](LICENSE-APACHE)) or the MIT License ([`LICENSE-MIT`](LICENSE-MIT)), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this repository, as defined in the Apache License, Version 2.0, is dual licensed as above, without
any additional terms or conditions. Every contribution carries the sign-off described in
[Developer Certificate of Origin](#developer-certificate-of-origin).
