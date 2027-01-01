# Repository layout

`loquitur-producer` is the repository of the reference producer of Loquitur evidence bundles, the
package `loquitur-produce`. It is not a verifier, not a registry service, not a signer and not a
repository of policy packs: the packs are released in `loquitur-profiles`.

```text
loquitur-producer/
├─ .github/workflows/           # ci.yml: the checks of every push, pull request and tag;
│                               # release.yml: the release build from a version tag
├─ .github/dependabot.yml       # updates of the actions the workflows use
├─ .github/ISSUE_TEMPLATE/      # issue forms; PULL_REQUEST_TEMPLATE.md beside it
├─ src/loquitur/produce/        # the package (docs/README.md describes its modules)
├─ tests/                       # the suite; tests/fixtures/ holds the synthetic evidence and packs,
│                               # tests/rule-vectors/ the rule vectors of loquitur-profiles
├─ tools/                       # the checks below
├─ docs/README.md               # the modules and what each holds
├─ docs/maintainers/            # maintainer documentation: releasing and this layout
├─ pyproject.toml               # the build, the dependencies and the tool settings
├─ MANIFEST.in                  # what the sdist leaves out: the tests and the tools, which need a checkout
├─ .gitignore  .gitattributes   # ignored files; byte-exact line endings for the files the tests hash
├─ README.md  CHANGELOG.md  SECURITY.md  CONTRIBUTING.md  STABILITY.md
├─ GOVERNANCE.md  CODE_OF_CONDUCT.md  LICENSE-APACHE  LICENSE-MIT  NOTICE
├─ REUSE.toml  LICENSES/        # the copyright and license of every file, in the REUSE 3.3 format
└─ allowed_signers              # the public key that signs release tags (releasing.md)
```

## Tools

- `tools/check_verdict_path_isolation.py`: the verdict path imports no network, process or model
  code, and a build, the write of its output and `finish` run with no network access.
- `tools/scan_publication.py`: the tracked files and, with `--history` or `--range`, the commits:
  key and salt material, local paths, personal addresses, internal notes, overstating words, work
  files, and the commit rules (one sign-off by the author, no merge commit, no co-author trailer).
  The same file, byte for byte, is carried by the other repositories that use it.
- `tools/check_dist.py`: the built wheel and sdist: contents, version, changelog heading, no key
  material, and no test or tool in the sdist.
- `tools/sbom_requirements.py`: the requirements of the release SBOM environment, less the local
  wheels.
- `tools/make_profile_examples.py`: writes, or with `--check` compares, the worked examples of a
  `loquitur-profiles` checkout (`docs/design/examples/`), each a run of this producer with fixed
  ids and salt; `tests/test_profile_examples.py` rebuilds them byte for byte.

`CONTRIBUTING.md` lists the commands that run them.

## Sibling repositories

The producer needs `loquitur-schemas`, which is on no package index, installed from a clone. The
full suite also reads `loquitur-protocol`, `loquitur-schemas`, `loquitur-verify-py` and
`loquitur-verify-ts` from the directory `LOQUITUR_REF_DIR` names, and `loquitur-profiles` from
`LOQUITUR_PROFILES_DIR`; without them their tests are skipped and say so. The README, "Tests",
gives the versions and the install order.
