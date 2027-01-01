# fund_nav fixtures

`policy-pack.json`, `evidence-model.md`, `input.schema.json` and `index.json` are the files of the
`fund_nav` release 1.0.0-preview.3 of the `loquitur-profiles` repository, copied byte for byte: the
pack has the JCS digest
`sha256:a379c92ce507ad7fd428b61b477c28db893ee20b1c1d24af3978f25c984f7afc`
and the evidence model the digest
`sha256:8b70b4e560aa1dfe766372811403a06ed8542f38748b7927eda8d740736ed6be`,
as the release index lists them, and the tests check both. `e1` and `e2.canonical_input.json` are
the canonical inputs of the rule vectors `end_to_end/fund_nav_initial` and
`end_to_end/fund_nav_update` of that release, whose `tests/rule-vectors/` is copied into this
repository under the same path. All data is invented.
