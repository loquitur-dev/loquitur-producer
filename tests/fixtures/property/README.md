# property fixtures

`policy-pack.json`, `evidence-model.md`, `input.schema.json` and `index.json` are the files of the
`property` release 1.0.0-preview.2 of the `loquitur-profiles` repository, copied byte for byte: the
pack has the JCS digest
`sha256:5ac52265a05cb2d6122231e6f46925b074d8c6b03cd68fdef441c57072188bed`
and the evidence model the digest
`sha256:d168b64a2cb4bee138caa667a2189a25aaf8d89ff9d0c308d33e2f1a4acf020b`,
as the release index lists them, and the tests check both. `p1.canonical_input.json` is the input of
the rule vector `end_to_end/property_pre_listing` (a pre-listing that passes), `p2` that of
`parameter_sets/just_outside_93_days` (a review whose rent roll is in the warning band) and `p3`
that of `end_to_end/property_review` without its title extract and the entries that cite it (a
review with a required class missing). All data is invented.
