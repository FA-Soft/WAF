# Signature packs

`pack.json` is the source of the signature pack FA-Soft publishes (step 69). Signatures have the shape of the built-in
ones (`src/Waf.Engine/Detection/AttackSignatures.cs`): an id (not starting with `custom-`, not used by a built-in
signature), a category (an existing one or `Custom`), a pattern for the non-backtracking regex engine, matched against
the normalized value (decoded, lower case), a description, a severity, a level and `Urgent` (block at once instead of
after the test period).

To publish a new pack:

1. Add or change signatures and raise `Version` (e.g. `2026.12.2`); describe the change in `Changelog`.
2. Open a pull request. CI runs `SignaturePackSourceTests`: every pattern must be valid and must not flag any value
   of the normal-traffic corpus (`tests/Waf.DetectionTests/Corpus/benign`).
3. After merging, push a tag `signatures-<version>` (or run the "Signature pack" workflow). It runs the same tests,
   signs the pack with the `WAF_SIGNATURE_KEY` secret (`wafctl signatures sign`) and uploads `signatures.json` and
   `signatures-<version>.json` to the `signatures` release, where gateways with updates switched on download it.

The private key never leaves the `WAF_SIGNATURE_KEY` secret; gateways only have the public key
(`SignaturePackKeys.Production`). See docs/security-review.md.
