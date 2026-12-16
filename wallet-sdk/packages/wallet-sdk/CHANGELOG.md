# Changelog

## Unreleased (dev)

- **Breaking:** the SDK no longer returns display copy; the wallet app writes
  every sentence the holder sees (approved by David 2026-12-16).
  `NotaryConsent.disclosures` is now `NotaryDisclosure[]`, a discriminated
  union on `code` (`participation_visible_to_operator`,
  `single_operator_quorum`, `derived_card_expiry_only`, `who_can_end`,
  `sealed_link`, `batched_issuance`, `derived_card_reveals`) carrying the
  values each fact needs. `program` for a non-allowlisted program is
  `{ allowlisted: false }` (no `label`). `CUSTOM_PROGRAM_LABEL` and
  `PARTICIPATION_DISCLOSURE` are removed. `completeDeviceAddAsTarget`'s
  `'waiting'` outcome has no `message`; `'gone'` keeps `message` as the
  service's own error text, `''` when there is none.

- Republish so the `next` build depends on the app-sdk build it was tested
  against. `0.0.1-dev.903977d.1797362744` declared app-sdk
  `0.0.1-dev.befc78a.1797356518`, which has no `obliviousFetch`, because
  `npm view app-sdk@next` still returned the previous build right after
  app-sdk was published. The publish script now records each version it
  publishes and dependents published later in the same run use it.
