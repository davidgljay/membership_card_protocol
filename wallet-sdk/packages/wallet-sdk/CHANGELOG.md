# Changelog

## Unreleased (dev)

- Republish so the `next` build depends on the app-sdk build it was tested
  against. `0.0.1-dev.903977d.1797362744` declared app-sdk
  `0.0.1-dev.befc78a.1797356518`, which has no `obliviousFetch`, because
  `npm view app-sdk@next` still returned the previous build right after
  app-sdk was published. The publish script now records each version it
  publishes and dependents published later in the same run use it.
