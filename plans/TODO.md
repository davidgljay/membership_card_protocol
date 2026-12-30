# TODO

Cross-cutting follow-ups that don't belong to one plan.

## ~~Rename `master` identifiers to `primary` in code~~

> **Done 2026-12-11** as step 1.1a (D22), in PR 36.

## Add domains (DNS) back to the press-hosted registry

> Added 2026-12-30. Applies only if option H in `plans/chain-risk-decision.md` goes ahead.

`specs/press_registry.md` leaves domains out of the first version. Before it could replace the registry contract, it needs all eight domain operations (`object_specs/registry_contract.md` §4.17–4.24): registering, deregistering and clearing a domain; setting and removing policy addresses, including by governance; fraud flags and suspensions; and setting the DNS governance policy. Also decide whether domains keep their own committee.
