## Scope of the fork change

Target the wasm branch in wasys-dev/FEX. Follow the contributor rules in AGENTS.md. Preserve upstream ownership and keep Wasm backend implementation in wafex.

## Companion validation in wasys-dev/wafex

- [ ] Link a draft wafex PR that pins External/FEX to the exact candidate commit.
- [ ] Record the FEX head and the wafex test merge SHA.
- [ ] Link the host, V8 and snapshot results in that PR.
- [ ] After integration, update and retest the final gitlink if the merge changes the commit.

The companion PR owns the compatibility checks. A passing upstream build alone does not establish compatibility.
