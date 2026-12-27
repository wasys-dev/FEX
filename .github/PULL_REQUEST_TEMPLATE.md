## Scope of the fork change

Target the wasm branch in wasys-dev/FEX. Keep fork-only contributions separate from upstream submissions. Preserve upstream ownership and keep Wasm backend implementation in wafex.

## Wasm fork compatibility

The fork tests the proposed FEX merge against a fixed wafex revision and archives both revisions. For changes that also need a new backend revision, include the following companion validation in wasys-dev/wafex.

- [ ] Link a draft wafex PR that pins External/FEX to the exact candidate commit.
- [ ] Record the FEX head and the wafex test merge SHA.
- [ ] Link the host, V8 and snapshot results in that PR.
- [ ] After integration, update and retest the final gitlink if the merge changes the commit.

Keep the upstream contribution policy separate. This testing flow targets wasys-dev only.
