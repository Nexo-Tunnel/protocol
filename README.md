# protocol (`nexo-proto`)

Shared wire protocol for the Nexo suite: tunnel token format, agent
authentication frame, stream kind/open header and secret hashing.

Used by `nexo-agent`, `nexo-edge` and `nexo-api` as a pinned git dependency.
Publish a `vX.Y.Z` tag so services can depend on an immutable revision.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```
