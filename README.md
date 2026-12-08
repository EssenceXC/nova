# Nova

Package manager of [Favor Linux](https://github.com/EssenceXC/favor-linux):
TOML recipes, built from source in a bubblewrap sandbox, transactional
install with journal, recovery and rollback, signed recipe repositories,
optional official upstream binaries.

The specification lives in the Favor Linux repository under `docs/`
(`nova-cli.md`, `recipe-format.md`, `package-format.md`,
`kernel-and-boot.md`, …); where code and docs disagree, the docs win and
are updated.

## Layout

| Path | Content |
|---|---|
| `crates/nova-recipe` | recipe schema, parser, `vercmp`, `${var}` substitution, lint |
| `crates/nova-core` | fetch + sha256/PGP verify, extraction, bubblewrap build sandbox, packaging, install DB, transactions, journal, recovery, rollback, resolver, kernel builds and boot state |
| `crates/nova` | the `nova` CLI and `nova-kernel` (also run as `nova-bootok`) |

## Build and test

```sh
cargo build --release --locked        # target/release/{nova,nova-kernel}
cargo test --workspace
```

The test `shipped_recipes_only_have_the_known_warnings` lints Favor's
recipes. It looks for them in `$FAVOR_RECIPES`, else in a `favor-linux`
checkout next to this one, and is skipped when neither exists:

```sh
FAVOR_RECIPES=../favor-linux/recipes cargo test --workspace
```

The bootstrap (`favor-linux/bootstrap/stage1.sh`) builds a static musl
`nova` from this repository.

## License

Not decided yet (see the Favor Linux `PLAN.md`).
