# Plugdeck

A Rust web hub for small self-hosted tools: a password-protected home page with a notes module, an agents module and a download module, on SQLite.

Plugdeck is retired. Its modules now live in separate services, so new deployments do not use it. The repository is kept for history and migration reference.


## Layout

- `src/main.rs`: The server, the sign-in, the command-line subcommands and most of the modules' pages.
- `src/modules.rs`: The module list and the routes that the home page builds from it.
- `src/db_migrations.rs`: The SQLite schema versions.
- `src/codex_reset_ledger.rs`: The ledger of usage-reset credits, with its tests.
- `src/page.css`: The stylesheet, included in the binary.
- `scripts/mbx`: A shell script that loads the settings file named by `PLUGDECK_ENV_FILE`.
- `systemd/plugdeck.service`: An example unit file.
- `docs-security.md`: The security notes and the public-audit command.


## Status

| Check                                 | Linux | macOS | Windows |
|---------------------------------------|-------|-------|---------|
| `cargo test --locked` (20 tests)      | Y     | N     | N       |
| `cargo fmt --check`                   | N     | N     | N       |
| `cargo run -- audit-public`           | N     | N     | N       |
| `plugdeck serve` in a browser         | N     | N     | N       |

N: not run there. The first build compiles every dependency, so it is not a two-minute check; the test run above was done once, from a clean build directory outside the repository. The server was not started.


## Use

Plugdeck reads its settings from environment variables. Keep them in a file that git ignores.

| Variable | Default | Does |
|----------|---------|------|
| `PLUGDECK_PASSWORD_HASH` | none | The sign-in password as an Argon2 hash. Required, unless `PLUGDECK_AUTH_DISABLED=1`. |
| `PLUGDECK_COOKIE_SECRET` | random per start | At least 32 bytes, as hex. |
| `PLUGDECK_BIND` | `127.0.0.1:8789` | The address and port to listen on. |
| `PLUGDECK_DB` | see `Config::from_env` | The SQLite file. |
| `PLUGDECK_LINKS_FILE` | none | A TOML file of `[[link]]` entries for the home page. |

```sh
cargo run -- hash-password --stdin       # reads the password from standard input
PLUGDECK_PASSWORD_HASH='$argon2id$...' cargo run -- serve
```

Other subcommands:

- `audit-public`: checks the tracked files for private paths, secret markers and private addresses. `--install-hook` adds it as a Git hook.
- `mbx`: runs the agent-slot helper.

A links file looks like this:

```toml
[[link]]
name = "Example forge"
url = "http://127.0.0.1:3000"
category = "Code"
description = "A Git forge on this machine."
```


## Build

Rust, edition 2024. SQLite is bundled, so no system library is needed. A release build for a service:

```sh
cargo build --release
cargo test --locked
```

`docs-security.md` lists the rules for publishing: bind to a private address, keep local config, databases and downloads out of Git, and store the password as a hash.


## License

MIT, see `Cargo.toml`.
