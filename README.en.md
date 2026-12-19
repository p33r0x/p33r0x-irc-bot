# p33r0x-irc-bot

> Русская версия: [README.ru.md](README.ru.md)

Build status: [![CI](https://github.com/p33r0x/p33r0x-irc-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/p33r0x/p33r0x-irc-bot/actions/workflows/ci.yml)

The p33r0x IRC rendezvous bot (PLAN §5.8): a public IRC channel as a
low-infrastructure peer catalog. The bot joins a channel, stores the
`!p33r0x-seed` announcements in SQLite and answers the `!p33r0x-list`
queries by private message (`!p33r0x-peer` lines + `!p33r0x-end`), so the
list is not exposed in the channel.

By default the bot works in the **#p33r0x** channel on the
**irc.libera.chat** network (server and channel are configurable — see
the Configuration section below).

The bot is a **candidate catalogue**: it does not authenticate peers and
does not sign answers — trust in a node is established by the fingerprint
check in the p33r0x handshake (PLAN §3.4). Announcements carry no signature
by design.

## Message protocol

| Direction | Message |
|---|---|
| client -> channel | `!p33r0x-seed <node_id_hex64> <ts_ms> <host> <port>` — announce |
| client -> channel | `!p33r0x-list` — query the catalog |
| bot -> client (PM) | `!p33r0x-peer <node_id_hex64> <host> <port>` — one entry |
| bot -> client (PM) | `!p33r0x-end <count>` — end of the list |

The client side of this protocol lives in the core library
(`core/bootstrap/irc.h`: the format functions + the `irc_discover` client),
so both sides share one source of truth.

## Building

Requirements: CMake >= 3.28, a C++20 compiler, the **p33r0x core** library
(`p33r0x::core` CMake package), SQLite3, yaml-cpp, GoogleTest (tests),
doxygen (optional, for the `doc` target).

The core is found via its native CMake package. For a system-wide install
nothing special is needed; for a staged/local core install point
`CMAKE_PREFIX_PATH` at it:

```sh
# one-time: install the core to a local prefix (or system-wide)
cmake --install <p33r0x>/build/release --prefix ~/devel/p33r0x-core-prefix

# configure + build + test the bot
cmake --preset dev -DCMAKE_PREFIX_PATH=~/devel/p33r0x-core-prefix
cmake --build build/dev -j8
ctest --test-dir build/dev
```

Presets: `dev`, `release`, `asan`, `tsan`, `clang-tidy` (the same scheme as
the core; build dirs `build/<preset>`). Re-configure after adding files to
CMakeLists.

## Configuration

A YAML file; the daemon reads `/etc/p33r0x/irc-bot.yaml` by default and
falls back to built-in defaults when the file is missing. `--config PATH`
overrides (a missing explicit file is an error). All keys are optional:

```yaml
irc:
  server: "irc.libera.chat"   # IRC server (plain TCP; TLS is not supported yet)
  port: 6667                  # IRC port
  nick: "p33r0x-bot"          # bot nick
  channel: "#p33r0x"          # channel to join
  sasl_password: ""           # NickServ password (inline; empty = no SASL)
  sasl_password_file: ""      # file whose first line is the password (wins)
store:
  path: "/var/lib/p33r0x/irc-bot/peers.db"  # SQLite database file
  ttl_hours: 6                # announcement freshness TTL, hours
```

### SASL (required on libera and similar networks)

Libera and many other networks require a bot to identify; the bot uses
**SASL PLAIN** (`CAP REQ :sasl` + `AUTHENTICATE PLAIN` with the NickServ
password). Set `sasl_password_file` (recommended: a file with mode `600`,
readable only by the service user) or `sasl_password` (inline, development
only). A SASL failure or an unresponsive server is **not fatal**: the bot
logs it and continues unidentified. The password is never logged.

### Freshness

Entries are kept with the bot's receive time; `list` serves only the entries
newer than `ttl_hours` (stale ones are pruned on every answer). Clients
re-announce periodically to stay in the catalog.

## Installation (FHS) and systemd

```sh
cmake --build build/release
sudo cmake --install build/release     # defaults to /usr/local
```

What is installed:

- `<bindir>/p33r0x-irc-bot` — the daemon
- `<systemd-unit-dir>/p33r0x-irc-bot.service` — the unit
  (default `lib/systemd/system`, override with `-DP33R0X_SYSTEMD_UNIT_DIR=`)
- `<sysconfdir>/p33r0x/irc-bot.yaml` — the default configuration

Enable the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now p33r0x-irc-bot
```

The unit runs `Restart=on-failure` with basic hardening
(`NoNewPrivileges`, `ProtectHome`, `PrivateTmp`). For production, run as a
dedicated unprivileged user: create it (the package owns that), add
`User=`/`Group=` to the unit, and make sure the database directory
(`/var/lib/p33r0x/irc-bot/`) and the SASL password file are owned by it
(password file mode `600`).

## Documentation

API documentation (Doxygen) is built in both languages at once:

```sh
cmake --build build/dev --target doc     # EN + RU
cmake --build build/dev --target doc-en  # English only
cmake --build build/dev --target doc-ru  # Russian only
```

Result: `build/dev/docs/en/html` and `build/dev/docs/ru/html`.

## Security notes

- The bot does not authenticate peers and does not sign answers: it is a
  candidate catalog. A malicious announcement only delivers a wrong
  candidate — the connecting client verifies the node's fingerprint in the
  handshake before trusting it.
- Per-nick rate limit on `!p33r0x-list` answers (flood protection; the
  server would otherwise ban the bot).
- Plain TCP to the IRC server only — no TLS yet (port 6697 is not
  supported); the SASL password travels in the clear to the server. Run the
  bot on a trusted host or add TLS support before exposing it further.
- The database holds only public data (node id, host, port, timestamps).

## License

GPL-3.0-or-later. See the SPDX headers in the sources.