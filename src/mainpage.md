\if RUSSIAN
# p33r0x-irc-bot

IRC-бот rendezvous для P2P-мессенджера p33r0x. Он живёт в публичном
канале `#p33r0x` (irc.libera.chat) и помогает узлам за NAT находить
друг друга: пиры анонсируются в канале, а бот отвечает на запросы
обнаружения наблюдаемым адресом пира.

## Модули

- **bot** — сессия бота: обработка соединения, разбор PRIVMSG,
  протокол обнаружения.
- **config** — параметры демона (из YAML-конфига).
- **store** — хранилище контактов пиров (SQLite: файл или ":memory:").

Начало — [список классов](annotated.html) или [список файлов](files.html).
\else
# p33r0x-irc-bot

The IRC rendezvous bot for the p33r0x P2P messenger. It lives in the
public `#p33r0x` channel (irc.libera.chat) and helps nodes behind NAT find
each other: peers announce themselves in the channel, and the bot answers
discovery requests with the peer's observed address.

## Modules

- **bot** — the bot session: connection handling, PRIVMSG parsing, the
  discovery protocol.
- **config** — the daemon parameters (from the YAML config).
- **store** — the peer contact store (SQLite: file or ":memory:").

Start from the [class list](annotated.html) or the [file list](files.html).
\endif