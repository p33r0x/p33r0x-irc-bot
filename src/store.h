// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Alexey Shvetsov <alexxyum@gmail.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://gnu.org>.

/**
 * \if RUSSIAN
 * \file
 * \brief Хранилище анонсированных пиров на SQLite (p33r0x-irc-bot).
 *
 * Бот принимает анонсы `!p33r0x-seed` и хранит контакты в таблице
 * `peers(node_id TEXT PRIMARY KEY, host, port, last_seen)`. Свежесть — по
 * времени получения анонса ботом (`last_seen`, unix-мс): часы клиента не
 * важны; записи старше TTL отбрасываются при выдаче списка и удаляются
 * prune'ом. Хранилище — только каталог кандидатов: доверие узлу
 * устанавливается сверкой отпечатка в handshake (PLAN §3.4/§5.8).
 * \else
 * \file
 * \brief The announced-peers store on SQLite (p33r0x-irc-bot).
 *
 * The bot accepts `!p33r0x-seed` announcements and keeps the contacts in
 * `peers(node_id TEXT PRIMARY KEY, host, port, last_seen)`. Freshness uses
 * the time the bot received the announcement (`last_seen`, unix ms): the
 * client's clock does not matter; entries older than the TTL are skipped
 * when the list is served and removed by prune. The store is only a
 * candidate catalogue: trust in a node is established by fingerprint
 * verification in the handshake (PLAN §3.4/§5.8).
 * \endif
 */
#ifndef P33R0X_IRC_BOT_STORE_H
#define P33R0X_IRC_BOT_STORE_H

#include "dht/endpoint.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct sqlite3;

namespace p33r0x::ircbot
{

/**
 * \if RUSSIAN
 * \brief Хранилище контактов пиров (SQLite, файл или ":memory:").
 *
 * Не копируется (владеет дескриптором БД); деструктор закрывает базу.
 * Ошибки открытия/запросов — std::runtime_error.
 * \else
 * \brief The peers' contacts store (SQLite, a file or ":memory:").
 *
 * Non-copyable (owns the database handle); the destructor closes it.
 * Open/query errors are std::runtime_error.
 * \endif
 */
class PeerStore
{
public:
    /**
     * \if RUSSIAN
     * \brief Открыть (или создать) базу по пути `path` (":memory:" — в
     *        памяти) и создать схему, если её нет. Бросает
     *        std::runtime_error при неудаче.
     * \else
     * \brief Open (or create) the database at `path` (":memory:" — in
     *        memory) and create the schema if missing. Throws
     *        std::runtime_error on failure.
     * \endif
     */
    explicit PeerStore(const std::string& path);

    /**
     * \if RUSSIAN
     * \brief Закрыть базу (идемпотентно).
     * \else
     * \brief Close the database (idempotent).
     * \endif
     */
    ~PeerStore();

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено (владеет дескриптором БД).
     * \else
     * \brief Copying is disabled (owns the database handle).
     * \endif
     */
    PeerStore(const PeerStore&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    PeerStore& operator=(const PeerStore&) = delete;

    /**
     * \if RUSSIAN
     * \brief Добавить/обновить анонс: при совпадении node_id запись
     *        перезаписывается (новый host/port/last_seen).
     * \else
     * \brief Add/update an announcement: on a node_id match the entry is
     *        overwritten (the new host/port/last_seen).
     * \endif
     */
    void upsert(const dht::NodeContact& contact, uint64_t last_seen_ms);

    /**
     * \if RUSSIAN
     * \brief Список контактов, полученных не раньше чем за ttl_ms до
     *        now_ms (свежесть по last_seen).
     *
     * `limit` (0 — без капа, естественный порядок): при limit > 0 — не более
     *        `limit` записей, свежайшие первыми (ORDER BY last_seen DESC).
     *        Кап ограничивает размер ответа списка (защита от флуда).
     * \else
     * \brief The contacts received no earlier than ttl_ms before now_ms
     *        (freshness by last_seen).
     *
     * `limit` (0 — no cap, natural order): with limit > 0 — at most `limit`
     *        entries, the freshest first (ORDER BY last_seen DESC). The cap
     *        bounds the list response size (a flood guard).
     * \endif
     */
    std::vector<dht::NodeContact> list_fresh(uint64_t now_ms, uint64_t ttl_ms, std::size_t limit = 0) const;

    /**
     * \if RUSSIAN
     * \brief Удалить записи старше ttl_ms; возвращает число удалённых.
     * \else
     * \brief Delete the entries older than ttl_ms; return how many were
     *        removed.
     * \endif
     */
    std::size_t prune(uint64_t now_ms, uint64_t ttl_ms);

    /**
     * \if RUSSIAN
     * \brief Число записей в таблице (вместе с устаревшими).
     * \else
     * \brief The number of rows in the table (including stale ones).
     * \endif
     */
    std::size_t count() const;

private:
    /**
     * \if RUSSIAN
     * \brief Выполнить запрос без параметров; бросает runtime_error при
     *        ошибке SQLite.
     * \else
     * \brief Execute a parameter-less statement; throw runtime_error on a
     *        SQLite error.
     * \endif
     */
    void exec(const std::string& sql);

    /**
     * \if RUSSIAN
     * \brief Дескриптор базы SQLite.
     * \else
     * \brief The SQLite database handle.
     * \endif
     */
    sqlite3* db_ = nullptr;
};

} // namespace p33r0x::ircbot

#endif // P33R0X_IRC_BOT_STORE_H