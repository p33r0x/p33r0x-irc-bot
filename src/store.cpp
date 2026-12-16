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

#include "store.h"

#include "dht/node_id.h"

#include <sqlite3.h>

#include <stdexcept>
#include <utility>

namespace p33r0x::ircbot
{

namespace
{

// The schema: one row per announced node. last_seen is the bot's receive
// time (unix ms) — the freshness basis; the client's announced ts is not
// stored (clock skew is irrelevant to the bot).
constexpr const char* kSchema =
        "CREATE TABLE IF NOT EXISTS peers ("
        "node_id TEXT PRIMARY KEY, "
        "host TEXT NOT NULL, "
        "port INTEGER NOT NULL, "
        "last_seen INTEGER NOT NULL)";

// Finalizes the prepared statement on every exit path.
struct StmtGuard
{
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard()
    {
        if (stmt != nullptr)
            sqlite3_finalize(stmt);
    }
    // The deleted copy constructor is a user-declared constructor: the
    // default one must be declared explicitly.
    StmtGuard()                            = default;
    StmtGuard(const StmtGuard&)            = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;
};

// The freshness cutoff: 0 when now_ms does not exceed ttl_ms (no underflow).
uint64_t cutoff_of(uint64_t now_ms, uint64_t ttl_ms)
{ return now_ms > ttl_ms ? now_ms - ttl_ms : 0; }

} // namespace

PeerStore::PeerStore(const std::string& path)
{
    const int rc =
            sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK)
    {
        const std::string msg = db_ != nullptr ? sqlite3_errmsg(db_) : "open failed";
        if (db_ != nullptr)
            sqlite3_close(db_);
        db_ = nullptr;
        throw std::runtime_error("PeerStore: cannot open " + path + ": " + msg);
    }
    exec(kSchema);
}

PeerStore::~PeerStore()
{
    if (db_ != nullptr)
        sqlite3_close(db_);
}

void PeerStore::exec(const std::string& sql)
{
    char* err = nullptr;
    if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK)
    {
        const std::string msg = err != nullptr ? err : "exec failed";
        sqlite3_free(err);
        throw std::runtime_error("PeerStore: " + msg);
    }
}

void PeerStore::upsert(const dht::NodeContact& contact, uint64_t last_seen_ms)
{
    StmtGuard         g;
    const std::string sql =
            "INSERT INTO peers(node_id, host, port, last_seen) VALUES(?,?,?,?) "
            "ON CONFLICT(node_id) DO UPDATE SET "
            "host=excluded.host, port=excluded.port, last_seen=excluded.last_seen";
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &g.stmt, nullptr) != SQLITE_OK || g.stmt == nullptr)
        throw std::runtime_error("PeerStore: prepare upsert failed");
    const std::string node_hex = contact.id.to_hex();
    sqlite3_bind_text(g.stmt, 1, node_hex.data(), static_cast<int>(node_hex.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(
            g.stmt, 2, contact.endpoint.host.data(), static_cast<int>(contact.endpoint.host.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(g.stmt, 3, static_cast<sqlite3_int64>(contact.endpoint.port));
    sqlite3_bind_int64(g.stmt, 4, static_cast<sqlite3_int64>(last_seen_ms));
    if (sqlite3_step(g.stmt) != SQLITE_DONE)
        throw std::runtime_error("PeerStore: upsert failed");
}

std::vector<dht::NodeContact> PeerStore::list_fresh(uint64_t now_ms, uint64_t ttl_ms, std::size_t limit) const
{
    std::vector<dht::NodeContact> out;
    StmtGuard                     g;
    // limit == 0: no cap, natural (insertion) order — backward compatible.
    // limit > 0: newest first (last_seen DESC), capped at `limit` — the list
    // response bound (a query can never make the bot emit more than `limit`
    // peer lines, whatever the table holds).
    std::string sql = "SELECT node_id, host, port FROM peers WHERE last_seen >= ?";
    if (limit > 0)
        sql += " ORDER BY last_seen DESC LIMIT ?";
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &g.stmt, nullptr) != SQLITE_OK || g.stmt == nullptr)
        throw std::runtime_error("PeerStore: prepare list failed");
    sqlite3_bind_int64(g.stmt, 1, static_cast<sqlite3_int64>(cutoff_of(now_ms, ttl_ms)));
    if (limit > 0)
        sqlite3_bind_int64(g.stmt, 2, static_cast<sqlite3_int64>(limit));
    for (;;)
    {
        const int rc = sqlite3_step(g.stmt);
        if (rc == SQLITE_DONE)
            break;
        if (rc != SQLITE_ROW)
            throw std::runtime_error("PeerStore: list failed");
        const char*      node_hex = reinterpret_cast<const char*>(sqlite3_column_text(g.stmt, 0));
        const char*      host     = reinterpret_cast<const char*>(sqlite3_column_text(g.stmt, 1));
        dht::NodeId      id;
        dht::NodeContact contact;
        if (node_hex == nullptr || host == nullptr || !dht::NodeId::from_hex(node_hex, id))
            continue; // a malformed row (should not exist): skip it
        contact.id            = id;
        contact.endpoint.host = host;
        contact.endpoint.port = static_cast<uint16_t>(sqlite3_column_int64(g.stmt, 2));
        out.push_back(contact);
    }
    return out;
}

std::size_t PeerStore::prune(uint64_t now_ms, uint64_t ttl_ms)
{
    StmtGuard         g;
    const std::string sql = "DELETE FROM peers WHERE last_seen < ?";
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &g.stmt, nullptr) != SQLITE_OK || g.stmt == nullptr)
        throw std::runtime_error("PeerStore: prepare prune failed");
    sqlite3_bind_int64(g.stmt, 1, static_cast<sqlite3_int64>(cutoff_of(now_ms, ttl_ms)));
    if (sqlite3_step(g.stmt) != SQLITE_DONE)
        throw std::runtime_error("PeerStore: prune failed");
    return static_cast<std::size_t>(sqlite3_changes(db_));
}

std::size_t PeerStore::count() const
{
    StmtGuard g;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM peers", -1, &g.stmt, nullptr) != SQLITE_OK
        || g.stmt == nullptr)
        throw std::runtime_error("PeerStore: prepare count failed");
    if (sqlite3_step(g.stmt) != SQLITE_ROW)
        throw std::runtime_error("PeerStore: count failed");
    return static_cast<std::size_t>(sqlite3_column_int64(g.stmt, 0));
}

} // namespace p33r0x::ircbot