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

// Tests for the SQLite peers store: upsert/list, overwrite on the same
// node_id, the freshness window, prune and count. In-memory database —
// no files, parallel-safe. Run: ./test_store
#include "store.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"
#include "dht/node_id.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>

namespace ircbot = p33r0x::ircbot;
namespace dht    = p33r0x::dht;

namespace
{

dht::NodeContact contact(uint8_t seed, const std::string& host, uint16_t port)
{
    dht::NodeContact        c;
    std::array<uint8_t, 32> id_data{};
    for (std::size_t i = 0; i < id_data.size(); ++i)
        id_data[i] = static_cast<uint8_t>((i * 17) + seed);
    c.id = dht::NodeId::from_data(std::span<const uint8_t>(id_data.data(), id_data.size()));
    c.endpoint.host = host;
    c.endpoint.port = port;
    return c;
}

constexpr uint64_t kNow = 1'000'000'000; // a fixed "now" for the tests

} // namespace

TEST(PeerStore, UpsertAndList)
{
    ircbot::PeerStore store(":memory:");
    EXPECT_EQ(store.count(), 0u);
    const dht::NodeContact a = contact(1, "10.0.0.1", 4201);
    const dht::NodeContact b = contact(2, "10.0.0.2", 4202);
    store.upsert(a, kNow);
    store.upsert(b, kNow);
    EXPECT_EQ(store.count(), 2u);
    const auto fresh = store.list_fresh(kNow, 3600'000);
    ASSERT_EQ(fresh.size(), 2u);
    EXPECT_EQ(fresh[0], a); // ordered by node_id (the insertion order here)
    EXPECT_EQ(fresh[1], b);
}

TEST(PeerStore, UpsertOverwritesSameNode)
{
    ircbot::PeerStore      store(":memory:");
    const dht::NodeContact a  = contact(1, "10.0.0.1", 4201);
    const dht::NodeContact a2 = contact(1, "10.0.0.9", 4300);
    store.upsert(a, kNow);
    store.upsert(a2, kNow + 1000); // the same node_id, a new address
    EXPECT_EQ(store.count(), 1u);  // overwritten, not duplicated
    const auto fresh = store.list_fresh(kNow + 1000, 3600'000);
    ASSERT_EQ(fresh.size(), 1u);
    EXPECT_EQ(fresh[0], a2);
    EXPECT_EQ(fresh[0].endpoint.port, 4300);
}

TEST(PeerStore, FreshnessWindow)
{
    ircbot::PeerStore      store(":memory:");
    const dht::NodeContact old_peer = contact(1, "10.0.0.1", 4201);
    const dht::NodeContact new_peer = contact(2, "10.0.0.2", 4202);
    store.upsert(old_peer, kNow - (2 * 3600'000ULL)); // 2 hours ago
    store.upsert(new_peer, kNow);
    // A 1-hour TTL: only the recent one is fresh.
    const auto fresh = store.list_fresh(kNow, 3600'000);
    ASSERT_EQ(fresh.size(), 1u);
    EXPECT_EQ(fresh[0], new_peer);
    // A 3-hour TTL: both are fresh.
    EXPECT_EQ(store.list_fresh(kNow, 3 * 3600'000ULL).size(), 2u);
}

TEST(PeerStore, ListFreshWithLimit)
{
    ircbot::PeerStore store(":memory:");
    // Five fresh peers with distinct last_seen (and a distinct port marker).
    for (int i = 0; i < 5; ++i)
        store.upsert(contact(static_cast<uint8_t>(i + 1),
                             "10.0.0." + std::to_string(i + 1),
                             static_cast<uint16_t>(4200 + i)),
                     kNow + static_cast<uint64_t>(i));
    EXPECT_EQ(store.count(), 5u);
    // limit == 0: no cap (all five, backward compatible).
    EXPECT_EQ(store.list_fresh(kNow + 4, 3600'000).size(), 5u);
    // limit == 3: at most three, newest first (ORDER BY last_seen DESC).
    const auto capped = store.list_fresh(kNow + 4, 3600'000, 3);
    ASSERT_EQ(capped.size(), 3u);
    EXPECT_EQ(capped[0].endpoint.port, 4204);
    EXPECT_EQ(capped[1].endpoint.port, 4203);
    EXPECT_EQ(capped[2].endpoint.port, 4202);
}

TEST(PeerStore, PruneRemovesStale)
{
    ircbot::PeerStore store(":memory:");
    store.upsert(contact(1, "10.0.0.1", 4201), kNow - (2 * 3600'000ULL));
    store.upsert(contact(2, "10.0.0.2", 4202), kNow);
    EXPECT_EQ(store.count(), 2u);
    EXPECT_EQ(store.prune(kNow, 3600'000), 1u); // the 2-hour-old one
    EXPECT_EQ(store.count(), 1u);
    EXPECT_EQ(store.prune(kNow, 3600'000), 0u); // nothing left to prune
}

TEST(PeerStore, CutoffUnderflowSafe)
{
    // now_ms smaller than ttl_ms must not underflow the cutoff.
    ircbot::PeerStore store(":memory:");
    store.upsert(contact(1, "10.0.0.1", 4201), 100);
    EXPECT_EQ(store.list_fresh(50, 3600'000).size(), 1u);
    EXPECT_EQ(store.prune(50, 3600'000), 0u);
}

TEST(PeerStore, OpenFailureThrows)
{
    // A path inside a missing directory cannot be opened.
    EXPECT_THROW(const ircbot::PeerStore store("/nonexistent-dir-xyz/peers.db"), std::runtime_error);
}