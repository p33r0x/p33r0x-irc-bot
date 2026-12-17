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

// Tests for the IRC bot session: the PRIVMSG parser, the nick validation
// and the bot logic against a mock IRC server over loopback — announcement
// storage (channel and private message), the list served by private
// message, PING/PONG, malformed input ignored, the per-nick cooldown and
// the freshness window. Servers bind ephemeral ports — parallel-safe.
// Run: ./test_bot
#include "bot.h"
#include "store.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "bootstrap/irc.h"
#include "common/test_util.h"
#include "dht/node_id.h"
#include "net/tcp.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace ircbot    = p33r0x::ircbot;
namespace bootstrap = p33r0x::bootstrap;
namespace net       = p33r0x::net;
namespace dht       = p33r0x::dht;

namespace
{

uint64_t monotonic_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now().time_since_epoch())
                                         .count());
}

// A fixed injected clock for the bot (deterministic freshness).
constexpr uint64_t kFixedNow = 1'700'000'000'000ULL;

std::function<uint64_t()> fixed_clock()
{
    return [] { return kFixedNow; };
}

// Mock IRC server: accepts one connection, sends a scripted line set, then
// collects the bot's lines until a deadline (or stop()).
class MockIrcServer
{
public:
    explicit MockIrcServer(std::vector<std::string> script) : script_(std::move(script))
    {
        listener_.emplace(net::TcpListener::listen_on("127.0.0.1", 0));
        thread_ = std::thread([this] { run(); });
    }
    ~MockIrcServer() { stop(); }
    MockIrcServer(const MockIrcServer&)            = delete;
    MockIrcServer& operator=(const MockIrcServer&) = delete;

    uint16_t port() const { return listener_ ? listener_->port() : 0; }

    std::vector<std::string> received() const
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        return received_;
    }

    void stop()
    {
        stop_.store(true);
        if (thread_.joinable())
            thread_.join();
        if (listener_)
            listener_->close();
    }

private:
    void run()
    {
        if (!listener_)
            return;
        try
        {
            bootstrap::IrcConnection c(listener_->accept_one());
            c.set_timeouts(0, 200);
            for (const auto& line : script_)
                c.send_line(line);
            const uint64_t deadline = monotonic_ms() + 2000;
            while (!stop_.load() && monotonic_ms() < deadline)
            {
                std::string line;
                if (c.recv_line(line))
                {
                    const std::lock_guard<std::mutex> lock(mutex_);
                    received_.push_back(line);
                }
            }
        }
        catch (const net::NetError&)
        {
            stop_.store(true); // the bot went away: nothing more to collect
        }
    }

    std::optional<net::TcpListener> listener_;
    std::vector<std::string>        script_;
    std::thread                     thread_;
    std::atomic<bool>               stop_{ false };
    std::vector<std::string>        received_;
    mutable std::mutex              mutex_;
};

// A bot connected to the mock (300 ms receive timeout: drive_bot ends once
// the script is exhausted).
std::unique_ptr<ircbot::Bot> make_bot(const MockIrcServer&      mock,
                                      ircbot::PeerStore&        store,
                                      std::function<uint64_t()> clock)
{
    auto conn = bootstrap::IrcConnection::connect_to("127.0.0.1", mock.port());
    conn.set_timeouts(0, 300);
    const ircbot::BotOptions opts;
    return std::make_unique<ircbot::Bot>(std::move(conn), store, opts, std::move(clock));
}

// Register and process the mock's lines until the script runs out.
void drive_bot(ircbot::Bot& bot)
{
    bot.register_session();
    const uint64_t deadline = monotonic_ms() + 1500;
    while (monotonic_ms() < deadline)
    {
        std::string line;
        if (!bot.recv_line(line))
            break; // the script is exhausted / timeout
        if (!bot.handle_line(line))
            break; // the connection is dead
    }
}

bool contains(const std::vector<std::string>& lines, const std::string& what)
{ return std::find(lines.begin(), lines.end(), what) != lines.end(); }

std::size_t count_of(const std::vector<std::string>& lines, const std::string& needle)
{
    std::size_t n = 0;
    for (const auto& line : lines)
    {
        if (line.find(needle) != std::string::npos)
            ++n;
    }
    return n;
}

dht::NodeContact make_contact(const std::string& hex_id, const std::string& host, uint16_t port)
{
    dht::NodeContact c;
    EXPECT_TRUE(dht::NodeId::from_hex(hex_id, c.id));
    c.endpoint.host = host;
    c.endpoint.port = port;
    return c;
}

} // namespace

// --- Pure helpers ---

TEST(ParsePrivmsg, ValidLines)
{
    ircbot::IrcPrivmsg pm;
    ASSERT_TRUE(ircbot::parse_privmsg(":alice!alice@example.com PRIVMSG #p33r0x :!p33r0x-list", pm));
    EXPECT_EQ(pm.nick, "alice");
    EXPECT_EQ(pm.target, "#p33r0x");
    EXPECT_EQ(pm.body, "!p33r0x-list");
    // Without the user@host part.
    ASSERT_TRUE(ircbot::parse_privmsg(":bob PRIVMSG bob :hello", pm));
    EXPECT_EQ(pm.nick, "bob");
    EXPECT_EQ(pm.target, "bob");
    EXPECT_EQ(pm.body, "hello");
    // A body with spaces and several tokens (an announcement).
    ASSERT_TRUE(ircbot::parse_privmsg(":c!c@h PRIVMSG #p33r0x :!p33r0x-seed ab12 1 host 42", pm));
    EXPECT_EQ(pm.body, "!p33r0x-seed ab12 1 host 42");
}

TEST(ParsePrivmsg, RejectsMalformed)
{
    ircbot::IrcPrivmsg pm;
    EXPECT_FALSE(ircbot::parse_privmsg("", pm));
    EXPECT_FALSE(ircbot::parse_privmsg("PRIVMSG #x :y", pm));       // no prefix
    EXPECT_FALSE(ircbot::parse_privmsg(":a!a@h NOTICE #x :y", pm)); // not PRIVMSG
    EXPECT_FALSE(ircbot::parse_privmsg(":a!a@h PRIVMSG #x", pm));   // no body
    EXPECT_FALSE(ircbot::parse_privmsg(": PRIVMSG #x :y", pm));     // empty nick
    EXPECT_FALSE(ircbot::parse_privmsg(":a!a@h PRIVMSG :y", pm));   // empty target
}

TEST(IsValidNick, CharsetAndLength)
{
    EXPECT_TRUE(ircbot::is_valid_nick("alice"));
    EXPECT_TRUE(ircbot::is_valid_nick("p33r0x-bot_2"));
    EXPECT_TRUE(ircbot::is_valid_nick("[dev]"));
    EXPECT_FALSE(ircbot::is_valid_nick(""));
    EXPECT_FALSE(ircbot::is_valid_nick("alice bob"));          // a space
    EXPECT_FALSE(ircbot::is_valid_nick("alice,x"));            // a separator
    EXPECT_FALSE(ircbot::is_valid_nick(std::string(65, 'a'))); // too long
}

// Audit L1: only a real server numeric matches; " 433 " inside a PRIVMSG
// body (or any other non-numeric position) must not trigger the nick churn.
TEST(IsNumericReply, ServerNumericOnly)
{
    EXPECT_TRUE(ircbot::is_numeric_reply(":server 433 nick :Cannot send to channel", "433"));
    EXPECT_TRUE(ircbot::is_numeric_reply(":server 001 nick :Welcome", "001"));
    EXPECT_TRUE(ircbot::is_numeric_reply(":server 433", "433")); // code is the whole line tail
    // The attack line: the code inside the PRIVMSG body.
    EXPECT_FALSE(ircbot::is_numeric_reply(":x!y@z PRIVMSG #p33r0x :lol 433 lol", "433"));
    EXPECT_FALSE(ircbot::is_numeric_reply("433 nick", "433"));              // no server prefix
    EXPECT_FALSE(ircbot::is_numeric_reply(":server 4330 nick", "433"));     // longer token
    EXPECT_FALSE(ircbot::is_numeric_reply(":server 999 nick :433", "433")); // in the trailing param
}

// Audit L2: control characters and non-ASCII in an untrusted nick are
// replaced with '?' before logging.
TEST(SanitizeForLog, ReplacesNonPrintable)
{
    EXPECT_EQ(ircbot::sanitize_for_log("alice_1"), "alice_1");
    EXPECT_EQ(ircbot::sanitize_for_log("ev\x1b[1;31mil"), "ev?[1;31mil");
    const std::string cr{ "a\rb" };
    EXPECT_EQ(ircbot::sanitize_for_log(cr), "a?b");
    const std::string utf8{ "\xd0\xb6" }; // non-ASCII bytes
    EXPECT_EQ(ircbot::sanitize_for_log(utf8), "??");
    EXPECT_EQ(ircbot::sanitize_for_log(""), "");
}

// --- Bot session against the mock server ---

TEST(Bot, StoresAnnouncementFromChannel)
{
    ircbot::PeerStore   store(":memory:");
    const std::string   hex_id(64, 'a');
    const MockIrcServer mock({ ":alice!a@h PRIVMSG #p33r0x :" + std::string(bootstrap::kSeedCmd)
                               + " " + hex_id + " 1700000000000 10.0.0.5 4201" });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    EXPECT_EQ(store.count(), 1u);
    const auto fresh = store.list_fresh(kFixedNow, 3600'000);
    ASSERT_EQ(fresh.size(), 1u);
    EXPECT_EQ(fresh[0], make_contact(hex_id, "10.0.0.5", 4201));
}

TEST(Bot, StoresAnnouncementFromPrivateMessage)
{
    ircbot::PeerStore   store(":memory:");
    const std::string   hex_id(64, 'b');
    const MockIrcServer mock({ ":alice!a@h PRIVMSG p33r0x-bot :" + std::string(bootstrap::kSeedCmd)
                               + " " + hex_id + " 1700000000000 10.0.0.6 4202" });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    EXPECT_EQ(store.count(), 1u);
    const auto fresh = store.list_fresh(kFixedNow, 3600'000);
    ASSERT_EQ(fresh.size(), 1u);
    EXPECT_EQ(fresh[0], make_contact(hex_id, "10.0.0.6", 4202));
}

TEST(Bot, MalformedAnnouncementIgnored)
{
    ircbot::PeerStore   store(":memory:");
    const MockIrcServer mock({ ":alice!a@h PRIVMSG #p33r0x :" + std::string(bootstrap::kSeedCmd)
                                       + " not-hex 1700000000000 10.0.0.5 4201",
                               ":alice!a@h PRIVMSG #p33r0x :" + std::string(bootstrap::kSeedCmd)
                                       + " " + std::string(64, 'a') + " 1700000000000 10.0.0.5" });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    EXPECT_EQ(store.count(), 0u);
}

TEST(Bot, ServesListByPrivateMessage)
{
    ircbot::PeerStore store(":memory:");
    const std::string hex_id(64, 'c');
    store.upsert(make_contact(hex_id, "10.0.0.7", 4300), kFixedNow);
    const MockIrcServer mock({ ":alice!a@h PRIVMSG #p33r0x :" + std::string(bootstrap::kListCmd) });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    const auto        received = mock.received();
    const std::string expect_peer =
            "PRIVMSG alice :" + std::string(bootstrap::kPeerCmd) + " " + hex_id + " 10.0.0.7 4300";
    const std::string expect_end = "PRIVMSG alice :" + std::string(bootstrap::kEndCmd) + " 1";
    EXPECT_TRUE(contains(received, expect_peer));
    EXPECT_TRUE(contains(received, expect_end));
}

TEST(Bot, StalePeerNotServed)
{
    ircbot::PeerStore store(":memory:");
    const std::string hex_id(64, 'd');
    // Seeded 7 hours before the fixed clock; the default TTL is 6 hours.
    store.upsert(make_contact(hex_id, "10.0.0.7", 4300), kFixedNow - (7 * 3600'000ULL));
    const MockIrcServer mock({ ":alice!a@h PRIVMSG #p33r0x :" + std::string(bootstrap::kListCmd) });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    const auto received = mock.received();
    EXPECT_EQ(count_of(received, std::string(bootstrap::kEndCmd)), 1u);
    EXPECT_TRUE(contains(received, "PRIVMSG alice :" + std::string(bootstrap::kEndCmd) + " 0"));
    EXPECT_EQ(count_of(received, std::string(bootstrap::kPeerCmd)), 0u);
}

TEST(Bot, AnswersPing)
{
    ircbot::PeerStore   store(":memory:");
    const MockIrcServer mock({ "PING :token123" });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    EXPECT_TRUE(contains(mock.received(), "PONG token123"));
}

TEST(Bot, ListCooldownSuppressesRepeat)
{
    ircbot::PeerStore store(":memory:");
    const std::string hex_id(64, 'e');
    store.upsert(make_contact(hex_id, "10.0.0.7", 4300), kFixedNow);
    const std::string   query = ":alice!a@h PRIVMSG #p33r0x :" + std::string(bootstrap::kListCmd);
    const MockIrcServer mock({ query, query });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    // Two queries from the same nick within the cooldown: one answer set.
    EXPECT_EQ(count_of(mock.received(), std::string(bootstrap::kEndCmd)), 1u);
}

TEST(Bot, SeedRateLimitDropsExcess)
{
    ircbot::PeerStore store(":memory:");
    // 30 distinct valid announcements on one connection with a fixed clock
    // (a single rate-limit window): only kMaxSeedsPerSecond (20) may be
    // stored — the excess is dropped (the unbounded-growth guard, audit H3).
    std::vector<std::string>          script;
    static constexpr std::string_view kHex = "0123456789abcdef";
    for (int i = 0; i < 30; ++i)
    {
        std::string hex_id(64, '0');
        hex_id[62] = kHex[(i >> 4) & 0xf];
        hex_id[63] = kHex[i & 0xf];
        script.push_back(":n!x@y PRIVMSG #p33r0x :" + std::string(bootstrap::kSeedCmd) + " "
                         + hex_id + " 1700000000000 10.0.0." + std::to_string(i) + " 4200");
    }
    const MockIrcServer mock(script);
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    EXPECT_EQ(store.count(), 20u); // kMaxSeedsPerSecond, not 30
}

TEST(Bot, ListResponseIsCapped)
{
    ircbot::PeerStore store(":memory:");
    // Seed 250 fresh peers directly (bypassing the IRC seed rate limit).
    static constexpr std::string_view kHex = "0123456789abcdef";
    for (int i = 0; i < 250; ++i)
    {
        std::string hex_id(64, '0');
        hex_id[62] = kHex[(i >> 4) & 0xf];
        hex_id[63] = kHex[i & 0xf];
        store.upsert(make_contact(hex_id, "10.0.0." + std::to_string(i % 250), 4200), kFixedNow);
    }
    EXPECT_EQ(store.count(), 250u);
    const MockIrcServer mock({ ":alice!a@h PRIVMSG #p33r0x :" + std::string(bootstrap::kListCmd) });
    auto                bot = make_bot(mock, store, fixed_clock());
    drive_bot(*bot);
    // The list response is capped at kMaxListEntries (200), newest-first.
    EXPECT_EQ(count_of(mock.received(), std::string(bootstrap::kPeerCmd)), 200u);
    EXPECT_TRUE(contains(mock.received(), "PRIVMSG alice :" + std::string(bootstrap::kEndCmd) + " 200"));
}

// --- SASL PLAIN (libera and similar networks require a bot to identify) ---

TEST(Base64, Rfc4648Vectors)
{
    EXPECT_EQ(ircbot::base64_encode(""), "");
    EXPECT_EQ(ircbot::base64_encode("f"), "Zg==");
    EXPECT_EQ(ircbot::base64_encode("fo"), "Zm8=");
    EXPECT_EQ(ircbot::base64_encode("foo"), "Zm9v");
    EXPECT_EQ(ircbot::base64_encode("foob"), "Zm9vYg==");
    EXPECT_EQ(ircbot::base64_encode("fooba"), "Zm9vYmE=");
    EXPECT_EQ(ircbot::base64_encode("foobar"), "Zm9vYmFy");
    // The SASL PLAIN payload has NUL separators.
    EXPECT_EQ(ircbot::base64_encode(std::string("\0ab\0cd", 6)), "AGFiAGNk");
}

namespace
{

// A bot with the given SASL options; returns the collected log lines on
// exit (via the out-parameter).
std::unique_ptr<ircbot::Bot> make_sasl_bot(const MockIrcServer&      mock,
                                           ircbot::PeerStore&        store,
                                           ircbot::BotOptions        opts,
                                           std::vector<std::string>& logs)
{
    auto conn = bootstrap::IrcConnection::connect_to("127.0.0.1", mock.port());
    conn.set_timeouts(0, 300);
    opts.log = [&logs](const std::string& line) { logs.push_back(line); };
    return std::make_unique<ircbot::Bot>(std::move(conn), store, std::move(opts), fixed_clock());
}

} // namespace

TEST(Bot, SaslPlainAuthenticates)
{
    ircbot::PeerStore        store(":memory:");
    std::vector<std::string> logs;
    const MockIrcServer      mock(
            { "AUTHENTICATE +", ":irc.test 903 p33r0x-bot :SASL authentication successful" });
    ircbot::BotOptions opts;
    opts.sasl_password = "secret";
    auto bot           = make_sasl_bot(mock, store, opts, logs);
    bot->register_session();
    // Let the mock collect the bot's lines.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const auto received = mock.received();
    // The full SASL sequence, then the registration.
    EXPECT_TRUE(contains(received, "CAP REQ :sasl"));
    EXPECT_TRUE(contains(received, "AUTHENTICATE PLAIN"));
    std::string payload;
    payload += '\0';
    payload += "p33r0x-bot";
    payload += '\0';
    payload += "secret";
    EXPECT_TRUE(contains(received, "AUTHENTICATE " + ircbot::base64_encode(payload)));
    EXPECT_TRUE(contains(received, "CAP END"));
    EXPECT_TRUE(contains(received, "NICK p33r0x-bot"));
    EXPECT_TRUE(contains(received, "JOIN #p33r0x"));
    ASSERT_FALSE(logs.empty());
    EXPECT_EQ(logs[0], "SASL: authenticated");
}

TEST(Bot, SaslFailureContinuesUnidentified)
{
    ircbot::PeerStore        store(":memory:");
    std::vector<std::string> logs;
    const MockIrcServer      mock(
            { "AUTHENTICATE +", ":irc.test 904 p33r0x-bot :SASL authentication failed" });
    ircbot::BotOptions opts;
    opts.sasl_password = "wrong";
    auto bot           = make_sasl_bot(mock, store, opts, logs);
    bot->register_session();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const auto received = mock.received();
    // The credentials were sent, but the registration continues anyway.
    EXPECT_TRUE(contains(received, "AUTHENTICATE PLAIN"));
    EXPECT_TRUE(contains(received, "CAP END"));
    EXPECT_TRUE(contains(received, "NICK p33r0x-bot"));
    ASSERT_FALSE(logs.empty());
    EXPECT_EQ(logs[0], "SASL: authentication failed; continuing unidentified");
}

TEST(Bot, SaslNoServerAnswerContinues)
{
    ircbot::PeerStore        store(":memory:");
    std::vector<std::string> logs;
    const MockIrcServer      mock({}); // the server sends nothing
    ircbot::BotOptions       opts;
    opts.sasl_password   = "secret";
    opts.sasl_timeout_ms = 200;
    auto bot             = make_sasl_bot(mock, store, opts, logs);
    bot->register_session();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const auto received = mock.received();
    // No challenge: CAP END + the registration still go out.
    EXPECT_TRUE(contains(received, "CAP END"));
    EXPECT_TRUE(contains(received, "NICK p33r0x-bot"));
    ASSERT_FALSE(logs.empty());
    EXPECT_EQ(logs[0], "SASL: the server did not answer; continuing unidentified");
}

TEST(Bot, SaslNotAttemptedWithoutPassword)
{
    ircbot::PeerStore        store(":memory:");
    std::vector<std::string> logs;
    const MockIrcServer      mock({});
    const ircbot::BotOptions opts; // no sasl_password
    auto                     bot = make_sasl_bot(mock, store, opts, logs);
    bot->register_session();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const auto received = mock.received();
    EXPECT_EQ(count_of(received, "AUTHENTICATE"), 0u);
    EXPECT_TRUE(contains(received, "NICK p33r0x-bot"));
    EXPECT_TRUE(logs.empty());
}