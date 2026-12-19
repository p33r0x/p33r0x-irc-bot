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

#include "bot.h"

#include "crypto/gost.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <iostream>
#include <utility>

namespace p33r0x::ircbot
{

namespace
{

// The SASL receive-side bound, ms: one recv attempt inside the SASL wait
// loops (the overall budget is opts_.sasl_timeout_ms).
constexpr int kSaslRecvTimeoutMs = 1000;

// The maximum number of peer lines one list answer emits (flood guard: a
// query can never make the bot send more than this, whatever the table
// holds). Newest first (list_fresh orders by last_seen DESC).
constexpr std::size_t kMaxListEntries = 200;

// The global announcement rate limit: at most this many !p33r0x-seed
// announcements are stored per second (a 1 s window). Bounds the table
// growth to ~kMaxSeedsPerSecond * peer_ttl rows under a flood.
constexpr std::uint32_t kMaxSeedsPerSecond = 20;

// Global cap on list answers per second (audit B4): the per-nick cooldown is
// bypassed by rotating nicks (one connection, many nicks), so the total
// output rate is bounded too — each answer is up to kMaxListEntries lines.
constexpr std::uint32_t kMaxListPerSecond = 5;

// Wall-clock milliseconds (the store's last_seen basis; unix epoch).
uint64_t system_now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

} // namespace

bool parse_privmsg(const std::string& line, IrcPrivmsg& out)
{
    // ":prefix PRIVMSG target :body"
    if (line.size() < 2 || line[0] != ':')
        return false;
    const std::size_t sp = line.find(' ');
    if (sp == std::string::npos)
        return false;
    const std::string_view prefix{ line.data() + 1, sp - 1 };
    // The nick is the part before '!' (the user@host part is irrelevant).
    const std::size_t bang = prefix.find('!');
    const std::string_view nick_view = bang == std::string_view::npos ? prefix : prefix.substr(0, bang);
    out.nick = std::string(nick_view);
    if (out.nick.empty())
        return false;
    std::string_view rest{ line.data() + sp + 1, line.size() - sp - 1 };
    if (rest.rfind("PRIVMSG ", 0) != 0)
        return false;
    rest.remove_prefix(8); // strlen("PRIVMSG ")
    while (!rest.empty() && (rest[0] == ' ' || rest[0] == '\t'))
        rest.remove_prefix(1);
    const std::size_t sep = rest.find_first_of(" :");
    if (sep == std::string_view::npos)
        return false; // no target, or no body separator
    out.target = std::string(rest.substr(0, sep));
    if (out.target.empty())
        return false;
    std::string_view body = rest.substr(sep);
    if (body[0] == ' ')
        body.remove_prefix(1);
    if (body.empty() || body[0] != ':')
        return false; // the body must start with ':'
    body.remove_prefix(1);
    out.body = std::string(body);
    return true;
}

std::string base64_encode(std::string_view data)
{
    // RFC 4648 base64 with '=' padding (SASL PLAIN credentials).
    static constexpr std::string_view kAlphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    std::size_t i = 0;
    while (i + 3 <= data.size())
    {
        const auto     b0 = static_cast<unsigned char>(data[i]);
        const auto     b1 = static_cast<unsigned char>(data[i + 1]);
        const auto     b2 = static_cast<unsigned char>(data[i + 2]);
        const uint32_t v  = (static_cast<uint32_t>(b0) << 16) | (static_cast<uint32_t>(b1) << 8)
                            | static_cast<uint32_t>(b2);
        out.push_back(kAlphabet[(v >> 18) & 0x3f]);
        out.push_back(kAlphabet[(v >> 12) & 0x3f]);
        out.push_back(kAlphabet[(v >> 6) & 0x3f]);
        out.push_back(kAlphabet[v & 0x3f]);
        i += 3;
    }
    const std::size_t rem = data.size() - i;
    if (rem == 1)
    {
        const uint32_t v = static_cast<uint32_t>(static_cast<unsigned char>(data[i])) << 16;
        out.push_back(kAlphabet[(v >> 18) & 0x3f]);
        out.push_back(kAlphabet[(v >> 12) & 0x3f]);
        out.push_back('=');
        out.push_back('=');
    }
    else if (rem == 2)
    {
        const uint32_t v = (static_cast<uint32_t>(static_cast<unsigned char>(data[i])) << 16)
                           | (static_cast<uint32_t>(static_cast<unsigned char>(data[i + 1])) << 8);
        out.push_back(kAlphabet[(v >> 18) & 0x3f]);
        out.push_back(kAlphabet[(v >> 12) & 0x3f]);
        out.push_back(kAlphabet[(v >> 6) & 0x3f]);
        out.push_back('=');
    }
    return out;
}

bool is_valid_nick(const std::string& nick)
{
    if (nick.empty() || nick.size() > 64)
        return false;
    // The IRC nick charset (RFC 1459 + the modern extras); spaces and
    // control characters can never appear, so a PM target built from a
    // validated nick cannot inject an IRC line.
    return std::ranges::all_of(nick,
                               [](char c)
                               {
                                   return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '['
                                          || c == ']' || c == '-' || c == '_' || c == '{' || c == '}'
                                          || c == '\\' || c == '|' || c == '^' || c == '`';
                               });
}

bool is_numeric_reply(const std::string& line, std::string_view code)
{
    // ":server 433 nick :text" — the code must be the whole token right
    // after the server prefix; " 433 " anywhere else (e.g. inside a PRIVMSG
    // body) must not match (audit L1).
    if (line.size() < 2 || line[0] != ':')
        return false;
    const std::size_t sp = line.find(' ');
    if (sp == std::string::npos)
        return false;
    const std::size_t start = sp + 1;
    if (line.find(code, start) != start)
        return false;
    return start + code.size() == line.size() || line[start + code.size()] == ' ';
}

std::string sanitize_for_log(std::string_view s)
{
    // Audit L2: keep printable ASCII, replace everything else (control
    // characters, ESC, CR, non-ASCII) with '?' — the nick comes from an
    // untrusted wire prefix and must not inject terminal sequences into the
    // operator log.
    std::string out;
    out.reserve(s.size());
    for (const char c : s)
        out.push_back((c >= 0x20 && c <= 0x7E) ? c : '?');
    return out;
}

Bot::Bot(bootstrap::IrcConnection conn, PeerStore& store, BotOptions opts, std::function<uint64_t()> clock) :
    conn_(std::move(conn)),
    store_(store),
    opts_(std::move(opts)),
    clock_(clock != nullptr ? std::move(clock) : [] { return system_now_ms(); }),
    // Prune at most once per ttl/10 (the stale-row cleanup cadence).
    // opts_ is declared before prune_interval_ms_, so it is initialized first.
    prune_interval_ms_(opts_.peer_ttl_ms / 10)
{
}

Bot::~Bot()
{
    // Audit L4: wipe the SASL password in this copy of the options; the
    // caller's BotOptions lives until the end of the process and is wiped
    // there (main.cpp).
    crypto::secure_zeroize(opts_.sasl_password);
}

void Bot::register_session()
{
    // SASL PLAIN first (libera and similar networks require a bot to
    // identify); one attempt per connection (the 433 re-registration must
    // not repeat it — the account is identified already).
    if (!opts_.sasl_password.empty() && !sasl_done_)
    {
        sasl_done_ = true;
        sasl_plain(opts_.sasl_password);
    }
    conn_.send_line("NICK " + opts_.nick);
    conn_.send_line("USER " + opts_.nick + " 0 * :p33r0x-irc-bot");
    conn_.send_line("JOIN " + opts_.channel);
}

bool Bot::sasl_wait_challenge(uint64_t deadline)
{
    for (;;)
    {
        std::string line;
        if (!conn_.recv_line(line))
            return false; // the connection is gone
        if (line.rfind("AUTHENTICATE +", 0) == 0)
            return true;
        if (line.rfind("AUTHENTICATE", 0) == 0)
            return false; // another AUTHENTICATE reply (e.g. "*"): no challenge
        if (clock_() >= deadline)
            return false; // the server did not answer
        // Other lines (CAP LS and the like): ignore.
    }
}

bool Bot::sasl_wait_result(uint64_t deadline)
{
    for (;;)
    {
        std::string line;
        if (!conn_.recv_line(line))
            return false; // the connection is gone
        // Audit B10: anchor the numeric to the token right after the server
        // prefix — a " 903 " inside a crafted line must not fake SASL success.
        if (is_numeric_reply(line, "903"))
            return true;
        if (is_numeric_reply(line, "904") || is_numeric_reply(line, "905"))
            return false; // failure
        if (clock_() >= deadline)
            return false;
    }
}

void Bot::sasl_plain(const std::string& password)
{
    // Bound the receive side for the exchange; the send side stays bounded
    // by kSendTimeoutMs so a server that stops reading cannot wedge the
    // bot here (audit M5). The caller sets its own timeouts after
    // register_session returns.
    conn_.set_timeouts(kSendTimeoutMs, kSaslRecvTimeoutMs);
    try
    {
        conn_.send_line("CAP REQ :sasl");
        conn_.send_line("AUTHENTICATE PLAIN");
    }
    catch (const net::NetError&)
    {
        return; // the connection is gone; the caller reconnects
    }
    const uint64_t deadline   = clock_() + opts_.sasl_timeout_ms;
    const bool     challenged = sasl_wait_challenge(deadline);
    bool           ok         = false;
    if (challenged)
    {
        // SASL PLAIN: [authzid NUL] authcid NUL passwd — the authzid is
        // empty, the authcid is the nick, the passwd is the NickServ one.
        // Built explicitly: std::string("\0") would be empty (strlen 0).
        std::string payload;
        payload += '\0';
        payload += opts_.nick;
        payload += '\0';
        payload += password;
        // Audit L4: the credential material is wiped after the send.
        std::string b64 = base64_encode(payload);
        crypto::secure_zeroize(payload);
        try
        {
            conn_.send_line("AUTHENTICATE " + b64);
            ok = sasl_wait_result(deadline);
        }
        catch (const net::NetError&)
        {
            crypto::secure_zeroize(b64);
            return; // the connection is gone
        }
        crypto::secure_zeroize(b64);
    }
    try
    {
        conn_.send_line("CAP END");
    }
    catch (const net::NetError&)
    {
        return; // the connection is gone
    }
    if (opts_.log)
    {
        if (ok)
            opts_.log("SASL: authenticated");
        else if (challenged)
            opts_.log("SASL: authentication failed; continuing unidentified");
        else
            opts_.log("SASL: the server did not answer; continuing unidentified");
    }
}

bool Bot::handle_line(const std::string& line)
{
    if (conn_.answer_ping(line))
        return true;
    IrcPrivmsg pm;
    if (!parse_privmsg(line, pm))
        return true; // not a PRIVMSG or malformed: ignore
    const uint64_t now = clock_();
    // Periodic stale-row cleanup (audit H3: prune ran only on list queries,
    // so the table could grow unboundedly between them).
    maybe_prune(now);
    const std::string_view body{ pm.body };
    if (body.rfind(bootstrap::kSeedCmd, 0) == 0)
    {
        dht::NodeContact contact;
        // max_age 0: the bot applies its own freshness (last_seen + ttl);
        // the client's announced ts only gates the format.
        // Audit B5: parse BEFORE consuming the rate-limit slot, so malformed
        // announcements cannot burn the global budget and starve valid ones.
        if (bootstrap::parse_announcement(pm.body, now, 0, contact))
        {
            // Global seed rate limit (audit H3): bound an announcement flood.
            if (try_consume_seed_slot(now))
            {
                try
                {
                    store_.upsert(contact, now);
                }
                catch (const std::exception& e)
                {
                    // A store failure must not kill the session.
                    std::cerr << "p33r0x-irc-bot: store error: " << e.what() << "\n";
                }
            }
        }
        return true;
    }
    if (bootstrap::is_list_query(pm.body))
        return send_list(pm.nick);
    return true;
}

bool Bot::send_list(const std::string& nick)
{
    if (!is_valid_nick(nick))
        return true; // refuse to answer a malformed nick (injection guard)
    const uint64_t now = clock_();
    // Drop the expired cooldown entries first (the map stays bounded).
    for (auto it = last_list_ms_.begin(); it != last_list_ms_.end();)
    {
        if (now >= it->second + opts_.list_cooldown_ms)
            it = last_list_ms_.erase(it);
        else
            ++it;
    }
    if (last_list_ms_.contains(nick))
        return true; // still cooling down: no answer
    // Audit B4: a global cap on list answers — the per-nick cooldown above is
    // bypassed by rotating nicks (one connection, many nicks), so bound the
    // total output rate too. Checked before the per-nick stamp so a globally
    // dropped answer does not consume the nick's cooldown.
    if (now >= list_window_start_ + 1000)
    {
        list_window_start_ = now;
        list_count_        = 0;
    }
    if (list_count_ >= kMaxListPerSecond)
        return true; // over the global cap: no answer
    ++list_count_;
    last_list_ms_[nick] = now;
    std::vector<dht::NodeContact> peers;
    try
    {
        store_.prune(now, opts_.peer_ttl_ms);
        // Capped + newest-first (audit H3: the list response is bounded).
        peers = store_.list_fresh(now, opts_.peer_ttl_ms, kMaxListEntries);
    }
    catch (const std::exception& e)
    {
        std::cerr << "p33r0x-irc-bot: store error: " << e.what() << "\n";
        return true; // the session lives; this answer is skipped
    }
    try
    {
        for (const auto& contact : peers)
            conn_.send_line("PRIVMSG " + nick + " :" + bootstrap::format_peer(contact));
        conn_.send_line("PRIVMSG " + nick + " :" + bootstrap::format_list_end(peers.size()));
    }
    catch (const net::NetError&)
    {
        return false; // the connection is dead
    }
    return true;
}

void Bot::maybe_prune(uint64_t now)
{
    // At most once per prune_interval_ms_ (= ttl/10); a cheap time check
    // when not due. The prune SQL itself is tested in test_store.
    if (now < last_prune_ms_ + prune_interval_ms_)
        return;
    last_prune_ms_ = now;
    try
    {
        store_.prune(now, opts_.peer_ttl_ms);
    }
    catch (const std::exception& e)
    {
        // A store failure must not kill the session.
        std::cerr << "p33r0x-irc-bot: store error: " << e.what() << "\n";
    }
}

bool Bot::try_consume_seed_slot(uint64_t now)
{
    // Fixed 1 s window: at most kMaxSeedsPerSecond announcements are stored
    // per second. A flood beyond it is dropped (the table then stays bounded
    // at ~kMaxSeedsPerSecond * peer_ttl rows even under sustained attack).
    if (now >= seed_window_start_ + 1000)
    {
        seed_window_start_ = now;
        seed_count_        = 0;
    }
    if (seed_count_ >= kMaxSeedsPerSecond)
        return false; // over the limit: drop the announcement
    ++seed_count_;
    return true;
}

} // namespace p33r0x::ircbot