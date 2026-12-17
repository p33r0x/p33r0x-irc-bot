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

// p33r0x-irc-bot — the p33r0x IRC rendezvous bot (PLAN §5.8).
//
// Joins a public IRC channel, stores the `!p33r0x-seed` announcements in a
// SQLite database and answers the `!p33r0x-list` queries by private
// messages (`!p33r0x-peer` lines + `!p33r0x-end`). The bot is a candidate
// catalogue: it does not authenticate peers and does not sign answers —
// trust comes from the fingerprint check in the handshake (PLAN §3.4).
//
// Configuration: a YAML file (default /etc/p33r0x/irc-bot.yaml; the built-in
// defaults are used when the file is missing). A missing explicit --config
// PATH is an error. See config/irc-bot.yaml.
//
// Usage:
//   p33r0x-irc-bot [--config PATH]
//
// Plain TCP only (no TLS: port 6697 is not supported yet). Runtime log
// lines (stdout) are plain English operational telemetry.

#include "bootstrap/irc.h"
#include "bot.h"
#include "config.h"
#include "crypto/gost.h"
#include "net/tcp.h" // NetError
#include "store.h"

#include <poll.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace ircbot    = p33r0x::ircbot;
namespace bootstrap = p33r0x::bootstrap;
namespace net       = p33r0x::net;
namespace crypto    = p33r0x::crypto;

#ifndef P33R0X_VERSION
#    define P33R0X_VERSION "0.0.0" // NOLINT(cppcoreguidelines-macro-usage)
#endif

// The sysconfdir baked in at build time (the default config location).
#ifndef P33R0X_SYSCONFDIR
#    define P33R0X_SYSCONFDIR "/etc" // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace
{

// Reconnect backoff bounds, ms.
constexpr uint64_t kInitialBackoffMs = 5'000;
constexpr uint64_t kMaxBackoffMs     = 60'000;
// A session that survived this long resets the backoff, ms.
constexpr uint64_t kBackoffResetMs = 60'000;
// Poll window of the session loop, ms (notice the stop flag promptly).
constexpr int kPollWindowMs = 200;
// Nick-collision (433) retries with the "_" suffix before a random one.
constexpr int kMaxNickBumps = 5;

// Set by the signal handlers: the loops stop gracefully.
// A mutable global is inherent to the signal-handler pattern.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::atomic<bool> g_stop{ false };

void handle_signal([[maybe_unused]] int signo)
{ g_stop.store(true); }

uint64_t monotonic_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now().time_since_epoch())
                                         .count());
}

// Sleep in small steps, noticing the stop flag.
void sleep_stop(uint64_t ms)
{
    const uint64_t deadline = monotonic_ms() + ms;
    while (!g_stop.load() && monotonic_ms() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

// A short random hex suffix for the nick-collision fallback.
std::string random_suffix()
{
    std::random_device           rd;
    static constexpr const char* kHex = "0123456789abcdef";
    std::string                  s;
    for (int i = 0; i < 4; ++i)
        s.push_back(kHex[rd() % 16]);
    return s;
}

// The default config path (the sysconfdir baked in at build time).
std::string default_config_path()
{ return std::string(P33R0X_SYSCONFDIR "/p33r0x/irc-bot.yaml"); }

void print_usage(const std::string& config_path)
{
    std::cout << "Usage:\n"
              << "  p33r0x-irc-bot [options]\n"
              << "  p33r0x-irc-bot --version\n"
              << "  p33r0x-irc-bot --help\n"
              << "\n"
              << "Options:\n"
              << "  --config PATH     config file (default: " << config_path << "; the built-in\n"
              << "                    defaults are used when it is missing)\n";
}

// One connection session: serve lines until the connection dies or the bot
// stops. Returns when the session ends.
void run_session(ircbot::Bot& bot)
{
    const std::string base_nick  = bot.nick();
    int               nick_bumps = 0;
    while (!g_stop.load())
    {
        pollfd pfd{};
        pfd.fd       = bot.fd();
        pfd.events   = POLLIN;
        const int pr = ::poll(&pfd, 1, kPollWindowMs);
        if (pr < 0)
        {
            if (errno == EINTR)
                continue;
            break; // a poll error: the connection is gone
        }
        if (pr == 0)
            continue; // timeout: re-check the stop flag
        std::string line;
        if (!bot.recv_line(line))
            break; // EOF / error
        // Wire-level operational logging (the bot itself stays silent).
        ircbot::IrcPrivmsg pm;
        if (ircbot::parse_privmsg(line, pm))
        {
            const std::string_view body{ pm.body };
            if (body.rfind(bootstrap::kSeedCmd, 0) == 0)
                std::cout << "announcement command from " << ircbot::sanitize_for_log(pm.nick) << "\n";
            else if (bootstrap::is_list_query(pm.body))
                std::cout << "list query from " << ircbot::sanitize_for_log(pm.nick) << "\n";
        }
        // 433: the nick is taken — bump it and re-register. Only a real
        // server numeric matches (audit L1: " 433 " inside a PRIVMSG body
        // must not trigger the churn).
        if (ircbot::is_numeric_reply(line, "433"))
        {
            if (nick_bumps < kMaxNickBumps)
                bot.set_nick(bot.nick() + "_");
            else
                bot.set_nick(base_nick + "_" + random_suffix());
            ++nick_bumps;
            std::cout << "nick collision; retrying as " << bot.nick() << "\n";
            try
            {
                bot.register_session();
                // register_session may have bounded the receive timeout for
                // SASL; restore the session-loop timeouts (poll-gated
                // blocking receive, bounded send - audit M5).
                bot.set_timeouts(ircbot::kSendTimeoutMs, 0);
            }
            catch (const net::NetError&)
            {
                break; // the connection is gone
            }
            continue;
        }
        if (!bot.handle_line(line))
            break; // the connection is dead
    }
}

} // namespace

int main(int argc, char** argv)
{
    // Daemon logs: flush every line (stdout may be a pipe under systemd).
    std::cout << std::unitbuf;
    std::vector<std::string> args(argv + 1, argv + argc);
    for (const std::string& a : args)
    {
        if (a == "--version" || a == "-V")
        {
            std::cout << "p33r0x-irc-bot " << P33R0X_VERSION << "\n";
            return 0;
        }
        if (a == "--help" || a == "-h")
        {
            print_usage(default_config_path());
            return 0;
        }
    }

    // --config is extracted first: it decides where the settings come from.
    std::string              config_path;
    bool                     explicit_config = false;
    std::vector<std::string> rest;
    for (std::size_t i = 0; i < args.size(); i++)
    {
        if (args[i] == "--config" && i + 1 < args.size())
        {
            config_path     = args[++i];
            explicit_config = true;
        }
        else
        {
            rest.push_back(args[i]);
        }
    }
    if (config_path.empty())
        config_path = default_config_path();
    if (!rest.empty())
    {
        print_usage(config_path);
        std::cerr << "error: p33r0x-irc-bot takes no positional arguments\n";
        return 1;
    }

    try
    {
        ircbot::BotConfig cfg = ircbot::load_config(config_path, explicit_config);
        ircbot::PeerStore       store(cfg.db_path);
        ircbot::BotOptions      bopts;
        bopts.nick          = cfg.nick;
        bopts.channel       = cfg.channel;
        bopts.peer_ttl_ms   = static_cast<uint64_t>(cfg.ttl_hours) * 3600 * 1000;
        bopts.sasl_password = cfg.sasl_password;
        // Audit L4: the config copy dies here; the bot keeps its own copy
        // (wiped when each Bot dies and at shutdown below).
        crypto::secure_zeroize(cfg.sasl_password);
        bopts.log = [](const std::string& line) { std::cout << line << "\n"; };

        std::cout << "p33r0x-irc-bot " << P33R0X_VERSION << " starting; peers: " << store.count() << "\n";
        static_cast<void>(std::signal(SIGINT, handle_signal));
        static_cast<void>(std::signal(SIGTERM, handle_signal));

        uint64_t backoff_ms = kInitialBackoffMs;
        while (!g_stop.load())
        {
            const uint64_t connect_ms = monotonic_ms();
            std::cout << "connecting to " << cfg.server << ":" << cfg.port << " ..." << "\n";
            try
            {
                bootstrap::IrcConnection conn =
                        bootstrap::IrcConnection::connect_to(cfg.server, cfg.port);
                // Blocking receive; the session loop gates it with poll().
                // The send side stays bounded (audit M5): a server that
                // stops reading must not wedge the bot forever.
                conn.set_timeouts(ircbot::kSendTimeoutMs, 0);
                ircbot::Bot bot(std::move(conn), store, bopts);
                bot.register_session();
                // SASL may have bounded the receive timeout; the session
                // loop is poll-gated, so it needs the blocking receive
                // back (the bounded send stays, audit M5).
                bot.set_timeouts(ircbot::kSendTimeoutMs, 0);
                std::cout << "connected; nick " << bot.nick() << ", channel " << cfg.channel << "\n";
                run_session(bot);
            }
            catch (const std::exception& e)
            {
                std::cout << "session error: " << e.what() << "\n";
            }
            if (g_stop.load())
                break;
            // A session that survived a while resets the backoff.
            if (monotonic_ms() - connect_ms >= kBackoffResetMs)
                backoff_ms = kInitialBackoffMs;
            std::cout << "disconnected; reconnecting in " << backoff_ms / 1000 << "s" << "\n";
            sleep_stop(backoff_ms);
            backoff_ms = backoff_ms * 2 > kMaxBackoffMs ? kMaxBackoffMs : backoff_ms * 2;
        }
        // Audit L4: wipe the persistent password copy at shutdown (the
        // YAML-tree copy is yaml-cpp internal and out of reach).
        crypto::secure_zeroize(bopts.sasl_password);
        std::cout << "stopped" << "\n";
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}