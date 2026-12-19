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

// Tests for the YAML config loader: a full config, partial configs (the
// rest keep the defaults), the missing-file behaviour (defaults for the
// default path, an error for an explicit one) and the validation errors.
// Each test writes its own temp file — parallel-safe. Run: ./test_config
#include "config.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <unistd.h> // getpid

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

namespace ircbot = p33r0x::ircbot;

namespace
{

// Write `text` to a unique temp file and return its path (removed on dtor).
class TempFile
{
public:
    explicit TempFile(const std::string& text)
    {
        path_ = std::filesystem::temp_directory_path()
                / ("p33r0x-irc-bot-test-" + std::to_string(::getpid()) + "-"
                   + std::to_string(counter_) + ".yaml");
        ++counter_;
        std::ofstream out(path_);
        out << text;
    }
    ~TempFile()
    {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }
    TempFile(const TempFile&)                     = delete;
    TempFile&          operator=(const TempFile&) = delete;
    const std::string& path() const { return path_; }

private:
    static inline std::size_t counter_ = 0;
    std::string               path_;
};

} // namespace

TEST(BotConfig, FullConfig)
{
    const TempFile f(
            "irc:\n"
            "  server: \"irc.example.org\"\n"
            "  port: 6697\n"
            "  nick: \"mybot\"\n"
            "  channel: \"#mychan\"\n"
            "store:\n"
            "  path: \"/tmp/mybot-peers.db\"\n"
            "  ttl_hours: 12\n");
    const ircbot::BotConfig cfg = ircbot::load_config(f.path(), true);
    EXPECT_EQ(cfg.server, "irc.example.org");
    EXPECT_EQ(cfg.port, 6697);
    EXPECT_EQ(cfg.nick, "mybot");
    EXPECT_EQ(cfg.channel, "#mychan");
    EXPECT_EQ(cfg.db_path, "/tmp/mybot-peers.db");
    EXPECT_EQ(cfg.ttl_hours, 12u);
}

TEST(BotConfig, PartialConfigKeepsDefaults)
{
    const TempFile f(
            "irc:\n"
            "  server: \"irc.example.org\"\n");
    const ircbot::BotConfig cfg = ircbot::load_config(f.path(), true);
    EXPECT_EQ(cfg.server, "irc.example.org");
    // The rest keep the built-in defaults.
    EXPECT_EQ(cfg.port, 6667);
    EXPECT_EQ(cfg.nick, "p33r0x-bot");
    EXPECT_EQ(cfg.channel, "#p33r0x");
    EXPECT_EQ(cfg.db_path, "p33r0x-peers.db");
    EXPECT_EQ(cfg.ttl_hours, 6u);
}

TEST(BotConfig, MissingDefaultPathUsesDefaults)
{
    // A missing file at the "default" path: defaults, no throw.
    const ircbot::BotConfig cfg = ircbot::load_config("/nonexistent-dir-xyz/irc-bot.yaml", false);
    EXPECT_EQ(cfg.server, "irc.libera.chat");
    EXPECT_EQ(cfg.port, 6667);
    EXPECT_EQ(cfg.nick, "p33r0x-bot");
}

TEST(BotConfig, MissingExplicitPathThrows)
{
    EXPECT_THROW(ircbot::load_config("/nonexistent-dir-xyz/irc-bot.yaml", true), std::runtime_error);
}

TEST(BotConfig, MalformedYamlThrows)
{
    // An unclosed flow sequence: the parser fails at EOF.
    const TempFile f("irc: [1, 2\n");
    EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
}

TEST(BotConfig, ValidationErrors)
{
    // A wrong-typed port.
    {
        const TempFile f("irc:\n  port: \"not-a-number\"\n");
        EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
    }
    // A port out of range.
    {
        const TempFile f("irc:\n  port: 99999\n");
        EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
    }
    // An empty server.
    {
        const TempFile f("irc:\n  server: \"\"\n");
        EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
    }
    // A nick with a space (not a valid IRC nick).
    {
        const TempFile f("irc:\n  nick: \"two words\"\n");
        EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
    }
    // A channel without '#'/'&'.
    {
        const TempFile f("irc:\n  channel: \"nocollect\"\n");
        EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
    }
    // An empty db path.
    {
        const TempFile f("store:\n  path: \"\"\n");
        EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
    }
    // A TTL out of range.
    {
        const TempFile f("store:\n  ttl_hours: 0\n");
        EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
    }
}

TEST(BotConfig, ValidChannelWithAmpersand)
{
    const TempFile f("irc:\n  channel: \"#ok\"\n");
    EXPECT_EQ(ircbot::load_config(f.path(), true).channel, "#ok");
    const TempFile g("irc:\n  channel: \"&status\"\n");
    EXPECT_EQ(ircbot::load_config(g.path(), true).channel, "&status");
}

TEST(BotConfig, SaslPasswordInline)
{
    const TempFile f("irc:\n  sasl_password: \"secret\"\n");
    EXPECT_EQ(ircbot::load_config(f.path(), true).sasl_password, "secret");
}

TEST(BotConfig, SaslPasswordAbsentByDefault)
{
    const TempFile f("irc:\n  server: \"irc.example.org\"\n");
    EXPECT_EQ(ircbot::load_config(f.path(), true).sasl_password, "");
}

TEST(BotConfig, SaslPasswordFileWinsAndTrims)
{
    // The password file: the first line, trailing whitespace/CR trimmed;
    // the file takes precedence over the inline value.
    const TempFile pw("filepass \r\nsecond line\n");
    const TempFile f(
            "irc:\n"
            "  sasl_password: \"inline\"\n"
            "  sasl_password_file: \""
            + pw.path() + "\"\n");
    EXPECT_EQ(ircbot::load_config(f.path(), true).sasl_password, "filepass");
}

TEST(BotConfig, SaslPasswordFileMissingThrows)
{
    const TempFile f("irc:\n  sasl_password_file: \"/nonexistent-dir-xyz/pw\"\n");
    EXPECT_THROW(ircbot::load_config(f.path(), true), std::runtime_error);
}

TEST(BotConfig, SaslPasswordFileEmptyPathDisables)
{
    // An empty sasl_password_file means "no password file" (the shipped
    // default): the config loads with no SASL password instead of throwing
    // (audit B3).
    const TempFile f("irc:\n  sasl_password_file: \"\"\n");
    const auto     cfg = ircbot::load_config(f.path(), true);
    EXPECT_TRUE(cfg.sasl_password.empty());
}