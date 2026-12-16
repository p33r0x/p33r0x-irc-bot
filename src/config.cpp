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

#include "config.h"

#include "bot.h" // is_valid_nick

#include <yaml-cpp/yaml.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace p33r0x::ircbot
{

namespace
{

// Read a YAML scalar as T; a wrong type is a config error.
template<typename T>
T yaml_as(const YAML::Node& node, const std::string& field, const std::string& path)
{
    try
    {
        return node.as<T>();
    }
    catch (const YAML::BadConversion&)
    {
        throw std::runtime_error("invalid " + field + " in config " + path);
    }
}

// Range-check a config value; out of range is a config error.
uint64_t require_range(uint64_t v, uint64_t lo, uint64_t hi, const std::string& field, const std::string& path)
{
    if (v < lo || v > hi)
        throw std::runtime_error("invalid " + field + " in config " + path);
    return v;
}

// Resolve the SASL password: the file (first line, trimmed) takes
// precedence over the inline value; warn on a group/world-readable file
// (a secret should be mode 600 — a warning, not an error).
std::string resolve_sasl_password(const YAML::Node& irc, const std::string& config_path)
{
    if (irc["sasl_password_file"])
    {
        const std::string pw_path =
                yaml_as<std::string>(irc["sasl_password_file"], "irc.sasl_password_file", config_path);
        if (pw_path.empty())
            throw std::runtime_error("invalid irc.sasl_password_file in config " + config_path);
        std::ifstream in(pw_path);
        if (!in)
            throw std::runtime_error("cannot read sasl password file " + pw_path);
        std::string password;
        std::getline(in, password); // the first line is the password
        while (!password.empty()
               && (password.back() == '\r' || password.back() == ' ' || password.back() == '\t'))
            password.pop_back();
        std::error_code ec;
        // Reading the permissions: status().permissions() (std::filesystem
        // has no get-permissions overload).
        const auto perms = std::filesystem::status(pw_path, ec).permissions();
        if (!ec
            && (perms & (std::filesystem::perms::group_read | std::filesystem::perms::others_read))
                       != std::filesystem::perms::none)
        {
            std::cerr << "warning: sasl password file " << pw_path
                      << " is group/world-readable; consider chmod 600\n";
        }
        return password;
    }
    if (irc["sasl_password"])
        return yaml_as<std::string>(irc["sasl_password"], "irc.sasl_password", config_path);
    return {};
}

} // namespace

BotConfig load_config(const std::string& path, bool explicit_path)
{
    BotConfig cfg;
    if (!std::filesystem::exists(path))
    {
        if (explicit_path)
            throw std::runtime_error("cannot load config " + path + ": file not found");
        std::cerr << "no config at " << path << ", using defaults\n";
        return cfg;
    }
    YAML::Node root;
    try
    {
        root = YAML::LoadFile(path);
    }
    catch (const YAML::Exception& e)
    {
        throw std::runtime_error("cannot load config " + path + ": " + e.what());
    }
    const YAML::Node irc = root["irc"];
    if (irc["server"])
    {
        cfg.server = yaml_as<std::string>(irc["server"], "irc.server", path);
        if (cfg.server.empty())
            throw std::runtime_error("invalid irc.server in config " + path);
    }
    if (irc["port"])
    {
        const uint64_t port = require_range(
                yaml_as<uint64_t>(irc["port"], "irc.port", path), 1, 65535, "irc.port", path);
        cfg.port = static_cast<uint16_t>(port);
    }
    if (irc["nick"])
    {
        cfg.nick = yaml_as<std::string>(irc["nick"], "irc.nick", path);
        if (!is_valid_nick(cfg.nick))
            throw std::runtime_error("invalid irc.nick in config " + path);
    }
    if (irc["channel"])
    {
        cfg.channel = yaml_as<std::string>(irc["channel"], "irc.channel", path);
        // A channel starts with '#' (or '&' on some servers); anything else
        // would be sent as a bare JOIN and fail.
        if (cfg.channel.empty() || (cfg.channel[0] != '#' && cfg.channel[0] != '&'))
            throw std::runtime_error("invalid irc.channel in config " + path);
    }
    const YAML::Node store = root["store"];
    if (store["path"])
    {
        cfg.db_path = yaml_as<std::string>(store["path"], "store.path", path);
        if (cfg.db_path.empty())
            throw std::runtime_error("invalid store.path in config " + path);
    }
    if (store["ttl_hours"])
    {
        const uint64_t ttl = require_range(yaml_as<uint64_t>(store["ttl_hours"], "store.ttl_hours", path),
                                           1,
                                           24 * 365ULL,
                                           "store.ttl_hours",
                                           path);
        cfg.ttl_hours = static_cast<uint32_t>(ttl);
    }
    cfg.sasl_password = resolve_sasl_password(irc, path);
    return cfg;
}

} // namespace p33r0x::ircbot