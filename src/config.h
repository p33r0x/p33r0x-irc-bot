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
 * \brief YAML-конфиг демона p33r0x-irc-bot.
 *
 * Формат (все ключи необязательны, показаны дефолты):
 *
 *     irc:
 *       server: "irc.libera.chat"
 *       port: 6667
 *       nick: "p33r0x-bot"
 *       channel: "#p33r0x"
 *     store:
 *       path: "p33r0x-peers.db"
 *       ttl_hours: 6
 *
 * Файл отсутствует: путь по умолчанию — предупреждение и дефолты; явный
 * --config PATH — ошибка. Повреждённый/неверный конфиг — ошибка
 * (std::runtime_error).
 * \else
 * \file
 * \brief The YAML configuration of the p33r0x-irc-bot daemon.
 *
 * Format (all keys optional; the defaults are shown):
 *
 *     irc:
 *       server: "irc.libera.chat"
 *       port: 6667
 *       nick: "p33r0x-bot"
 *       channel: "#p33r0x"
 *     store:
 *       path: "p33r0x-peers.db"
 *       ttl_hours: 6
 *
 * A missing file: the default path warns and keeps the defaults; an explicit
 * --config PATH errors. A malformed/invalid config errors
 * (std::runtime_error).
 * \endif
 */
#ifndef P33R0X_IRC_BOT_CONFIG_H
#define P33R0X_IRC_BOT_CONFIG_H

#include <cstdint>
#include <string>

namespace p33r0x::ircbot
{

/**
 * \if RUSSIAN
 * \brief Параметры демона (из YAML-конфига).
 * \else
 * \brief The daemon parameters (from the YAML config).
 * \endif
 */
struct BotConfig
{
    /**
     * \if RUSSIAN
     * \brief Сервер IRC (plain TCP; TLS пока не поддерживается).
     * \else
     * \brief The IRC server (plain TCP; TLS is not supported yet).
     * \endif
     */
    std::string server = "irc.libera.chat";
    /**
     * \if RUSSIAN
     * \brief Порт IRC.
     * \else
     * \brief The IRC port.
     * \endif
     */
    uint16_t port = 6667;
    /**
     * \if RUSSIAN
     * \brief Nick бота.
     * \else
     * \brief The bot nick.
     * \endif
     */
    std::string nick = "p33r0x-bot";
    /**
     * \if RUSSIAN
     * \brief Канал, в который входит бот.
     * \else
     * \brief The channel the bot joins.
     * \endif
     */
    std::string channel = "#p33r0x";
    /**
     * \if RUSSIAN
     * \brief Файл базы SQLite.
     * \else
     * \brief The SQLite database file.
     * \endif
     */
    std::string db_path = "p33r0x-peers.db";
    /**
     * \if RUSSIAN
     * \brief TTL свежести анонсов, часы.
     * \else
     * \brief The announcement freshness TTL, hours.
     * \endif
     */
    uint32_t ttl_hours = 6;
    /**
     * \if RUSSIAN
     * \brief Пароль NickServ для SASL PLAIN (разрешённое значение: из
     *        irc.sasl_password или из первого строки irc.sasl_password_file;
     *        файл приоритетнее). Пусто — без SASL.
     * \else
     * \brief The NickServ password for SASL PLAIN (the resolved value: from
     *        irc.sasl_password or the first line of irc.sasl_password_file;
     *        the file takes precedence). Empty — no SASL.
     * \endif
     */
    std::string sasl_password;
};

/**
 * \if RUSSIAN
 * \brief Загрузить YAML-конфиг. Все ключи необязательны (отсутствующие —
 *        дефолты). Файл отсутствует: для явного пути — ошибка, для пути по
 *        умолчанию — предупреждение (в stderr) и дефолты. Повреждённый или
 *        неверный конфиг — std::runtime_error.
 * \else
 * \brief Load the YAML config. All keys are optional (missing ones keep the
 *        defaults). A missing file: an error for an explicit path, a warning
 *        (on stderr) + the defaults for the default path. A malformed or
 *        invalid config is std::runtime_error.
 * \endif
 */
BotConfig load_config(const std::string& path, bool explicit_path);

} // namespace p33r0x::ircbot

#endif // P33R0X_IRC_BOT_CONFIG_H