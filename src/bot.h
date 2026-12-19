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
 * \brief Логика IRC-бота p33r0x (PLAN §5.8): анонсы и выдача списка.
 *
 * Бот — клиент IRC в публичном канале. Он принимает из канала (или личным
 * сообщением) анонсы `!p33r0x-seed <hex64> <ts> <host> <port>` (кладёт в
 * PeerStore) и запросы `!p33r0x-list`, отвечая на них **личными
 * сообщениями** запрашившему: строки `!p33r0x-peer` + `!p33r0x-end <count>`
 * (список не светится в канале). Формат сообщений — функции из ядра
 * (bootstrap/irc.h), парсер PRIVMSG — здесь.
 *
 * Бот не аутентифицирует пиров и не подписывает ответы: это каталог
 * кандидатов, доверие устанавливается сверкой отпечатка в handshake
 * (PLAN §3.4/§5.8). От каждого nick — не чаще одного ответа на список за
 * list_cooldown_ms (защита от флуда, иначе сервер забанит бота).
 * \else
 * \file
 * \brief The p33r0x IRC bot logic (PLAN §5.8): announcements and list
 *        serving.
 *
 * The bot is an IRC client in a public channel. It accepts from the channel
 * (or by private message) the `!p33r0x-seed <hex64> <ts> <host> <port>`
 * announcements (stored in PeerStore) and the `!p33r0x-list` queries,
 * answering them **by private message** to the requester: `!p33r0x-peer`
 * lines + `!p33r0x-end <count>` (the list is not exposed in the channel).
 * The message format comes from the core (bootstrap/irc.h); the PRIVMSG
 * parser lives here.
 *
 * The bot does not authenticate peers and does not sign answers: it is a
 * candidate catalogue, trust is established by fingerprint verification in
 * the handshake (PLAN §3.4/§5.8). Per nick: at most one list answer per
 * list_cooldown_ms (flood protection, else the server would ban the bot).
 * \endif
 */
#ifndef P33R0X_IRC_BOT_BOT_H
#define P33R0X_IRC_BOT_BOT_H

#include "bootstrap/irc.h"
#include "store.h"

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>

namespace p33r0x::ircbot
{

/**
 * \if RUSSIAN
 * \brief Ограничение таймаута отправки соединения, мс.
 *
 * Если IRC-сервер (или атакующий посредник) перестаёт читать, send_line
 * бросает в течение этого времени и сессия завершается переподключением
 * (аудит M5: при send-timeout = 0 отправка блокировалась навсегда).
 * Значение с большим запасом: нормальные команды бота - короткие строки.
 * \else
 * \brief The bounded connection send timeout, ms.
 *
 * If the IRC server (or an attacking middlebox) stops reading, send_line
 * throws within this time and the session ends with a reconnect (audit M5:
 * with send-timeout = 0 the send blocked forever). The value is generous:
 * the bot's normal commands are short lines.
 * \endif
 */
inline constexpr int kSendTimeoutMs = 5000;

/**
 * \if RUSSIAN
 * \brief Разобранный PRIVMSG: ник отправителя, цель, тело.
 * \else
 * \brief A parsed PRIVMSG: the sender nick, the target, the body.
 * \endif
 */
struct IrcPrivmsg
{
    /**
     * \if RUSSIAN
     * \brief Ник отправителя (без части "!user@host").
     * \else
     * \brief The sender nick (without the "!user@host" part).
     * \endif
     */
    std::string nick;
    /**
     * \if RUSSIAN
     * \brief Цель сообщения (канал или ник).
     * \else
     * \brief The message target (a channel or a nick).
     * \endif
     */
    std::string target;
    /**
     * \if RUSSIAN
     * \brief Тело после первого " :" (без CRLF).
     * \else
     * \brief The body after the first " :" (without CRLF).
     * \endif
     */
    std::string body;
};

/**
 * \if RUSSIAN
 * \brief Разобрать IRC-строку PRIVMSG вида `:nick!user@host PRIVMSG target
 *        :body`. Ложь, если строка не PRIVMSG или повреждена (цель/тело не
 *        найдены); `out` не меняется при ошибке.
 * \else
 * \brief Parse an IRC PRIVMSG line of the form `:nick!user@host PRIVMSG
 *        target :body`. False if the line is not a PRIVMSG or is malformed
 *        (the target/body are missing); `out` is left unchanged on error.
 * \endif
 */
bool parse_privmsg(const std::string& line, IrcPrivmsg& out);

/**
 * \if RUSSIAN
 * \brief Допустимый ли ник для цели личного сообщения (защита от внедрения
 *        IRC-строк: пробелы/управляющие символы исключены). Пустой ник или
 *        длина > 64 — ложь.
 * \else
 * \brief Whether the nick is acceptable as a private-message target
 *        (IRC-line-injection protection: spaces/control characters are
 *        excluded). An empty nick or a length > 64 is false.
 * \endif
 */
bool is_valid_nick(const std::string& nick);

/**
 * \if RUSSIAN
 * \brief Параметры бота.
 * \else
 * \brief The bot parameters.
 * \endif
 */
struct BotOptions
{
    /**
     * \if RUSSIAN
     * \brief Nick бота (NICK/USER при регистрации).
     * \else
     * \brief The bot nick (NICK/USER at registration).
     * \endif
     */
    std::string nick = "p33r0x-bot";
    /**
     * \if RUSSIAN
     * \brief Канал, в котором бот слушает команды (JOIN).
     * \else
     * \brief The channel the bot listens in (JOIN).
     * \endif
     */
    std::string channel = "#p33r0x";
    /**
     * \if RUSSIAN
     * \brief TTL свежести записи: 6 часов по умолчанию.
     * \else
     * \brief The entry freshness TTL: 6 hours by default.
     * \endif
     */
    uint64_t peer_ttl_ms = 6 * 3600 * 1000;
    /**
     * \if RUSSIAN
     * \brief Пауза на nick между ответами на список: 10 с по умолчанию.
     * \else
     * \brief The per-nick pause between list answers: 10 s by default.
     * \endif
     */
    uint64_t list_cooldown_ms = 10'000;
    /**
     * \if RUSSIAN
     * \brief Пароль NickServ для SASL PLAIN (пусто — без SASL; бот
     *        подключается без идентификации). На либера и подобных сетях
     *        бот обязан идентифицироваться.
     * \else
     * \brief The NickServ password for SASL PLAIN (empty — no SASL; the
     *        bot connects unidentified). On libera and similar networks a
     *        bot must identify.
     * \endif
     */
    std::string sasl_password;
    /**
     * \if RUSSIAN
     * \brief Общий таймаут SASL-обмена, мс (сервер не ответил — продолжаем
     *        без идентификации).
     * \else
     * \brief The overall SASL exchange timeout, ms (the server did not
     *        answer — continue unidentified).
     * \endif
     */
    uint32_t sasl_timeout_ms = 5000;
    /**
     * \if RUSSIAN
     * \brief Колбэк операционных логов бота (результат SASL и т.п.); пусто
     *        — тишина. Демон передаёт вывод в stdout.
     * \else
     * \brief The callback for the bot's operational log lines (the SASL
     *        result etc.); empty — silence. The daemon prints to stdout.
     * \endif
     */
    std::function<void(const std::string&)> log;
};

/**
 * \if RUSSIAN
 * \brief Кодировать данные в base64 (RFC 4648, с выравниванием '=') — нужно
 *        для SASL PLAIN.
 * \else
 * \brief Encode the data as base64 (RFC 4648, with '=' padding) — needed
 *        for SASL PLAIN.
 * \endif
 */
std::string base64_encode(std::string_view data);

/**
 * \if RUSSIAN
 * \brief Является ли строка серверным numeric-ответом с данным кодом.
 *
 * Строка должна начинаться с ':' (префикс сервера), а следующий за ним
 * токен до ближайшего пробела должен быть ровно кодом (иначе " 433 "
 * внутри тела PRIVMSG триггерил бы nick-churn — аудит L1).
 * \else
 * \brief Whether the line is a server numeric reply with the given code.
 *
 * The line must start with ':' (the server prefix) and the token after it
 * up to the next space must be exactly the code (otherwise " 433 " inside a
 * PRIVMSG body would trigger nick-churn — audit L1).
 * \endif
 */
bool is_numeric_reply(const std::string& line, std::string_view code);

/**
 * \if RUSSIAN
 * \brief Санитизация строки для логов (аудит L2): печатаемый ASCII
 *        (0x20–0x7E) остаётся как есть, остальные символы (control-символы,
 *        ESC, CR, не-ASCII) заменяются на '?'. Ник приходит из
 *        недоверенного wire-префикса и не должен внедрять terminal-
 *        последовательности в лог оператора.
 * \else
 * \brief Sanitize a string for logging (audit L2): printable ASCII
 *        (0x20-0x7E) stays as is, everything else (control characters, ESC,
 *        CR, non-ASCII) is replaced with '?'. The nick comes from an
 *        untrusted wire prefix and must not inject terminal sequences into
 *        the operator log.
 * \endif
 */
std::string sanitize_for_log(std::string_view s);

/**
 * \if RUSSIAN
 * \brief Сессия бота: обработка строк соединения.
 *
 * Владеет IrcConnection; не копируется и не перемещается. handle_line не
 * бросает: false означает «соединение мертво» (переподключение — за
 * вызывающим). Часы внедряются (для тестов).
 *
 * register_session(): при непустом sasl_password сначала SASL PLAIN-обмен
 * (CAP REQ/AUTHENTICATE/CAP END; результат — в opts_.log), затем
 * NICK/USER/JOIN. На время SASL приём ограничивается таймаутом, отправка —
 * kSendTimeoutMs; после register_session вызывающий сам выставляет нужные
 * таймауты (см. set_timeouts).
 * \else
 * \brief The bot session: handling the connection lines.
 *
 * Owns the IrcConnection; non-copyable and non-movable. handle_line does
 * not throw: false means "the connection is dead" (the caller reconnects).
 * The clock is injectable (for tests).
 *
 * register_session(): with a non-empty sasl_password it first runs the
 * SASL PLAIN exchange (CAP REQ/AUTHENTICATE/CAP END; the result goes to
 * opts_.log), then NICK/USER/JOIN. During the SASL the receive side is
 * bounded by the timeout and the send side by kSendTimeoutMs; after
 * register_session the caller sets the timeouts it needs (see set_timeouts).
 * \endif
 */
class Bot
{
public:
    /**
     * \if RUSSIAN
     * \brief Конструктор: соединение + хранилище + параметры; часы —
     *        unix-мс (пусто — системные).
     * \else
     * \brief Constructor: the connection + the store + the options; the
     *        clock — unix ms (empty — the system one).
     * \endif
     */
    Bot(bootstrap::IrcConnection  conn,
        PeerStore&                store,
        BotOptions                opts  = {},
        std::function<uint64_t()> clock = nullptr);

    /**
     * \if RUSSIAN
     * \brief Деструктор: затирает SASL-пароль в своей копии опций (аудит
     *        L4). Копия вызывающего (BotOptions) не затрагивается — она
     *        живёт до конца процесса и затирается там.
     * \else
     * \brief Destructor: wipes the SASL password in this copy of the
     *        options (audit L4). The caller's copy (BotOptions) is not
     *        touched — it lives until the end of the process and is wiped
     *        there.
     * \endif
     */
    ~Bot();

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено (владеет соединением).
     * \else
     * \brief Copying is disabled (owns the connection).
     * \endif
     */
    Bot(const Bot&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    Bot& operator=(const Bot&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено.
     * \else
     * \brief Moving is disabled.
     * \endif
     */
    Bot(Bot&&) = delete;
    /**
     * \if RUSSIAN
     * \brief Перемещение запрещено.
     * \else
     * \brief Moving is disabled.
     * \endif
     */
    Bot& operator=(Bot&&) = delete;

    /**
     * \if RUSSIAN
     * \brief Отправить последовательность регистрации NICK/USER/JOIN.
     *        Бросает NetError при ошибке отправки.
     * \else
     * \brief Send the NICK/USER/JOIN registration sequence. Throws NetError
     *        on a send error.
     * \endif
     */
    void register_session();

    /**
     * \if RUSSIAN
     * \brief Обработать одну строку соединения: PING -> PONG;
     *        `!p33r0x-seed` -> сохранить анонс; `!p33r0x-list` -> ответить
     *        личными сообщениями. Прочее игнорируется. Возвращает false,
     *        если соединение мертво. Не бросает.
     * \else
     * \brief Handle one connection line: PING -> PONG; `!p33r0x-seed` ->
     *        store the announcement; `!p33r0x-list` -> answer by private
     *        messages. Anything else is ignored. Returns false when the
     *        connection is dead. Does not throw.
     * \endif
     */
    bool handle_line(const std::string& line);

    /**
     * \if RUSSIAN
     * \brief Сменить nick (коллизия 433: новый nick + повторная
     *        регистрация — на вызывающем).
     * \else
     * \brief Change the nick (the 433 collision: the new nick + a repeated
     *        registration — on the caller).
     * \endif
     */
    void set_nick(const std::string& nick) { opts_.nick = nick; }

    /**
     * \if RUSSIAN
     * \brief Текущий nick.
     * \else
     * \brief The current nick.
     * \endif
     */
    const std::string& nick() const { return opts_.nick; }

    /**
     * \if RUSSIAN
     * \brief Дескриптор сокета соединения (-1 если закрыто): для poll в
     *        цикле демона.
     * \else
     * \brief The connection socket descriptor (-1 if closed): for the
     *        daemon loop's poll.
     * \endif
     */
    int fd() const { return conn_.fd(); }

    /**
     * \if RUSSIAN
     * \brief Прочитать одну строку соединения (см. IrcConnection::recv_line):
     *        false при EOF/ошибке/таймауте.
     * \else
     * \brief Read one connection line (see IrcConnection::recv_line): false
     *        on EOF/error/timeout.
     * \endif
     */
    bool recv_line(std::string& out) { return conn_.recv_line(out); }

    /**
     * \if RUSSIAN
     * \brief Таймауты отправки/приёма соединения в мс (0 — без таймаута);
     *        после register_session вызывающий выставляет свои.
     * \else
     * \brief The connection send/receive timeouts, ms (0 — no timeout);
     *        after register_session the caller sets its own.
     * \endif
     */
    void set_timeouts(int send_ms, int recv_ms) const { conn_.set_timeouts(send_ms, recv_ms); }

private:
    /**
     * \if RUSSIAN
     * \brief Ответить nick'у списком личных сообщениями (`!p33r0x-peer` +
     *        `!p33r0x-end`), с cooldown на nick. Возвращает false, если
     *        соединение мертво.
     * \else
     * \brief Answer the nick with the list by private messages
     *        (`!p33r0x-peer` + `!p33r0x-end`), with the per-nick cooldown.
     *        Returns false when the connection is dead.
     * \endif
     */
    bool send_list(const std::string& nick);

    /**
     * \if RUSSIAN
     * \brief Периодическая очистка устаревших строк (не чаще, чем раз в
     *        prune_interval_ms_ = peer_ttl_ms/10). Защита от неограниченного
     *        роста таблицы, пока list-запросы редки. Не бросает.
     * \else
     * \brief Periodic stale-row cleanup (at most once per prune_interval_ms_
     *        = peer_ttl_ms/10). Guards against unbounded table growth while
     *        list queries are rare. Does not throw.
     * \endif
     */
    void maybe_prune(uint64_t now);

    /**
     * \if RUSSIAN
     * \brief Rate-limit анонсов: глобальное окно в 1 с, не более
     *        kMaxSeedsPerSecond анонсов в секунду. Ложь, если лимит исчерпан
     *        (анонс отбрасывается).
     * \else
     * \brief The announcement rate limit: a global 1 s window, at most
     *        kMaxSeedsPerSecond announcements per second. False when the
     *        limit is exhausted (the announcement is dropped).
     * \endif
     */
    bool try_consume_seed_slot(uint64_t now);

    /**
     * \if RUSSIAN
     * \brief SASL PLAIN-обмен (PLAN §5.8): CAP REQ :sasl, AUTHENTICATE
     *        PLAIN, челлендж, учётные данные base64("\0nick\0password"),
     *        результат 903/904/905, CAP END. Провал/нет ответа — не фатально
     *        (продолжаем без идентификации, результат в opts_.log). На время
     *        обмена приём ограничен таймаутом.
     * \else
     * \brief The SASL PLAIN exchange (PLAN §5.8): CAP REQ :sasl,
     *        AUTHENTICATE PLAIN, the challenge, the base64("\0nick\0password")
     *        credentials, the 903/904/905 result, CAP END. A failure/no
     *        answer is not fatal (continue unidentified; the result goes to
     *        opts_.log). During the exchange the receive side is bounded by
     *        the timeout.
     * \endif
     */
    void sasl_plain(const std::string& password);

    /**
     * \if RUSSIAN
     * \brief Фаза 1 SASL: ждать челлендж "AUTHENTICATE +" до дедлайна.
     *        Прочие строки (CAP LS и т.п.) игнорируются. Ложь при потере
     *        соединения, чужом ответе AUTHENTICATE или таймауте.
     * \else
     * \brief SASL phase 1: wait for the "AUTHENTICATE +" challenge until
     *        the deadline. Other lines (CAP LS etc.) are ignored. False on
     *        a lost connection, a foreign AUTHENTICATE reply or a timeout.
     * \endif
     */
    bool sasl_wait_challenge(uint64_t deadline);

    /**
     * \if RUSSIAN
     * \brief Фаза 2 SASL: ждать результат (903 — успех; 904/905 — провал)
     *        до дедлайна. Ложь при потере соединения, провале или таймауте.
     * \else
     * \brief SASL phase 2: wait for the result (903 — success; 904/905 —
     *        failure) until the deadline. False on a lost connection,
     *        failure or timeout.
     * \endif
     */
    bool sasl_wait_result(uint64_t deadline);

    /**
     * \if RUSSIAN
     * \brief SASL уже попыткался на этом соединении (433-перерегистрация
     *        не повторяет обмен — аккаунт уже идентифицирован).
     * \else
     * \brief SASL has already been attempted on this connection (the 433
     *        re-registration does not repeat the exchange — the account is
     *        identified already).
     * \endif
     */
    bool sasl_done_ = false;

    /**
     * \if RUSSIAN
     * \brief Соединение с IRC-сервером.
     * \else
     * \brief The connection to the IRC server.
     * \endif
     */
    bootstrap::IrcConnection conn_;
    /**
     * \if RUSSIAN
     * \brief Хранилище пиров (внешнее владение).
     * \else
     * \brief The peers store (externally owned).
     * \endif
     */
    PeerStore& store_;
    /**
     * \if RUSSIAN
     * \brief Параметры бота.
     * \else
     * \brief The bot parameters.
     * \endif
     */
    BotOptions opts_;
    /**
     * \if RUSSIAN
     * \brief Часы (unix-мс); внедрены для тестов.
     * \else
     * \brief The clock (unix ms); injectable for tests.
     * \endif
     */
    std::function<uint64_t()> clock_;
    /**
     * \if RUSSIAN
     * \brief Nick -> время последнего ответа на список (cooldown).
     * \else
     * \brief The nick -> the time of the last list answer (cooldown).
     * \endif
     */
    std::map<std::string, uint64_t> last_list_ms_;
    /**
     * \if RUSSIAN
     * \brief Время последнего prune (монотонные/unix-мс от clock_()).
     * \else
     * \brief The time of the last prune (clock_() ms).
     * \endif
     */
    uint64_t last_prune_ms_ = 0;
    /**
     * \if RUSSIAN
     * \brief Интервал prune: peer_ttl_ms/10 (вычисляется в конструкторе).
     * \else
     * \brief The prune interval: peer_ttl_ms/10 (computed in the ctor).
     * \endif
     */
    uint64_t prune_interval_ms_ = 0;
    /**
     * \if RUSSIAN
     * \brief Начало текущего 1-секундного окна rate-limit анонсов.
     * \else
     * \brief The start of the current 1 s seed rate-limit window.
     * \endif
     */
    uint64_t seed_window_start_ = 0;
    /**
     * \if RUSSIAN
     * \brief Число принятых анонсов в текущем окне rate-limit.
     * \else
     * \brief The announcements accepted in the current rate-limit window.
     * \endif
     */
    uint32_t seed_count_ = 0;
    /**
     * \if RUSSIAN
     * \brief Начало текущего 1-секундного окна глобального rate-limit
     *        ответов на список (аудит B4).
     * \else
     * \brief The start of the current 1 s global list-answer rate-limit
     *        window (audit B4).
     * \endif
     */
    uint64_t list_window_start_ = 0;
    /**
     * \if RUSSIAN
     * \brief Число выданных ответов на список в текущем окне (аудит B4).
     * \else
     * \brief The list answers given in the current window (audit B4).
     * \endif
     */
    uint32_t list_count_ = 0;
};

} // namespace p33r0x::ircbot

#endif // P33R0X_IRC_BOT_BOT_H