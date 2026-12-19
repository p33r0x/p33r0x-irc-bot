# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Alexey Shvetsov <alexxyum@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://gnu.org>.

cmake_minimum_required(VERSION 3.28)
project(p33r0x-irc-bot
  VERSION 0.1.0
  DESCRIPTION "IRC rendezvous bot for p33r0x: peer announcements and discovery"
  LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# FHS install destinations (bin, sysconfdir, ...).
include(GNUInstallDirs)

# ---------------------------------------------------------------------------
# Custom build types for sanitizers, the gromacs style (same as p33r0x core):
# CMAKE_BUILD_TYPE=ASAN or TSAN selects per-config flag variables.
# ---------------------------------------------------------------------------
set(P33R0X_SANITIZER_ASAN_FLAGS
    "-O1 -g -fsanitize=address -fno-omit-frame-pointer" CACHE STRING
    "CXX flags for the ASAN build type" FORCE)
set(P33R0X_SANITIZER_TSAN_FLAGS
    "-O1 -g -fsanitize=thread -fno-omit-frame-pointer" CACHE STRING
    "CXX flags for the TSAN build type" FORCE)
mark_as_advanced(P33R0X_SANITIZER_ASAN_FLAGS P33R0X_SANITIZER_TSAN_FLAGS)

set(CMAKE_CXX_FLAGS_ASAN "${P33R0X_SANITIZER_ASAN_FLAGS}" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_TSAN "${P33R0X_SANITIZER_TSAN_FLAGS}" CACHE STRING "" FORCE)
set(CMAKE_EXE_LINKER_FLAGS_ASAN "-fsanitize=address" CACHE STRING "" FORCE)
set(CMAKE_EXE_LINKER_FLAGS_TSAN "-fsanitize=thread" CACHE STRING "" FORCE)
mark_as_advanced(CMAKE_CXX_FLAGS_ASAN CMAKE_CXX_FLAGS_TSAN
                 CMAKE_EXE_LINKER_FLAGS_ASAN CMAKE_EXE_LINKER_FLAGS_TSAN)

set(P33R0X_VALID_BUILD_TYPES
    "Debug" "Release" "MinSizeRel" "RelWithDebInfo" "ASAN" "TSAN")
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "Release"
      CACHE STRING
      "Choose the type of build, options are: ${P33R0X_VALID_BUILD_TYPES}."
      FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS
               ${P33R0X_VALID_BUILD_TYPES})
endif()
if(NOT "${CMAKE_BUILD_TYPE}" IN_LIST P33R0X_VALID_BUILD_TYPES)
  message(FATAL_ERROR
          "Unsupported value of -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}. "
          "Only ${P33R0X_VALID_BUILD_TYPES} are allowed (case-sensitive)")
endif()

# ---------------------------------------------------------------------------
# clang-tidy (native CMake mechanism). Config: .clang-tidy in the root.
# ---------------------------------------------------------------------------
option(P33R0X_ENABLE_CLANG_TIDY
        "Run clang-tidy as part of every compilation"
        OFF)
if(P33R0X_ENABLE_CLANG_TIDY)
  find_program(P33R0X_CLANG_TIDY NAMES clang-tidy REQUIRED)
  set(CMAKE_CXX_CLANG_TIDY "${P33R0X_CLANG_TIDY}")
endif()

# Doc-only configure: skip every dependency check and every build target,
# leaving only the Doxygen targets below — the documentation site and quick
# doc checks use it (no p33r0x-core/SQLite3/yaml-cpp/GTest needed, nothing
# is compiled; tests are skipped as well).
option(P33R0X_DOCS_ONLY
        "Configure only for the Doxygen documentation (no dependencies, no build targets)"
        OFF)
if(P33R0X_DOCS_ONLY)
  message(STATUS "Doc-only configure: only the 'doc' targets are available")
endif()

# ---------------------------------------------------------------------------
# Dependencies.
#
# p33r0x core as a native CMake package: find_package provides the
# p33r0x::core imported target — the public include interface, the link
# interface (OpenSSL::Crypto) and the library's VERSION/SOVERSION. IrcConnection,
# the !p33r0x-* message format and NodeId come from there (one source of
# truth for the protocol). Development against a staged/local install:
#   CMAKE_PREFIX_PATH=<core-prefix> cmake --preset dev
# (see README.md).
# ---------------------------------------------------------------------------
if(NOT P33R0X_DOCS_ONLY)
  find_package(p33r0x-core REQUIRED)
  find_package(SQLite3 REQUIRED)
  # yaml-cpp parses the daemon config (the same library the core uses for
  # the bootstrap config).
  find_package(yaml-cpp REQUIRED)
endif()

# ---------------------------------------------------------------------------
# The daemon.
# ---------------------------------------------------------------------------
if(NOT P33R0X_DOCS_ONLY)
  add_executable(p33r0x-irc-bot
                 src/main.cpp src/bot.cpp src/store.cpp src/config.cpp)
  target_link_libraries(p33r0x-irc-bot PRIVATE p33r0x::core SQLite::SQLite3
                        yaml-cpp::yaml-cpp)
  target_compile_definitions(p33r0x-irc-bot PRIVATE
      P33R0X_VERSION="${PROJECT_VERSION}"
      P33R0X_SYSCONFDIR="${CMAKE_INSTALL_FULL_SYSCONFDIR}")
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(p33r0x-irc-bot PRIVATE -Wall -Wextra)
  endif()

  # FHS installation: the binary, the systemd unit (templated: the binary
  # path is the install one) and the default configuration file.
  install(TARGETS p33r0x-irc-bot RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

  set(P33R0X_SYSTEMD_UNIT_DIR "lib/systemd/system" CACHE STRING
      "systemd unit directory (Gentoo/Debian/Fedora: lib/systemd/system)")
  configure_file(${CMAKE_CURRENT_SOURCE_DIR}/systemd/p33r0x-irc-bot.service.in
                 ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-irc-bot.service @ONLY)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-irc-bot.service
          DESTINATION ${P33R0X_SYSTEMD_UNIT_DIR})
  install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/config/irc-bot.yaml
          DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/p33r0x)
endif()

# ---------------------------------------------------------------------------
# Tests (GoogleTest, discovered by ctest).
# ---------------------------------------------------------------------------
option(P33R0X_BUILD_TESTS "Build p33r0x-irc-bot tests" ON)
if(NOT P33R0X_DOCS_ONLY AND P33R0X_BUILD_TESTS)
  find_package(GTest REQUIRED)
  include(CTest)
  include(GoogleTest)

  add_executable(test_store tests/test_store.cpp src/store.cpp)
  target_link_libraries(test_store PRIVATE p33r0x::core
                        SQLite::SQLite3 GTest::gtest GTest::gtest_main)
  target_include_directories(test_store PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_store PRIVATE -Wall -Wextra)
  endif()
  gtest_discover_tests(test_store)

  add_executable(test_bot tests/test_bot.cpp src/bot.cpp src/store.cpp)
  target_link_libraries(test_bot PRIVATE p33r0x::core
                        SQLite::SQLite3 GTest::gtest GTest::gtest_main)
  target_include_directories(test_bot PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_bot PRIVATE -Wall -Wextra)
  endif()
  gtest_discover_tests(test_bot)

  # config.cpp uses is_valid_nick from bot.cpp, which references PeerStore.
  add_executable(test_config tests/test_config.cpp src/config.cpp src/bot.cpp
                 src/store.cpp)
  target_link_libraries(test_config PRIVATE p33r0x::core SQLite::SQLite3
                        yaml-cpp::yaml-cpp GTest::gtest GTest::gtest_main)
  target_include_directories(test_config PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                             ${CMAKE_CURRENT_SOURCE_DIR}/src)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_config PRIVATE -Wall -Wextra)
  endif()
  gtest_discover_tests(test_config)
endif()

# ---------------------------------------------------------------------------
# Doxygen documentation — separate `doc` targets (not part of ALL).
# Both languages are built at once: EN (docs/en/html) and RU (docs/ru/html).
#   ENABLED_SECTIONS selects which \if-block to render (RUSSIAN or empty=EN);
#   OUTPUT_LANGUAGE translates Doxygen's boilerplate strings.
# Targets: `doc` (both), `doc-en`, `doc-ru` (individually).
# ---------------------------------------------------------------------------
find_program(P33R0X_DOXYGEN_EXECUTABLE doxygen)
if(P33R0X_DOXYGEN_EXECUTABLE)
  foreach(_lang en ru)
    if(_lang STREQUAL "en")
      set(P33R0X_DOC_LANG "English")
      set(P33R0X_DOX_SECTIONS "")
    else()
      set(P33R0X_DOC_LANG "Russian")
      set(P33R0X_DOX_SECTIONS "RUSSIAN")
    endif()
    set(P33R0X_DOX_DIR ${_lang})
    set(P33R0X_DOC_MAINPAGE ${CMAKE_CURRENT_SOURCE_DIR}/src/mainpage.md)
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/Doxyfile.in
                   ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile-${_lang} @ONLY)
    add_custom_target(doc-${_lang}
      COMMAND ${CMAKE_COMMAND} -E make_directory
              ${CMAKE_CURRENT_BINARY_DIR}/docs/${_lang}
      COMMAND ${P33R0X_DOXYGEN_EXECUTABLE}
              ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile-${_lang}
      WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
      COMMENT "p33r0x-irc-bot API docs (${P33R0X_DOC_LANG}) -> docs/${_lang}/html"
      VERBATIM)
  endforeach()
  unset(P33R0X_DOC_LANG)
  unset(P33R0X_DOX_SECTIONS)
  unset(P33R0X_DOX_DIR)
  unset(P33R0X_DOC_MAINPAGE)
  add_custom_target(doc DEPENDS doc-en doc-ru)
else()
  message(
    STATUS "doxygen not found — targets 'doc'/'doc-en'/'doc-ru' disabled")
endif()