#!/usr/bin/env bash
#
# mayhem/build.sh — build Endstone's standalone parsers into libFuzzer harnesses + the upstream
# gtest cases that cover them.
#
# Upstream's own build (Conan 2 + CMake, clang + libc++, ~25 Conan packages built from source:
# boost, sentry-native, pybind11, cpptrace, funchook, ...) produces a runtime that is injected into
# the closed-source Bedrock Dedicated Server; most of src/bedrock only declares functions whose
# bodies live in that binary. So this compiles exactly the upstream translation units the harnesses
# and tests reach (NBT, BinaryStream, UUID, SemVersion, command usage grammar, ban lists,
# log text formatter), straight from src/, against
# apt's boost/gtest/nlohmann-json/date/spdlog and the header-only entt / expected-lite / magic_enum pinned in the image under
# /opt/toolchains/deps (Dockerfile). Everything resolves offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

DEPS=/opt/toolchains/deps
INCLUDES="-I$SRC/src -I$SRC/include -I$SRC/mayhem/harnesses \
  -I$DEPS/entt-3.16.0/src/src -I$DEPS/expected-lite-0.9.0/src/include -I$DEPS/magic_enum-0.9.7/src/include"
# Upstream builds against libc++, whose headers pull in <memory>/<cstring> transitively; with the
# image's libstdc++ (which apt's googletest is built against) a few headers miss them, so force them.
CXXSTD="-std=c++23 -include memory -include cstring"
# apt's spdlog is the compiled, external-fmt flavour (upstream uses spdlog with std::format).
LIBS="-lspdlog -lfmt"

# Upstream translation units under test.
SOURCES=(
  src/bedrock/nbt/compound_tag.cpp
  src/bedrock/nbt/list_tag.cpp
  src/bedrock/nbt/nbt_io.cpp
  src/bedrock/nbt/tag.cpp
  src/bedrock/util/data_io.cpp
  src/bedrock/diagnostics/log_fmt.cpp
  src/bedrock/core/utility/binary_stream.cpp
  src/bedrock/platform/uuid.cpp
  src/bedrock/core/sem_ver/sem_version.cpp
  src/endstone/core/ban/player_ban_list.cpp
  src/endstone/core/ban/ip_ban_list.cpp
  src/endstone/core/spdlog/text_formatter.cpp
  src/endstone/core/nbt.cpp
  src/endstone/core/command/command_lexer.cpp
  src/endstone/core/command/command_usage_parser.cpp
)
HARNESSES=(fuzz_nbt fuzz_binary_stream fuzz_command_usage fuzz_uuid fuzz_sem_version fuzz_ban_list fuzz_text_formatter)
TESTS=(
  tests/test_nbt.cpp
  tests/bedrock/test_binary_stream.cpp
  tests/bedrock/test_uuid.cpp
  tests/bedrock/test_sem_version.cpp
  tests/test_player_ban_list.cpp
  tests/test_text_formatter.cpp
  tests/test_command_lexer.cpp
  tests/test_command_usage_parser.cpp
)

# Build directories live under build/, which upstream's .gitignore already ignores.
OUT="$SRC/build/mayhem"
mkdir -p "$OUT/fuzz" "$OUT/test"

obj_list() { local d="$1"; shift; for s in "$@"; do printf '%s ' "$d/$(echo "$s" | tr / _).o"; done; }

# 1) Sanitized + DWARF-3 build of the project code and the harnesses.
# -fsanitize=fuzzer-no-link puts libFuzzer's coverage instrumentation on the project code too.
FUZZ_FLAGS="$CXXSTD $INCLUDES $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link"
for s in "${SOURCES[@]}"; do
  o="$OUT/fuzz/$(echo "$s" | tr / _).o"; rm -f "$o"
  $CXX $FUZZ_FLAGS -c "$SRC/$s" -o "$o" &
  while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
for j in $(jobs -p); do wait "$j"; done
FUZZ_OBJS=$(obj_list "$OUT/fuzz" "${SOURCES[@]}")

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/fuzz/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/fuzz/lsan_off.o"

for h in "${HARNESSES[@]}"; do
  $CXX $FUZZ_FLAGS -c "$SRC/mayhem/harnesses/$h.cpp" -o "$OUT/fuzz/$h.o"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/$h.o" $FUZZ_OBJS "$OUT/fuzz/lsan_off.o" \
    $LIBS -o "$OUT/$h"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/fuzz/standalone_main.o" "$OUT/fuzz/$h.o" $FUZZ_OBJS \
    "$OUT/fuzz/lsan_off.o" $LIBS -o "$OUT/$h-standalone"
done

# 2) Upstream's gtest cases for the same code, with normal (unsanitized) flags.
TEST_FLAGS="$CXXSTD $INCLUDES -O1 $COVERAGE_FLAGS"
for s in "${SOURCES[@]}" "${TESTS[@]}"; do
  o="$OUT/test/$(echo "$s" | tr / _).o"; rm -f "$o"
  $CXX $TEST_FLAGS -c "$SRC/$s" -o "$o" &
  while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
for j in $(jobs -p); do wait "$j"; done
# shellcheck disable=SC2046
$CXX $COVERAGE_FLAGS $(obj_list "$OUT/test" "${SOURCES[@]}" "${TESTS[@]}") \
  $LIBS -lgtest_main -lgtest -pthread -o "$OUT/endstone_test"

ls -l "$OUT"
