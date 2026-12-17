// Fuzz Endstone's log TextFormatter: every logged line (chat messages and player names reach it)
// has Minecraft section-sign colour codes turned into ANSI and non-SGR escape sequences stripped.
// Each input is formatted with colours on and off.
#include <cstddef>
#include <cstdint>
#include <ctime>

#include "endstone/core/spdlog/text_formatter.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    const spdlog::details::log_msg msg{"fuzz", spdlog::level::info,
                                       {reinterpret_cast<const char *>(data), size}};
    for (bool colors : {true, false}) {
        endstone::core::TextFormatter formatter{colors};
        spdlog::memory_buf_t dest;
        formatter.format(msg, std::tm{}, dest);
        auto clone = formatter.clone();
        spdlog::memory_buf_t dest2;
        clone->format(msg, std::tm{}, dest2);
        if (dest.size() != dest2.size()) {
            __builtin_trap();  // a clone must format identically
        }
    }
    return 0;
}
