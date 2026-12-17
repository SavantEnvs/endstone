// Fuzz Endstone's command usage grammar (CommandLexer + CommandUsageParser): the usage strings
// plugins declare for their commands, e.g. "/home <player: target> [mode: HomeMode]".
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "endstone/core/command/command_lexer.h"
#include "endstone/core/command/command_usage_parser.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    std::string_view input(reinterpret_cast<const char *>(data), size);

    endstone::core::CommandLexer lexer(input);
    for (std::size_t i = 0; i <= size + 1; ++i) {
        auto token = lexer.next();
        if (token.is(endstone::core::CommandLexer::TokenType::End)) {
            break;
        }
    }

    endstone::core::CommandUsageParser parser(input);
    auto result = parser.parse();
    if (result) {
        std::size_t n = result->command_name.size();
        for (const auto &p : result->parameters) {
            n += p.name.size() + p.type.size() + p.values.size();
        }
        (void)n;
    }
    return 0;
}
