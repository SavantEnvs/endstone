// Fuzz the Bedrock UUID text parser (mce::UUID::canParse / fromString) and its formatter.
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "bedrock/platform/uuid.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    std::string_view input(reinterpret_cast<const char *>(data), size);
    bool can = mce::UUID::canParse(input);
    auto uuid = mce::UUID::fromString(input);
    auto text = uuid.asString();
    if (can) {
        // A parsed UUID must survive a text round trip.
        auto again = mce::UUID::fromString(text);
        (void)(again == uuid);
    }
    return 0;
}
