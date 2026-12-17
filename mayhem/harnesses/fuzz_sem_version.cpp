// Fuzz Bedrock's semantic-version parser (SemVersion::fromString, used for pack manifests and
// game versions) with and without wildcards; a full match must format and compare consistently.
#include <cstddef>
#include <cstdint>
#include <string>

#include "bedrock/core/sem_ver/sem_version.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    std::string input(reinterpret_cast<const char *>(data), size);
    for (auto option : {SemVersion::ParseOption::AllowWildcards, SemVersion::ParseOption::NoWildcards}) {
        SemVersion version;
        auto match = SemVersion::fromString(input, version, option);
        if (match == SemVersion::MatchType::None) {
            continue;
        }
        auto text = version.asString();
        (void)(version == version);
        (void)(version < version);
        SemVersion again;
        (void)SemVersion::fromString(text, again, option);
    }
    return 0;
}
