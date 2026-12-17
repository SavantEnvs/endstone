// Fuzz the ban-list files (banned-players.json / banned-ips.json): EndstonePlayerBanList and
// EndstoneIpBanList load() parse the JSON, convert each entry (name, UUID, xuid, IP) and its
// created/expires dates; the loaded list is queried, saved and reloaded. The first input byte
// picks the file (odd: banned-players.json, even: banned-ips.json); the rest is its content.
//
// The lists only read from a path, so each input is written to its own mkstemp() file under
// $TMPDIR and removed afterwards; nothing else persists between inputs.
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "endstone/core/ban/ip_ban_list.h"
#include "endstone/core/ban/player_ban_list.h"

namespace {
std::string writeTemp(const std::uint8_t *data, std::size_t size)
{
    const char *dir = std::getenv("TMPDIR");
    std::string path = std::string(dir && *dir ? dir : "/tmp") + "/endstone-ban-XXXXXX";
    int fd = mkstemp(path.data());
    if (fd < 0) {
        std::abort();
    }
    std::size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0) {
            std::abort();
        }
        off += static_cast<std::size_t>(n);
    }
    close(fd);
    return path;
}

template <typename List>
void exercise(const std::string &path)
{
    List list{path};
    if (!list.load()) {
        return;
    }
    for (const auto &entry : list.getEntries()) {
        if constexpr (requires { entry->getName(); }) {
            (void)list.isBanned(entry->getName());
        }
        else {
            (void)list.isBanned(entry->getAddress());
        }
    }
    if (list.save()) {
        List reloaded{path};
        (void)reloaded.load();
    }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    if (size < 1) {
        return -1;
    }
    const bool players = data[0] & 1;
    std::string path = writeTemp(data + 1, size - 1);
    if (players) {
        exercise<endstone::core::EndstonePlayerBanList>(path);
    }
    else {
        exercise<endstone::core::EndstoneIpBanList>(path);
    }
    std::remove(path.c_str());
    return 0;
}
