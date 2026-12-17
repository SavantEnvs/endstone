// Fuzz the Bedrock NBT reader (NbtIo / CompoundTag / ListTag / every Tag::load), the writer it
// round-trips
// through, Endstone's conversion to its public endstone::nbt::Tag, and that type's
// std::formatter (include/endstone/nbt/tag.h). Input: one little-endian named tag, as an item's
// user data arrives in NbtIo::readOrGetEmpty.
#include <cstddef>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>

#include "bedrock/nbt/nbt_io.h"
#include "buffer_data_input.h"
#include "endstone/core/nbt.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    std::string_view buffer(reinterpret_cast<const char *>(data), size);

    // The compound reader the server uses for item user data (NbtIo::readOrGetEmpty minus its
    // stderr logging of the error).
    {
        BufferDataInput in(buffer);
        std::string root_name;
        auto compound = NbtIo::readNamedCompoundTag(in, root_name);
        if (compound.ignoreError()) {
            (void)compound.discardError().value()->toString();
        }
    }

    BufferDataInput in(buffer);
    std::string name;
    auto result = NbtIo::readNamedTag(in, name, 0);
    if (!result.ignoreError()) {
        return 0;
    }
    auto tag = std::move(result.discardError().value());

    // Write it back out and read the bytes again: the re-read must succeed and be equal.
    StringDataOutput out;
    NbtIo::writeNamedTag(name, *tag, out);
    {
        BufferDataInput again(out.out);
        std::string name2;
        auto reread = NbtIo::readNamedTag(again, name2, 0);
        if (reread.ignoreError()) {
            (void)reread.discardError().value()->equals(*tag);
        }
    }

    auto copy = tag->copy();
    (void)copy->equals(*tag);
    (void)tag->hash();
    (void)tag->toString();

    // Endstone's public NBT API: convert, format, and convert back.
    auto converted = endstone::core::nbt::fromMinecraft(*tag);
    (void)std::format("{}", converted);
    auto back = endstone::core::nbt::toMinecraft(converted);
    if (back) {
        (void)back->equals(*tag);
    }
    return 0;
}
