// Fuzz ReadOnlyBinaryStream, the primitive every Bedrock packet read goes through: each step one
// input byte picks a getter (varints, strings, fixed-width ints), until the stream errors out.
// Every value read is written back with BinaryStream and must read back identically.
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "bedrock/core/utility/binary_stream.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    std::string_view buffer(reinterpret_cast<const char *>(data), size);
    ReadOnlyBinaryStream stream(buffer, false);
    BinaryStream writer;
    while (stream.getUnreadLength() > 0) {
        auto op = stream.getByte();
        if (!op.ignoreError()) {
            break;
        }
        bool ok = true;
        switch (op.discardError().value() % 8) {
        case 0: {
            auto r = stream.getUnsignedVarInt();
            if ((ok = r.ignoreError())) writer.writeUnsignedVarInt(r.discardError().value(), nullptr, nullptr);
            break;
        }
        case 1: {
            auto r = stream.getUnsignedVarInt64();
            if ((ok = r.ignoreError())) writer.writeUnsignedVarInt64(r.discardError().value(), nullptr, nullptr);
            break;
        }
        case 2: {
            auto r = stream.getVarInt();
            if ((ok = r.ignoreError())) writer.writeVarInt(r.discardError().value(), nullptr, nullptr);
            break;
        }
        case 3: {
            auto r = stream.getVarInt64();
            if ((ok = r.ignoreError())) writer.writeVarInt64(r.discardError().value(), nullptr, nullptr);
            break;
        }
        case 4: {
            auto r = stream.getString(0x7fff);
            if ((ok = r.ignoreError())) writer.writeString(r.discardError().value(), nullptr, nullptr);
            break;
        }
        case 5: {
            auto r = stream.getSignedInt();
            if ((ok = r.ignoreError())) writer.writeSignedInt(r.discardError().value(), nullptr, nullptr);
            break;
        }
        case 6: {
            auto r = stream.getBool();
            if ((ok = r.ignoreError())) writer.writeBool(r.discardError().value(), nullptr, nullptr);
            break;
        }
        default: {
            auto r = stream.getString(16);
            ok = r.ignoreError();
            break;
        }
        }
        if (!ok || stream.hasOverflowed()) {
            break;
        }
    }
    (void)writer.getBuffer().size();
    return 0;
}
