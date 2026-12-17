// IDataInput over a fuzz buffer, in the little-endian NBT disk format BDS reads.
//
// BytesDataInput's typed readers and StringByteInput live only inside the closed-source BDS
// binary (src/bedrock/util/string_byte_input.cpp is empty upstream), so the harnesses supply
// this adapter: strings are a uint16 length + bytes, long strings an int32 length + bytes,
// numbers are raw little-endian bytes, and every read fails cleanly when the buffer runs out.
#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <system_error>

#include "bedrock/util/data_io.h"

class BufferDataInput : public IDataInput {
public:
    explicit BufferDataInput(std::string_view buffer) : buffer_(buffer) {}

    Bedrock::Result<std::string> readStringResult() override
    {
        std::uint16_t len = 0;
        if (!readRaw(&len, sizeof(len))) {
            return BEDROCK_NEW_ERROR(std::errc::result_out_of_range);
        }
        return readText(len);
    }
    Bedrock::Result<std::string> readLongStringResult() override
    {
        std::int32_t len = 0;
        if (!readRaw(&len, sizeof(len)) || len < 0) {
            return BEDROCK_NEW_ERROR(std::errc::result_out_of_range);
        }
        return readText(static_cast<std::size_t>(len));
    }
    Bedrock::Result<float> readFloatResult() override { return readValue<float>(); }
    Bedrock::Result<double> readDoubleResult() override { return readValue<double>(); }
    Bedrock::Result<std::uint8_t> readByteResult() override { return readValue<std::uint8_t>(); }
    Bedrock::Result<std::int16_t> readShortResult() override { return readValue<std::int16_t>(); }
    Bedrock::Result<std::int32_t> readIntResult() override { return readValue<std::int32_t>(); }
    Bedrock::Result<std::int64_t> readLongLongResult() override { return readValue<std::int64_t>(); }
    Bedrock::Result<void> readBytesResult(void *data, std::uint64_t bytes) override
    {
        if (!readRaw(data, bytes)) {
            return BEDROCK_NEW_ERROR(std::errc::result_out_of_range);
        }
        return {};
    }
    [[nodiscard]] std::size_t numBytesLeft() const override { return buffer_.size() - idx_; }

private:
    bool readRaw(void *out, std::uint64_t bytes)
    {
        if (bytes > numBytesLeft()) {
            return false;
        }
        if (bytes != 0) {
            std::memcpy(out, buffer_.data() + idx_, bytes);
        }
        idx_ += bytes;
        return true;
    }
    template <typename T>
    Bedrock::Result<T> readValue()
    {
        T value{};
        if (!readRaw(&value, sizeof(T))) {
            return BEDROCK_NEW_ERROR(std::errc::result_out_of_range);
        }
        return value;
    }
    Bedrock::Result<std::string> readText(std::size_t len)
    {
        if (len > numBytesLeft()) {
            return BEDROCK_NEW_ERROR(std::errc::result_out_of_range);
        }
        std::string s(buffer_.substr(idx_, len));
        idx_ += len;
        return s;
    }

    std::string_view buffer_;
    std::size_t idx_ = 0;
};

// IDataOutput collecting into a std::string (BytesDataOutput supplies the typed writers).
class StringDataOutput : public BytesDataOutput {
public:
    void writeBytes(const void *data, std::size_t bytes) override
    {
        out.append(static_cast<const char *>(data), bytes);
    }
    std::string out;
};
