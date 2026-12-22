#ifndef LIARA_IP_HPP
#define LIARA_IP_HPP

#include "common.hpp"

namespace liara {

/// Encode an ip address and port
/**
 * converts an address into socks5 wire format
 *
 * @param [in] address the ip address to encode
 * @param [in] port the destination port
 * @return the encoded address and port
 */
inline std::string encode_address(const asio::ip::address& address, uint16_t port) {
    std::string out;

    if (address.is_v4()) {
        const asio::ip::address_v4::bytes_type bytes = address.to_v4().to_bytes();
        out += '\x01';
        out.append(bytes.begin(), bytes.end());
    } else {
        const asio::ip::address_v6::bytes_type bytes = address.to_v6().to_bytes();
        out += '\x04';
        out.append(bytes.begin(), bytes.end());
    }

    out += static_cast<char>(port >> 8);
    out += static_cast<char>(port & 0xff);
    return out;
}

/// Decode a socks5 address and port
/**
 * extracts an address and port from the input buffer
 *
 * @param [in] in the input buffer
 * @param [in] offset the position to start decoding from
 * @param [out] host the decoded hostname or ip address
 * @param [out] port the decoded port
 * @return the number of bytes used, or 0 if the input is short or invalid
 */
inline size_t decode_address(
    const std::string& in,
    size_t offset,
    std::string& host,
    uint16_t& port
) {
    if (in.size() < offset + 2) {
        return 0;
    }

    const uint8_t atyp = static_cast<uint8_t>(in[offset]);
    size_t start = offset + 1;
    size_t length = 0;

    if (atyp == 0x01) {
        length = 4;
    } else if (atyp == 0x04) {
        length = 16;
    } else if (atyp == 0x03) {
        length = static_cast<uint8_t>(in[start]);
        ++start;
    }

    if (length == 0 || in.size() < start + length + 2) {
        return 0;
    }

    if (atyp == 0x01) {
        asio::ip::address_v4::bytes_type bytes;
        std::memcpy(bytes.data(), in.data() + start, length);
        host = asio::ip::address_v4(bytes).to_string();
    } else if (atyp == 0x04) {
        asio::ip::address_v6::bytes_type bytes;
        std::memcpy(bytes.data(), in.data() + start, length);
        host = asio::ip::address_v6(bytes).to_string();
    } else {
        host = in.substr(start, length);
    }

    const size_t end = start + length;
    port = static_cast<uint16_t>(
        (static_cast<uint8_t>(in[end]) << 8) | static_cast<uint8_t>(in[end + 1])
    );
    return end + 2 - offset;
}

} // namespace liara

#endif // LIARA_IP_HPP
