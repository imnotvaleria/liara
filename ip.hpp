#ifndef LIARA_IP_HPP
#define LIARA_IP_HPP

#include "common.hpp"

namespace liara {

/// ip address encoder
/**
 * Converts an address into socks5 binary format
 * 
 * @param [in] address the ip address to encode
 * @param [in] port the destination port
 * 
 * @return the encoded address and port
 */
inline std::string ip_encoder(const asio::ip::address& addr, uint16_t port) {
    std::string buffer;

    if (addr.is_v4()) {
        // asio buffering
        const asio::ip::address_v4::bytes_type bytes = addr.to_v4().to_bytes();

        // manual construction
        buffer += '\x01';
        buffer.append(bytes.begin(), bytes.end());
    } else {
        // asio buffering
        const asio::ip::address_v6::bytes_type bytes = addr.to_v6().to_bytes();

        // manual
        buffer += '\x04';
        buffer.append(bytes.begin(), bytes.end());
    }

    // final (uint16)
    buffer += static_cast<char>(port >> 8);
    buffer += static_cast<char>(port & 0xff);

    return buffer;
}

/// ip decoder
/**
 * Converts a buffer into socks5 object
 * 
 * I changed buffer.data() to &buffer[0] to maintain compatibility with
 * older compilers
 * 
 * @param [in] in the buffer
 * @param [in] offset the position to start decoding from
 * @param [out] host the decoded hostname or ip address
 * @param [out] port the decoded port
 * 
 * @return the number of bytes used
 */
inline size_t ip_decoder(const std::string& buffer, size_t offset,
    std::string& host, uint16_t& port
) {
    // Check for malfored input
    if (buffer.size() < offset + 2) {
        return 0;
    }

    // get atyp
    const uint8_t atyp = static_cast<uint8_t>(buffer[offset]);

    size_t start = offset + 1;
    size_t length = 0;

    if (atyp == 0x01) {
        length = 4;
    } else if (atyp == 0x04) {
        length = 16;
    } else if (atyp == 0x03) {
        length = static_cast<uint8_t>(buffer[start]);
        ++start;
    }

    // sanity check
    if (length == 0 || buffer.size() < start + length + 2) {
        return 0;
    }

    if (atyp == 0x01) {
        asio::ip::address_v4::bytes_type bytes;

        memcpy(
            &bytes[0],
            buffer.data() + start,
            length
        );

        host = asio::ip::address_v4(bytes).to_string();

    } else if (atyp == 0x04) {
        asio::ip::address_v6::bytes_type bytes;

        memcpy(
            &bytes[0],
            buffer.data() + start,
            length
        );

        host = asio::ip::address_v6(bytes).to_string();

    } else {
        host = buffer.substr(start, length);
    }

    const size_t end = start + length;

    port = static_cast<uint16_t>(
        (
            static_cast<uint8_t>(buffer[end]) << 8
        ) |
            static_cast<uint8_t>(buffer[end + 1])
    );

    return end + 2 - offset;
}

} // namespace liara

#endif // LIARA_IP_HPP
