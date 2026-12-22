#ifndef LIARA_UTILITIES_HPP
#define LIARA_UTILITIES_HPP

#include "common.hpp"

#include <algorithm>
#include <cctype>

namespace liara {

/// lowercase an ascii string
inline std::string to_lower(std::string s) {
    for (size_t i = 0; i < s.size(); ++i) {
        s[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    }
    return s;
}

/// encode as base64, used to compare basic auth credentials
inline std::string base64_encode(const std::string& in) {
    static const char* table =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    uint32_t buffer = 0;
    int bits = 0;

    for (size_t i = 0; i < in.size(); ++i) {
        buffer = (buffer << 8) | static_cast<uint8_t>(in[i]);
        bits += 8;

        while (bits >= 6) {
            bits -= 6;
            out += table[(buffer >> bits) & 0x3f];
        }
    }

    if (bits > 0) {
        out += table[(buffer << (6 - bits)) & 0x3f];
    }
    while (out.size() % 4 != 0) {
        out += '=';
    }

    return out;
}

} // namespace liara

#endif // LIARA_UTILITIES_HPP
