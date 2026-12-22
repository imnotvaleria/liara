#ifndef LIARA_SOCKS_HPP
#define LIARA_SOCKS_HPP

#include "common.hpp"
#include "ip.hpp"

namespace liara {

static const uint8_t socks_version = 0x05;
static const uint8_t cmd_connect = 0x01;
static const uint8_t cmd_udp_associate = 0x03;

static const uint8_t rep_succeeded = 0x00;
static const uint8_t rep_general_failure = 0x01;
static const uint8_t rep_not_allowed = 0x02;
static const uint8_t rep_host_unreachable = 0x04;
static const uint8_t rep_connection_refused = 0x05;
static const uint8_t rep_command_not_supported = 0x07;

/// make a socks5 reply
inline std::string socks_reply(
    uint8_t rep, const asio::ip::address& address = asio::ip::address_v4(), uint16_t port = 0
) {
    std::string out;
    out += static_cast<char>(socks_version);
    out += static_cast<char>(rep);
    out += '\0';
    return out + encode_address(address, port);
}

} // namespace liara

#endif // LIARA_SOCKS_HPP
