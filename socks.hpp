#ifndef LIARA_SOCKS_HPP
#define LIARA_SOCKS_HPP

#include "common.hpp"
#include "ip.hpp"
#include <sys/stat.h>

namespace liara {
namespace socks5 {
    enum value {
        /// The version of the Socks protocol
        version = 0x05,

        /// Connect to the backend server
        connect = 0x01,

        /// UDP Associate (I'm not sure what exactly this is)
        udp_associate = 0x03,

        /// Success
        succeeded = 0x00,

        /// Error: Connection Refused
        connection_refused = 0x05,

        /// Opcode is not supported
        op_not_supported = 0x07,

        /// It's a general failure
        general_failure = 0x01,

        /// Error: Host Unreachable
        host_unreachable = 0x04,

        /// Rep not allowed
        not_allowed = 0x02,
    };

    inline std::string response(uint8_t opcode,
        const asio::ip::address& address = asio::ip::address_v4(), uint16_t port = 0
    ) {
        // Construct a basic Socks5 response
        std::string res;

        // Encode the version
        res += static_cast<char>(version);

        // push the opcode
        res += static_cast<char>(opcode);

        // null terminator
        res += '\0';

        // finalize
        return res
            + ip_encoder(address, port);
    }

} // namespace socks5

} // namespace liara

#endif // LIARA_SOCKS_HPP
