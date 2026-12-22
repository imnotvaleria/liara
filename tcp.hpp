#ifndef LIARA_TCP_HPP
#define LIARA_TCP_HPP

#include "common.hpp"

#include <array>

namespace liara {

/// Forward data between two TCP sockets
/**
 * reads from one socket and writes to the other
 * continues until the connection is closed or an error occurs
 * EOF shuts down the sending side of the destination socket
 * other errors close both sockets
 *
 * @param [in] owner the object keeping both sockets alive
 * @param [in] from the socket to read from
 * @param [in] to the socket to write to
 * @param [in] buffer the buffer used for transferring data
 */
template <typename owner_ptr>
inline void pipe(
    owner_ptr owner,
    asio::ip::tcp::socket& from,
    asio::ip::tcp::socket& to,
    std::shared_ptr<std::array<char, 16384> > buffer
) {
    from.async_read_some(
        asio::buffer(*buffer),
        [owner, &from, &to, buffer](const asio::error_code& ec, size_t size) {
            asio::error_code ignored;

            if (ec == asio::error::eof) {
                to.shutdown(asio::ip::tcp::socket::shutdown_send, ignored);
                return;
            }
            if (ec) {
                from.close(ignored);
                to.close(ignored);
                return;
            }

            asio::async_write(
                to,
                asio::buffer(*buffer, size),
                [owner, &from, &to, buffer](const asio::error_code& error, size_t) {
                    if (error) {
                        asio::error_code unused;
                        from.close(unused);
                        to.close(unused);
                        return;
                    }
                    pipe(owner, from, to, buffer);
                }
            );
        }
    );
}

} // namespace liara

#endif // LIARA_TCP_HPP
