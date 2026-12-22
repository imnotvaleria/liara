#ifndef LIARA_UDP_HPP
#define LIARA_UDP_HPP

#include "common.hpp"
#include "dns.hpp"
#include "ip.hpp"

#include <array>

namespace liara {

/// A socks5 UDP association without fragmentation
/**
 * receives UDP datagrams from the client, resolves their destinations,
 * and forwards them to remote hosts
 * replies are sent back to the client using the original source address
 */
class udp_association : public std::enable_shared_from_this<udp_association> {
public:
    typedef std::shared_ptr<udp_association> ptr;
    typedef asio::ip::udp udp_type;
    typedef std::function<bool(const std::string&, uint16_t)> connect_handler;

    udp_association(
        asio::io_context& io,
        const dns& records,
        const connect_handler& handler,
        const asio::ip::address& client
    )
        : m_dns(records)
        , m_connect_handler(handler)
        , m_client_address(client)
        , m_inbound(io)
        , m_outbound(io)
        , m_resolver(io)
        , m_client_port(0)
        , m_dual(false) {
    }

    /// Open and bind the UDP sockets
    /**
     * binds the inbound socket to the supplied local address
     * opens the outbound socket with IPv4-mapped IPv6 support when available
     * starts receiving client and remote datagrams on success
     *
     * @param [in] local the local address to bind to
     * @return true if both sockets were opened and bound successfully
     */
    bool start(const asio::ip::address& local) {
        asio::error_code ec;

        m_inbound.open(local.is_v4() ? udp_type::v4() : udp_type::v6(), ec);
        if (!ec) {
            m_inbound.bind(udp_type::endpoint(local, 0), ec);
        }
        if (ec) {
            return false;
        }

        udp_type protocol = udp_type::v6();
        m_outbound.open(protocol, ec);
        m_dual = !ec;
        if (m_dual) {
            m_outbound.set_option(asio::ip::v6_only(false), ec);
        } else {
            protocol = udp_type::v4();
            m_outbound.open(protocol, ec);
        }
        if (!ec) {
            m_outbound.bind(udp_type::endpoint(protocol, 0), ec);
        }
        if (ec) {
            return false;
        }

        read_client();
        read_remote();
        return true;
    }

    /// Get the local endpoint of the inbound socket
    /**
     * @return the bound UDP endpoint
     */
    udp_type::endpoint get_endpoint() const {
        asio::error_code ec;
        return m_inbound.local_endpoint(ec);
    }

    /// Close both sockets and cancel pending resolution
    void stop() {
        asio::error_code ec;
        m_inbound.close(ec);
        m_outbound.close(ec);
        m_resolver.cancel();
    }

private:
    /// Receive the next datagram from the client
    /**
     * processes received datagrams and continues receiving while the socket
     * remains open
     */
    void read_client() {
        ptr self = shared_from_this();
        m_inbound.async_receive_from(
            asio::buffer(m_client_buffer),
            m_sender,
            [self](const asio::error_code& ec, size_t size) {
                if (!self->m_inbound.is_open()) {
                    return;
                }
                if (!ec) {
                    self->on_client_datagram(size);
                }
                self->read_client();
            }
        );
    }

    /// Process a datagram received from the client
    /**
     * checks the sender address and socks5 UDP header
     * applies the connection handler and DNS records before resolving
     * the destination and forwarding the payload
     *
     * @param [in] size the received datagram size
     */
    void on_client_datagram(size_t size) {
        // only the host which owns the control connection may send
        if (m_sender.address() != m_client_address) {
            return;
        }
        m_client_port = m_sender.port();

        const std::string data(m_client_buffer.data(), size);
        std::string host;
        uint16_t port = 0;

        if (size < 4 || data[2] != 0) {
            return;
        }
        const size_t used = decode_address(data, 3, host, port);
        if (used == 0 || (m_connect_handler && !m_connect_handler(host, port))
            || !m_dns.rewrite(host)) {
            return;
        }

        const std::string payload = data.substr(3 + used);
        ptr self = shared_from_this();
        std::ostringstream service;
        service << port;

        m_resolver.async_resolve(
            host,
            service.str(),
            [self, payload](
                const asio::error_code& ec,
                udp_type::resolver::results_type results
            ) {
                if (ec || results.empty() || !self->m_outbound.is_open()) {
                    return;
                }

                udp_type::endpoint target = results.begin()->endpoint();
                if (self->m_dual && target.address().is_v4()) {
                    target.address(asio::ip::make_address_v6(
                        asio::ip::v4_mapped, target.address().to_v4()
                    ));
                }

                self->m_target_list.insert(target);
                asio::error_code ignored;
                self->m_outbound.send_to(asio::buffer(payload), target, 0, ignored);
            }
        );
    }

    /// Receive the next datagram from a remote host
    /**
     * processes received datagrams and continues receiving while the socket
     * remains open
     */
    void read_remote() {
        ptr self = shared_from_this();
        m_outbound.async_receive_from(
            asio::buffer(m_remote_buffer),
            m_remote,
            [self](const asio::error_code& ec, size_t size) {
                if (!self->m_outbound.is_open()) {
                    return;
                }
                if (!ec) {
                    self->on_remote_datagram(size);
                }
                self->read_remote();
            }
        );
    }

    /// Process a datagram received from a remote host
    /**
     * checks that the sender matches a previously resolved destination
     * encodes the source address and forwards the response to the client
     *
     * @param [in] size the received datagram size
     */
    void on_remote_datagram(size_t size) {
        if (m_client_port == 0 || m_target_list.count(m_remote) == 0) {
            return;
        }

        asio::ip::address source = m_remote.address();
        if (source.is_v6() && source.to_v6().is_v4_mapped()) {
            source = asio::ip::make_address_v4(
                asio::ip::v4_mapped, source.to_v6()
            );
        }

        std::string packet(3, '\0');
        packet += encode_address(source, m_remote.port());
        packet.append(m_remote_buffer.data(), size);

        asio::error_code ignored;
        m_inbound.send_to(
            asio::buffer(packet),
            udp_type::endpoint(m_client_address, m_client_port),
            0,
            ignored
        );
    }

    const dns& m_dns;
    const connect_handler& m_connect_handler;
    const asio::ip::address m_client_address;
    udp_type::socket m_inbound;
    udp_type::socket m_outbound;
    udp_type::resolver m_resolver;
    udp_type::endpoint m_sender;
    udp_type::endpoint m_remote;
    uint16_t m_client_port;
    bool m_dual;
    std::set<udp_type::endpoint> m_target_list;
    std::array<char, 65536> m_client_buffer;
    std::array<char, 65536> m_remote_buffer;
};

} // namespace liara

#endif // LIARA_UDP_HPP
