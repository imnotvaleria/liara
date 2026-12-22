#ifndef LIARA_SERVER_HPP
#define LIARA_SERVER_HPP

#include "common.hpp"
#include "dns.hpp"
#include "ip.hpp"
#include "socks.hpp"
#include "tcp.hpp"
#include "udp.hpp"

namespace liara {

/// A class representing a server
/**
 * detects the protocol from the first byte of each TCP connection
 * socks5 connections are handled by Liara and connections are passed to WebSocket++ for HTTP upgrade handling
 */
class server {
public:
    typedef websocketpp::server<websocketpp::config::asio> server_type;
    typedef udp_association::connect_handler connect_handler;

    explicit server(asio::io_context& io_context)
        : m_io_context(io_context) , m_acceptor(io_context)
    {
        m_server.init_asio(&m_io_context);
        m_server.clear_access_channels(websocketpp::log::alevel::all);
        m_server.clear_error_channels(websocketpp::log::elevel::all);
    }

    /// get the local websocket endpoint
    server_type& ws() {
        return m_server;
    }

    /// get the DNS resolver records
    liara::dns& dns() {
        return m_dns;
    }

    /// set the outgoing connection handler
    void set_connect_handler(connect_handler handler) {
        m_connect_handler = handler;
    }

    /// listen on the specified port number
    /**
     * binds one TCP acceptor and dispatches each connection by protocol
     */
    void listen(uint16_t port) {
        asio::ip::tcp::endpoint endpoint(asio::ip::tcp::v4(), port);
        m_acceptor.open(endpoint.protocol());
        m_acceptor.set_option(asio::socket_base::reuse_address(true));
        m_acceptor.bind(endpoint);
        m_acceptor.listen(asio::socket_base::max_listen_connections);
        accept();
    }

private:
    class session : public std::enable_shared_from_this<session> {
    public:
        typedef std::shared_ptr<session> ptr;
        typedef std::function<void()> next_handler;

        session(server& owner, asio::ip::tcp::socket socket)
            : m_server(owner)
            , m_client_socket(std::move(socket))
            , m_remote_socket(owner.m_io_context)
            , m_resolver(owner.m_io_context) {
        }

        void start() {
            ptr self = shared_from_this();
            read(2, [self]() {
                self->on_greeting();
            });
        }

    private:
        void read(size_t size, next_handler next) {
            if (m_input.size() >= size) {
                next();
                return;
            }

            ptr self = shared_from_this();
            asio::async_read(
                m_client_socket,
                asio::dynamic_buffer(m_input, 512),
                asio::transfer_at_least(size - m_input.size()),
                [self, next](const asio::error_code& ec, size_t) {
                    if (ec) {
                        self->close();
                        return;
                    }
                    next();
                }
            );
        }

        void write(const std::string& data, next_handler next) {
            ptr self = shared_from_this();
            std::shared_ptr<std::string> output =
                std::make_shared<std::string>(data);
            asio::async_write(
                m_client_socket,
                asio::buffer(*output),
                [self, output, next](const asio::error_code& ec, size_t) {
                    if (ec) {
                        self->close();
                        return;
                    }
                    if (next) {
                        next();
                    }
                }
            );
        }

        void close() {
            asio::error_code ignored;
            m_resolver.cancel();
            m_client_socket.close(ignored);
            m_remote_socket.close(ignored);
            if (m_udp_relay) {
                m_udp_relay->stop();
                m_udp_relay.reset();
            }
        }

        void on_greeting() {
            const size_t size = 2 + static_cast<uint8_t>(m_input[1]);
            ptr self = shared_from_this();
            read(size, [self, size]() {
                const bool no_auth = self->m_input.substr(2, size - 2).find('\0')
                    != std::string::npos;
                self->m_input.erase(0, size);

                if (!no_auth) {
                    self->write(std::string("\x05\xff", 2), [self]() {
                        self->close();
                    });
                    return;
                }

                self->write(std::string("\x05\x00", 2), [self]() {
                    self->on_request();
                });
            });
        }

        void on_request() {
            ptr self = shared_from_this();
            read(4, [self]() {
                const uint8_t command = static_cast<uint8_t>(self->m_input[1]);
                const uint8_t atyp = static_cast<uint8_t>(self->m_input[3]);
                size_t size = 0;

                if (atyp == 0x01) {
                    size = 10;
                } else if (atyp == 0x04) {
                    size = 22;
                } else if (atyp == 0x03) {
                    self->read(5, [self, command]() {
                        const size_t size = 7 + static_cast<uint8_t>(self->m_input[4]);
                        self->read(size, [self, command]() {
                            self->dispatch_request(command);
                        });
                    });
                    return;
                } else {
                    self->fail(rep_general_failure);
                    return;
                }

                self->read(size, [self, command]() {
                    self->dispatch_request(command);
                });
            });
        }

        void dispatch_request(uint8_t command) {
            std::string host;
            uint16_t port = 0;
            const size_t used = decode_address(m_input, 3, host, port);
            if (used == 0 || m_input.size() < 3 + used) {
                fail(rep_general_failure);
                return;
            }
            m_input.erase(0, 3 + used);

            if (command == cmd_connect) {
                if (m_server.m_connect_handler
                    && !m_server.m_connect_handler(host, port)) {
                    fail(rep_not_allowed);
                    return;
                }
                if (!m_server.m_dns.rewrite(host)) {
                    fail(rep_host_unreachable);
                    return;
                }
                connect(host, port);
            } else if (command == cmd_udp_associate) {
                associate_udp();
            } else {
                fail(rep_command_not_supported);
            }
        }

        void connect(const std::string& host, uint16_t port) {
            ptr self = shared_from_this();
            std::ostringstream service;
            service << port;
            m_resolver.async_resolve(
                host,
                service.str(),
                [self](const asio::error_code& ec,
                       asio::ip::tcp::resolver::results_type results) {
                    if (ec || results.empty()) {
                        self->fail(rep_host_unreachable);
                        return;
                    }
                    asio::async_connect(
                        self->m_remote_socket,
                        results,
                        [self](const asio::error_code& error,
                               const asio::ip::tcp::endpoint&) {
                            if (error) {
                                self->fail(error == asio::error::connection_refused
                                    ? rep_connection_refused : rep_host_unreachable);
                                return;
                            }
                            asio::error_code ignored;
                            const asio::ip::tcp::endpoint local =
                                self->m_remote_socket.local_endpoint(ignored);
                            self->write(
                                socks_reply(rep_succeeded, local.address(), local.port()),
                                [self]() { self->tunnel(); }
                            );
                        }
                    );
                }
            );
        }

        void tunnel() {
            std::shared_ptr<std::array<char, 16384> > client_buffer =
                std::make_shared<std::array<char, 16384> >();
            std::shared_ptr<std::array<char, 16384> > remote_buffer =
                std::make_shared<std::array<char, 16384> >();
            ptr self = shared_from_this();
            pipe(self, m_client_socket, m_remote_socket, client_buffer);
            pipe(self, m_remote_socket, m_client_socket, remote_buffer);
        }

        void associate_udp() {
            asio::error_code ec;
            const asio::ip::tcp::endpoint local = m_client_socket.local_endpoint(ec);
            if (ec) {
                fail(rep_general_failure);
                return;
            }

            m_udp_relay = std::make_shared<udp_association>(
                m_server.m_io_context,
                m_server.m_dns,
                m_server.m_connect_handler,
                m_client_socket.remote_endpoint().address()
            );
            if (!m_udp_relay->start(local.address())) {
                fail(rep_general_failure);
                return;
            }

            const asio::ip::udp::endpoint endpoint = m_udp_relay->get_endpoint();
            ptr self = shared_from_this();
            write(socks_reply(rep_succeeded, endpoint.address(), endpoint.port()),
                [self]() { self->watch_control(); });
        }

        void watch_control() {
            ptr self = shared_from_this();
            std::shared_ptr<char> byte = std::make_shared<char>();
            m_client_socket.async_read_some(
                asio::buffer(byte.get(), 1),
                [self, byte](const asio::error_code& ec, size_t) {
                    if (ec) {
                        self->close();
                        return;
                    }
                    self->watch_control();
                }
            );
        }

        void fail(uint8_t code) {
            asio::error_code ignored;
            const asio::ip::address address =
                m_client_socket.local_endpoint(ignored).address();
            ptr self = shared_from_this();
            write(socks_reply(code, address, 0), [self]() {
                self->close();
            });
        }

        server& m_server;
        asio::ip::tcp::socket m_client_socket;
        asio::ip::tcp::socket m_remote_socket;
        asio::ip::tcp::resolver m_resolver;
        std::string m_input;
        udp_association::ptr m_udp_relay;
    };

    /// accept the next TCP connection
    void accept() {
        std::shared_ptr<asio::ip::tcp::socket> socket =
            std::make_shared<asio::ip::tcp::socket>(m_io_context);
        m_acceptor.async_accept(*socket,
            [this, socket](const asio::error_code& ec) {
                if (!ec) {
                    detect(socket);
                }
                if (m_acceptor.is_open()) {
                    accept();
                }
            }
        );
    }

    /// inspect the first byte without consuming it
    void detect(std::shared_ptr<asio::ip::tcp::socket> socket) {
        std::shared_ptr<char> first = std::make_shared<char>();
        socket->async_receive(
            asio::buffer(first.get(), 1),
            asio::socket_base::message_peek,
            [this, socket, first](const asio::error_code& ec, size_t size) {
                if (ec || size == 0) {
                    asio::error_code ignored;
                    socket->close(ignored);
                    return;
                }

                if (static_cast<uint8_t>(*first) == socks_version) {
                    session::ptr connection = std::make_shared<session>(
                        *this, std::move(*socket)
                    );
                    connection->start();
                    return;
                }

                asio::error_code error;
                server_type::connection_ptr connection = m_server.get_connection();
                if (!connection) {
                    socket->close(error);
                    return;
                }

                connection->get_raw_socket() = std::move(*socket);
                connection->start();
            }
        );
    }

    asio::io_context& m_io_context;
    asio::ip::tcp::acceptor m_acceptor;
    server_type m_server;
    liara::dns m_dns;
    connect_handler m_connect_handler;
};

} // namespace liara

#endif // LIARA_SERVER_HPP
