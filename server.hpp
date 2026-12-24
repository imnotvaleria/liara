#ifndef LIARA_SERVER_HPP
#define LIARA_SERVER_HPP

#include "common.hpp"
#include "dns.hpp"
#include "ip.hpp"
#include "socks.hpp"
#include "http.hpp"
#include "tcp.hpp"
#include "udp.hpp"

#include <memory>
#include <websocketpp/logger/levels.hpp>

namespace liara {

/// A class representing a server
/**
 *
 */
class server : public websocketpp::endpoint<typename websocketpp::connection<websocketpp::config::asio>,
    websocketpp::config::asio>
{
public:
    /// The type of the parent class
    typedef websocketpp::endpoint<typename websocketpp::connection<websocketpp::config::asio>,
        websocketpp::config::asio> endpoint_type;

    typedef udp_asc::connect_handler connect_handler;

    server() : endpoint_type(true) {}

    void init(asio::io_context* io_context = nullptr) {
        if (io_context == nullptr) {
            endpoint_type::init_asio();
        } else {
            endpoint_type::init_asio(io_context);
        }

        m_acceptor = std::make_shared<asio::ip::tcp::acceptor>(
            get_io_context()
        );
    }

    liara::dns& dns() {
        return m_dns;
    }

    connection_ptr get_connection() {
        return endpoint_type::create_connection();
    }

    /// Set connect handler
    void set_connect_handler(connect_handler handler) {
        m_connect_handler = handler;
    }

    void listen(uint16_t port) {
        asio::error_code ec;

        asio::ip::tcp::endpoint endpoint(asio::ip::tcp::v4(), port);
        m_acceptor->open(endpoint.protocol(), ec);

        if (!ec) {
            m_acceptor->set_option(
                asio::socket_base::reuse_address(true), ec
            );
        }

        if (!ec) {
            m_acceptor->bind(endpoint, ec);
        }

        if (!ec) {
            m_acceptor->listen(
                asio::socket_base::max_listen_connections, ec
            );
        }

        if (ec) {
            asio::error_code ignored;
            m_acceptor->close(ignored);

            endpoint = asio::ip::tcp::endpoint(
                asio::ip::tcp::v6(), port
            );

            m_acceptor->open(endpoint.protocol(), ec);

            if (!ec) {
                m_acceptor->set_option(
                    asio::socket_base::reuse_address(true), ec
                );
            }

            if (!ec) {
                m_acceptor->set_option(
                    asio::ip::v6_only(false), ec
                );
            }

            if (!ec) {
                m_acceptor->bind(endpoint, ec);
            }

            if (!ec) {
                m_acceptor->listen(
                    asio::socket_base::max_listen_connections, ec
                );
            }
        }

        if (ec) {
            throw asio::system_error(ec);
        }

        m_alog->write(websocketpp::log::alevel::app,
            "accepting connections and listening on " + std::to_string(port));

        accept();
    }

    void accept() {
        std::shared_ptr<asio::ip::tcp::socket> socket
            = std::make_shared<asio::ip::tcp::socket>(get_io_context());

        m_acceptor->async_accept(*socket,
            [this, socket](const asio::error_code& ec) {
                if (!ec) {
                    detect(socket);
                }
                if (m_acceptor->is_open()) {
                    accept();
                }
            }
        );
    }

    void start_accept(asio::error_code & ec) {
        if (!transport_type::is_listening()) {
            ec = websocketpp::error::make_error_code(websocketpp::error::async_accept_not_listening);
            return;
        }

        ec = asio::error_code();
        connection_ptr con = get_connection();

        if (!con) {
          ec = websocketpp::error::make_error_code(websocketpp::error::con_creation_failed);
          return;
        }

        transport_type::async_accept(
            std::static_pointer_cast<transport_con_type>(con),
            std::bind(&server::handle_accept,this,con,std::placeholders::_1),
            ec
        );

        if (ec && con) {
            con->terminate(asio::error_code());
        }
    }

    void start_accept() {
        asio::error_code ec;
        start_accept(ec);
        if (ec) {
            throw websocketpp::exception(ec);
        }
    }

    void handle_accept(connection_ptr con, asio::error_code const & ec) {
        if (ec) {
            con->terminate(ec);

            if (ec == websocketpp::error::operation_canceled) {
                endpoint_type::m_elog->write(websocketpp::log::elevel::info,
                    "handle_accept error: "+ec.message());
            } else {
                endpoint_type::m_elog->write(websocketpp::log::elevel::rerror,
                    "handle_accept error: "+ec.message());
            }
        } else {
            con->start();
        }

        asio::error_code start_ec;
        start_accept(start_ec);

        if (start_ec == websocketpp::error::async_accept_not_listening) {
            endpoint_type::m_elog->write(websocketpp::log::elevel::info,
                "Stopping acceptance of new connections because the "
                "underlying transport is no longer listening.");

        } else if (start_ec) {
            endpoint_type::m_elog->write(websocketpp::log::elevel::rerror,
                "Restarting async_accept loop failed: "+ec.message());
        }
    }

    void detect(std::shared_ptr<asio::ip::tcp::socket> socket) {
        std::shared_ptr<char> first = std::make_shared<char>();
        socket->async_receive(asio::buffer(first.get(), 1),
            asio::socket_base::message_peek,
            [this, socket, first](const asio::error_code& ec, size_t size) {
                if (ec || size == 0) {
                    m_elog->write(websocketpp::log::elevel::rerror,
                        "Error detecting protocol: invalid frame");

                    asio::error_code ignored;
                    socket->close(ignored);
                    return;
                }

                if (static_cast<uint8_t>(*first) == socks5::version) {
                    socks5_session::ptr connection = std::make_shared<socks5_session>(
                        *this, std::move(*socket)
                    );
                    connection->start();

                    m_alog->write(websocketpp::log::alevel::app,
                        "Socks5 detected, connection state machine initialized"
                    );
                    return;
                }

                if (*first == 'C') {
                    http_session::ptr connection = std::make_shared<http_session>(
                        *this, std::move(*socket)
                    );

                    connection->start();

                    m_alog->write(websocketpp::log::alevel::app,
                        "HTTP detected, connection state machine initialized"
                    );
                    return;
                }

                asio::error_code error;
                connection_ptr connection = get_connection();

                if (!connection) {
                    socket->close(error);
                    return;
                }

                connection->get_raw_socket() = std::move(*socket);
                connection->start();

                m_alog->write(websocketpp::log::alevel::app,
                    "WebSocket detected, connection state machine initialized"
                );
            }
        );
    }

private:
    class http_session : public std::enable_shared_from_this<http_session> {
    public:
        typedef std::shared_ptr<http_session> ptr;
        typedef asio::ip::tcp tcp;

        http_session(server& owner, tcp::socket socket)
            : m_server(owner)
            , m_client_socket(std::move(socket))
            , m_remote_socket(owner.get_io_context())
            , m_resolver(owner.get_io_context())
        {
        }

        void start() {
            ptr self = shared_from_this();

            asio::async_read_until(m_client_socket,
                asio::dynamic_buffer(m_input, 16384), "\r\n\r\n",
                [self](const asio::error_code& ec, size_t size) {
                    if (ec) {
                        self->close();
                        return;
                    }

                    self->on_request(size);
                });
        }

    private:
        void on_request(size_t size) {
            std::istringstream request(m_input.substr(0, size));

            std::string method;
            std::string target;
            std::string version;

            request >> method >> target >> version;

            if (method != "CONNECT") {
                fail(405, "Method Not Allowed");
                return;
            }

            if (version != "HTTP/1.0" && version != "HTTP/1.1") {
                fail(400, "Bad Request");
                return;
            }

            if (!parse_target(target)) {
                fail(400, "Bad Request");
                return;
            }

            m_input.erase(0, size);

            if (m_server.m_connect_handler
                && !m_server.m_connect_handler(m_host, m_port)) {
                fail(403, "Forbidden");
                return;
            }

            if (!m_server.m_dns.rewrite(m_host)) {
                fail(502, "Bad Gateway");
                return;
            }

            connect();
        }

        bool parse_target(const std::string& target) {
            size_t colon = std::string::npos;

            if (!target.empty() && target[0] == '[') {
                size_t end = target.find(']');

                if (end == std::string::npos || end + 1 >= target.size()
                    || target[end + 1] != ':') {
                    return false;
                }

                m_host = target.substr(1, end - 1);
                colon = end + 1;
            } else {
                colon = target.rfind(':');

                if (colon == std::string::npos) {
                    return false;
                }

                m_host = target.substr(0, colon);

                if (m_host.find(':') != std::string::npos) {
                    return false;
                }
            }

            if (m_host.empty()) {
                return false;
            }

            const std::string service = target.substr(colon + 1);

            if (service.empty()) {
                return false;
            }

            unsigned int port = 0;

            for (size_t i = 0; i < service.size(); i++) {
                if (service[i] < '0' || service[i] > '9') {
                    return false;
                }

                port = port * 10 + (service[i] - '0');

                if (port > 65535) {
                    return false;
                }
            }

            if (port == 0) {
                return false;
            }

            m_port = static_cast<uint16_t>(port);
            return true;
        }

        void connect() {
            ptr self = shared_from_this();

            std::ostringstream service;
            service << m_port;

            m_resolver.async_resolve(m_host, service.str(),
                [self](
                    const asio::error_code& ec,
                    tcp::resolver::results_type results
            ) {
                    if (ec || results.empty()) {
                        self->fail(502, "Bad Gateway");
                        return;
                    }

                    asio::async_connect(
                        self->m_remote_socket,
                        results,
                        [self](
                            const asio::error_code& error,
                            const tcp::endpoint&
                        ) {
                            if (error) {
                                self->fail(502, "Bad Gateway");
                                return;
                            }

                            self->on_connect();
                        }
                    );
                }
            );
        }

        void on_connect() {
            ptr self = shared_from_this();

            std::shared_ptr<std::string> response =
                std::make_shared<std::string>(
                    "HTTP/1.1 200 Connection Established\r\n\r\n"
                );

            m_server.get_alog().write(websocketpp::log::alevel::app,
                "Proxy connect successful: HTTP/1.1 200 Connection Established"
            );

            asio::async_write( m_client_socket, asio::buffer(*response),
                [self, response](
                    const asio::error_code& ec,
                    size_t
                ) {
                    if (ec) {
                        self->close();
                        return;
                    }

                    self->tunnel();
                }
            );
        }

        void tunnel() {
            ptr self = shared_from_this();

            if (!m_input.empty()) {
                std::shared_ptr<std::string> pending =
                    std::make_shared<std::string>(std::move(m_input));

                asio::async_write( m_remote_socket, asio::buffer(*pending),
                    [self, pending](
                        const asio::error_code& ec,
                        size_t
                    ) {
                        if (ec) {
                            self->close();
                            return;
                        }

                        self->start_pipe();
                    }
                );

                return;
            }

            start_pipe();
        }

        void start_pipe() {
            std::shared_ptr<std::array<char, 16384> > client_buffer =
                std::make_shared<std::array<char, 16384> >();

            std::shared_ptr<std::array<char, 16384> > remote_buffer =
                std::make_shared<std::array<char, 16384> >();

            ptr self = shared_from_this();

            pipe(
                self,
                m_client_socket,
                m_remote_socket,
                client_buffer
            );

            pipe(
                self,
                m_remote_socket,
                m_client_socket,
                remote_buffer
            );
        }

        void fail(uint16_t status, const std::string& reason) {
            ptr self = shared_from_this();

            std::ostringstream ss;

            ss << "HTTP/1.1 " << status << " " << reason << "\r\n"
               << "Connection: close\r\n"
               << "Content-Length: 0\r\n\r\n";

            std::shared_ptr<std::string> response =
                std::make_shared<std::string>(ss.str());

            asio::async_write( m_client_socket, asio::buffer(*response),
                [self, response](
                    const asio::error_code&,
                    size_t
                ) {
                    self->close();
                }
            );

            m_server.get_elog().write(websocketpp::log::elevel::rerror,
                "Connection finished HTTP/1.1 "
                + std::to_string(status)
                + " "
                + reason);
        }

        void close() {
            asio::error_code ignored;

            m_resolver.cancel();

            m_client_socket.close(ignored);
            m_remote_socket.close(ignored);

            m_server.get_alog().write(websocketpp::log::alevel::disconnect,
                "local and remote sockets closed"
            );
        }

        server& m_server;

        tcp::socket m_client_socket;
        tcp::socket m_remote_socket;
        tcp::resolver m_resolver;

        std::string m_input;
        std::string m_host;

        uint16_t m_port = 0;
    };

    class socks5_session : public std::enable_shared_from_this<socks5_session> {
    public:
        typedef std::shared_ptr<socks5_session> ptr;
        typedef std::function<void()> next_handler;

        socks5_session(server& owner, asio::ip::tcp::socket socket)
            : m_server(owner)
            , m_client_socket(std::move(socket))
            , m_remote_socket(owner.get_io_context())
            , m_resolver(owner.get_io_context()) {
        }

        void start() {
            m_server.get_alog().write(websocketpp::log::alevel::app,
                "Connected Protocol Socks5 " +
                m_client_socket.remote_endpoint().address().to_string()
            );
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

            asio::async_read(m_client_socket, asio::dynamic_buffer(m_input, 512),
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

            std::shared_ptr<std::string> output = std::make_shared<std::string>(data);

            asio::async_write(m_client_socket, asio::buffer(*output),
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

            m_server.get_elog().write(websocketpp::log::elevel::rerror,
                "Connection Finished Socks5");
        }

        void on_greeting() {
            m_server.get_elog().write(websocketpp::log::elevel::rerror,
                "Connection Greeting Socks5");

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
                    self->fail(socks5::general_failure);
                    return;
                }

                self->read(size, [self, command]() {
                    self->dispatch_request(command);
                });
            });
        }

        void dispatch_request(uint8_t control) {
            std::string host;
            uint16_t port = 0;

            m_server.get_elog().write(websocketpp::log::elevel::rerror,
                "dispatching socks5 request with control opcode: "
                + std::to_string((int) control));

            const size_t used = ip_decoder(m_input, 3, host, port);

            if (used == 0 || m_input.size() < 3 + used) {
                fail(socks5::general_failure);
                return;
            }

            m_input.erase(0, 3 + used);

            if (control == socks5::connect) {
                if (m_server.m_connect_handler && !m_server.m_connect_handler(host, port)) {
                    fail(socks5::not_allowed);
                    return;
                }

                if (!m_server.m_dns.rewrite(host)) {
                    fail(socks5::host_unreachable);
                    return;
                }

                connect(host, port);

            } else if (control == socks5::udp_associate) {
                associate_udp();

            } else {
                fail(socks5::op_not_supported);
            }
        }

        void connect(const std::string& host, uint16_t port) {
            ptr self = shared_from_this();

            std::ostringstream service;
            service << port;

            m_resolver.async_resolve(host, service.str(),
                [self](const asio::error_code& ec,
                       asio::ip::tcp::resolver::results_type results) {
                    if (ec || results.empty()) {
                        self->fail(socks5::host_unreachable);
                        return;
                    }

                    asio::async_connect(self->m_remote_socket, results,
                        [self](const asio::error_code& error,
                               const asio::ip::tcp::endpoint&) {
                            if (error) {
                                self->fail(error == asio::error::connection_refused
                                    ? socks5::connection_refused
                                    : socks5::host_unreachable);

                                return;
                            }

                            asio::error_code ignored;
                            const asio::ip::tcp::endpoint local =
                                self->m_remote_socket.local_endpoint(ignored);

                            self->write(
                                socks5::response(
                                    socks5::succeeded,
                                    local.address(),
                                    local.port()
                                ),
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

            pipe(self,
                m_client_socket,
                m_remote_socket,
                client_buffer
            );

            pipe(self,
                m_remote_socket,
                m_client_socket,
                remote_buffer
            );

            m_server.get_alog().write(websocketpp::log::alevel::app,
                "Socks5: tunneling TCP successful"
            );
        }

        void associate_udp() {
            asio::error_code ec;
            const asio::ip::tcp::endpoint local = m_client_socket.local_endpoint(ec);

            if (ec) {
                fail(socks5::general_failure);
                return;
            }

            m_udp_relay = std::make_shared<udp_asc>(
                m_server.get_io_context(),
                m_server.m_dns,
                m_server.m_connect_handler,
                m_client_socket.remote_endpoint().address()
            );

            if (!m_udp_relay->start(local.address())) {
                fail(socks5::general_failure);
                return;
            }

            const asio::ip::udp::endpoint endpoint = m_udp_relay->get_endpoint();
            ptr self = shared_from_this();

            write(socks5::response(
                socks5::succeeded,
                endpoint.address(),
                endpoint.port()
            ),
                [self]() { self->watch_control(); });

            m_server.get_alog().write(websocketpp::log::alevel::app,
                "Socks5: Assosciating UDP"
            );
        }

        void watch_control() {
            ptr self = shared_from_this();
            std::shared_ptr<char> byte = std::make_shared<char>();

            m_client_socket.async_read_some(asio::buffer(byte.get(), 1),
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

            const asio::ip::address address = m_client_socket.local_endpoint(ignored).address();
            ptr self = shared_from_this();

            write(socks5::response(code, address, 0),
            [self]() {
                self->close();
            });

            m_server.get_elog().write(websocketpp::log::elevel::rerror,
                "Socks5 failure: " + std::to_string((int) code)
            );
        }

        server& m_server;
        asio::ip::tcp::socket m_client_socket;
        asio::ip::tcp::socket m_remote_socket;
        asio::ip::tcp::resolver m_resolver;
        std::string m_input;
        udp_asc::ptr m_udp_relay;
    };

    std::shared_ptr<asio::ip::tcp::acceptor> m_acceptor;
    liara::dns m_dns;
    connect_handler m_connect_handler;
};

} // namespace liara

#endif // LIARA_SERVER_HPP
