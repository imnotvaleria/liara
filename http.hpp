#ifndef LIARA_HTTP_HPP
#define LIARA_HTTP_HPP

#include <string>
#include <cstdint>
#include <sstream>

namespace liara {
namespace http {

enum status {
    bad_request = 400,
    forbidden = 403,
    method_not_allowed = 405,
    bad_gateway = 502
};

inline std::string response(uint16_t status) {
    std::ostringstream ss;

    ss << "HTTP/1.1 " << status << "\r\n"
       << "Connection: close\r\n"
       << "Content-Length: 0\r\n\r\n";

    return ss.str();
}

inline std::string established() {
    return "HTTP/1.1 200 Connection Established\r\n\r\n";
}

}
}

#endif // LIARA_HTTP_HPP
