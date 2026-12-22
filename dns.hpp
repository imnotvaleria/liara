
#ifndef LIARA_DNS_HPP
#define LIARA_DNS_HPP

#include "common.hpp"
#include "utilities.hpp"

#include <map>
#include <set>
#include <cctype>

namespace liara {

/// A DNS resolver which maps custom records and private TLDs
/**
 * 
 */
class dns {
public:
    bool add_record(const std::string& name, const std::string& target) {
        std::string key = normalize(name);

        if (!is_valid_record_name(key)) {
            return false;
        }

        if (key.compare(0, 2, "*.") == 0) {
            m_wildcard_map[key.substr(2)] = target;
            return true;
        }

        m_exact_map[key] = target;

        return true;
    }

    bool add_private_tld(const std::string& tld) {
        const std::string key = normalize(tld);

        if (!is_valid_label(key)) {
            return false;
        }

        m_tld_list.insert(key);
        return true;
    }

    bool rewrite(std::string& host) const {
        const std::string name = normalize(host);

        if (!is_valid_domain(name)) {
            return false;
        }

        record_map::const_iterator it = m_exact_map.find(name);

        if (it != m_exact_map.end()) {
            host = it->second;
            return true;
        }

        for (size_t dot = name.find('.');
            dot != std::string::npos;
            dot = name.find('.', dot + 1)) {

            it = m_wildcard_map.find(name.substr(dot + 1));

            if (it != m_wildcard_map.end()) {
                host = it->second;
                return true;
            }
        }

        const size_t last_dot = name.rfind('.');

        if (last_dot != std::string::npos) {
            const std::string tld = name.substr(last_dot + 1);

            if (m_tld_list.count(tld) != 0) {
                return false;
            }
        }

        return true;
    }

private:
    typedef std::map<std::string, std::string> record_map;

    /**
     * Normalize a domain name
     */
    static std::string normalize(std::string name) {
        while (!name.empty() && name.back() == '.') {
            name.pop_back();
        }

        return to_lower(name);
    }

    /**
     * Validate a DNS label according to RFC 1123
     */
    static bool is_valid_label(const std::string& label) {
        if (label.empty() || label.size() > 63) {
            return false;
        }

        if (label.front() == '-' || label.back() == '-') {
            return false;
        }

        for (unsigned char c : label) {
            if (!std::isalnum(c) && c != '-') {
                return false;
            }
        }

        return true;
    }

    /**
     * Validate a qualified DNS hostname
     */
    static bool is_valid_domain(const std::string& name) {
        if (name.empty() || name.size() > 253) {
            return false;
        }

        size_t start = 0;

        while (start < name.size()) {
            const size_t end = name.find('.', start);
            const std::string label = name.substr(
                start,
                end == std::string::npos
                    ? std::string::npos
                    : end - start
            );

            if (!is_valid_label(label)) {
                return false;
            }

            if (end == std::string::npos) {
                break;
            }

            start = end + 1;
        }

        return true;
    }

    /**
     * Validate a wildcard record name
     */
    static bool is_valid_record_name(const std::string& name) {
        if (name.compare(0, 2, "*.") == 0) {
            return is_valid_domain(name.substr(2));
        }

        return is_valid_domain(name);
    }

    record_map m_exact_map;
    record_map m_wildcard_map;
    std::set<std::string> m_tld_list;
};

} // namespace liara

#endif // LIARA_DNS_HPP
