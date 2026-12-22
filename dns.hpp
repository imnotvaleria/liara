#ifndef LIARA_DNS_HPP
#define LIARA_DNS_HPP

#include "common.hpp"
#include "utilities.hpp"

#include <set>

namespace liara {

/// A dns resolver which supports custom records and private tlds
/**
 * resolves public domains to private ips using user supplied records
 * supports exact domain names and wildcard records
 */
class dns {
public:
    /**
     * add a domain record
     *
     * @param [in] name the domain name to resolve
     * @param [in] target the ip address or hostname to resolve to
     */
    void add_record(const std::string& name, const std::string& target) {
        const std::string key = normalize(name);

        if (key.compare(0, 2, "*.") == 0) {
            m_wildcard_map[key.substr(2)] = target;
            return;
        }

        m_exact_map[key] = target;

        const std::string tld = key.substr(key.rfind('.') + 1);

        if (tld != "com" && tld != "net" && tld != "org"
            && tld != "io" && tld != "in") {
            m_tld_list.insert(tld);
        }
    }

    /**
     * rewrite a hostname using the stored records
     *
     * @param [in,out] host the hostname to resolve
     * @return false if the name is private and has no record
     */
    bool rewrite(std::string& host) const {
        const std::string name = normalize(host);
        record_map::const_iterator it = m_exact_map.find(name);

        if (it != m_exact_map.end()) {
            host = it->second;
            return true;
        }

        for (size_t dot = name.find('.'); dot != std::string::npos;
            dot = name.find('.', dot + 1)
        ) {
            it = m_wildcard_map.find(name.substr(dot + 1));

            if (it != m_wildcard_map.end()) {
                host = it->second;
                return true;
            }
        }

        return m_tld_list.count(
            name.substr(name.rfind('.') + 1)
        ) == 0;
    }

private:
    typedef std::map<std::string, std::string> record_map;

    /**
     * normalize a domain name
     * removes trailing dots and converts the name to lowercase
     *
     * @param [in] name the domain name to normalize
     * @return the normalized domain name
     */
    static std::string normalize(std::string name) {
        while (!name.empty() && name[name.size() - 1] == '.') {
            name.erase(name.size() - 1);
        }

        return to_lower(name);
    }

    record_map m_exact_map;
    record_map m_wildcard_map;
    std::set<std::string> m_tld_list;
};

} // namespace liara

#endif // LIARA_DNS_HPP
