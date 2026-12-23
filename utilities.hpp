#ifndef LIARA_UTILITIES_HPP
#define LIARA_UTILITIES_HPP

#include <string>

namespace liara {

/// Convert an ascii string to lowercase
/**
 * I optimized this for the better performance
 * It only accepts ascii strings, because we're working with HTTP
 * 
 * @param [in] s The string to lowercase
 * @return The lowercase string
 */
inline std::string lower_converter(std::string string) {
    for (char& c : string) {
        if (c >= 'A' && c <= 'Z') {
            c += 'a' - 'A';
        }
    }

    return string;
}

} // namespace liara

#endif // LIARA_UTILITIES_HPP
