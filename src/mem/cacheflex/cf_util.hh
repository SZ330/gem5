// SPDX-License-Identifier: BSD-3-Clause
/*
 * Small self-contained helpers for the CacheFlex trace driver: a flat JSON
 * object reader (one trace command per line), JSON string escaping and
 * SHA-256 (receipt data_checksum_sha256).
 */

#ifndef __MEM_CACHEFLEX_CF_UTIL_HH__
#define __MEM_CACHEFLEX_CF_UTIL_HH__

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace gem5
{
namespace cacheflex_model
{

struct JsonValue
{
    enum Kind { String, Number, Bool, Null } kind = Null;
    std::string text;  ///< string contents or the number's literal text
    bool boolean = false;
};

/**
 * Parse one flat JSON object ({"k": scalar, ...}). Returns false and sets
 * `err` on malformed input or nested values.
 */
bool parseFlatJson(const std::string &line,
                   std::map<std::string, JsonValue> &out, std::string &err);

std::string jsonEscape(const std::string &s);

class Sha256
{
  public:
    Sha256();
    void update(const uint8_t *data, size_t len);
    std::string hexDigest();

  private:
    void block(const uint8_t *p);
    std::array<uint32_t, 8> h;
    std::array<uint8_t, 64> buf;
    size_t bufLen = 0;
    uint64_t total = 0;
};

} // namespace cacheflex_model
} // namespace gem5

#endif // __MEM_CACHEFLEX_CF_UTIL_HH__
