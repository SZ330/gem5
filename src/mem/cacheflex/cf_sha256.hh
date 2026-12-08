/*
 * Small self-contained SHA-256 (FIPS 180-4) used for the CacheFlex receipt's
 * data_checksum_sha256 (gem5 has no SHA-256 helper in src/base).
 */

#ifndef __MEM_CACHEFLEX_CF_SHA256_HH__
#define __MEM_CACHEFLEX_CF_SHA256_HH__

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace gem5
{
namespace cacheflex
{

class Sha256
{
  public:
    Sha256();
    void update(const uint8_t *data, size_t len);
    /** Finalize and return the lowercase hex digest (call once). */
    std::string hexDigest();

  private:
    void compress(const uint8_t *block);

    std::array<uint32_t, 8> h;
    std::array<uint8_t, 64> buf;
    size_t bufLen = 0;
    uint64_t totalBytes = 0;
};

} // namespace cacheflex
} // namespace gem5

#endif // __MEM_CACHEFLEX_CF_SHA256_HH__
