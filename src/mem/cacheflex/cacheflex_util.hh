/*
 * CacheFlex gem5 model: shared op/result types, a minimal flat-JSON-object
 * parser for JSONL traces, hex helpers and a self-contained SHA-256.
 */

#ifndef __MEM_CACHEFLEX_CACHEFLEX_UTIL_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_UTIL_HH__

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "mem/cacheflex/cf_params.h"

namespace gem5
{
namespace cacheflex
{

enum class OpType
{
    CacheRd, CacheWr, SpmConfig, SpmAlloc, SpmDeallocDiscard,
    SpmDeallocPreserve, SpmLd, SpmSt, SpmCp, SpmWb,
    NumOps
};

/** Returns OpType::NumOps for unknown names. Names come from TRACE_OPS. */
OpType opFromName(const std::string &name);
const char *opName(OpType op);

/** Fault code (cf_params::FAULT_*) -> name, 0 -> "" */
const char *errName(int code);
/** name -> fault code, -1 if unknown */
int errFromName(const std::string &name);

/** One CacheFlex operation as issued by the driver to the L2. */
struct Op
{
    OpType type = OpType::CacheRd;
    uint64_t seq = 0;
    /** CACHE_RD/WR address, SPM_CP src_addr, SPM_WB dst_addr (trace
     *  physical address space, i.e. 0x8xxxxxxx). */
    uint64_t addr = 0;
    uint64_t spmOff = 0;
    unsigned size = 8;      // CACHE_RD/WR access size (bytes)
    unsigned bytes = 64;    // SPM_CP/WB transfer size
    std::vector<uint8_t> wdata;   // already expanded to the access size
    std::vector<uint8_t> wmask;   // CACHE_WR byte enables (size entries)
    uint64_t wayMask = 0;
    // SPM_CONFIG optional fields
    bool hasBacking = false, hasBase = false, hasBound = false;
    bool hasOwner = false, hasEnable = false;
    uint64_t backing = 0, base = 0, bound = 0, owner = 0;
    bool enable = true;
};

struct Result
{
    int err = 0;                  // 0 or cf_params::FAULT_*
    std::vector<uint8_t> rdata;   // CACHE_RD / SPM_LD data
    bool hasRd = false;           // SPM_ALLOC / SPM_DEALLOC_* rd value
    uint64_t rd = 0;
};

/** Parsed scalar JSON value. */
struct JVal
{
    enum Kind { Null, Bool, Num, Str } kind = Null;
    bool b = false;
    uint64_t num = 0;
    bool neg = false;
    std::string str;
};

using JObj = std::map<std::string, JVal>;

/** Parse one flat JSON object (scalar values only). Returns false and
 *  fills err on a syntax error. */
bool parseFlatJson(const std::string &line, JObj &out, std::string &err);

/** "0x..." hex string -> bytes, little-endian (least significant byte at
 *  the lowest address). Byte count = ceil(#digits / 2). */
bool hexToBytesLE(const std::string &hex, std::vector<uint8_t> &out);
/** Inverse of hexToBytesLE: "0x" + bytes printed MSB first. */
std::string bytesToHexLE(const std::vector<uint8_t> &bytes);

/** Number from a JSON number or a "0x.."/decimal string. */
bool jvalToU64(const JVal &v, uint64_t &out);

class Sha256
{
  public:
    Sha256();
    void update(const uint8_t *data, size_t len);
    std::string hexdigest();

  private:
    void block(const uint8_t *p);
    uint32_t h[8];
    uint8_t buf[64];
    size_t bufLen = 0;
    uint64_t total = 0;
};

} // namespace cacheflex
} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_UTIL_HH__
