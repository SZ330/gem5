/*
 * CacheFlex gem5 model: shared op definitions and small helpers.
 *
 *  - cacheflex::Op / OpResult: the unit of work exchanged between the
 *    CacheFlexTraceDriver and the CacheFlexL2 (a direct timing interface).
 *  - A minimal JSON reader for the flat one-object-per-line trace schema and a
 *    tiny JSON string escaper for the receipt (gem5 bundles no JSON library).
 *  - SHA-256 (for data_checksum_sha256) and hex <-> little-endian byte helpers.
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
namespace cacheflex
{

enum class OpType
{
    CacheRd,
    CacheWr,
    SpmConfig,
    SpmAlloc,
    SpmDeallocDiscard,
    SpmDeallocPreserve,
    SpmLd,
    SpmSt,
    SpmCp,
    SpmWb,
    Mark,       // driver-only phase marker (barrier + timestamp)
    NumOpTypes
};

const char *opTypeName(OpType t);
bool parseOpType(const std::string &s, OpType &t);

/** True for ops that the L2 executes only when fully drained. */
inline bool
isBarrierOp(OpType t)
{
    return t == OpType::SpmConfig || t == OpType::SpmAlloc ||
        t == OpType::SpmDeallocDiscard || t == OpType::SpmDeallocPreserve ||
        t == OpType::Mark;
}

/** One decoded trace command. */
struct Op
{
    OpType type = OpType::Mark;
    uint64_t lineNo = 0;          // 1-based line in the trace (diagnostics)

    uint64_t addr = 0;            // CACHE_RD/WR address
    unsigned size = 8;            // CACHE_RD/WR access size in bytes
    std::vector<uint8_t> wdata;   // LE bytes, already tiled to the span
    uint64_t wstrb = ~0ULL;       // CACHE_WR byte-enable mask (bit i = byte i)

    uint64_t spmOff = 0;          // SPM_LD/ST/CP/WB logical offset
    uint64_t memAddr = 0;         // SPM_CP src_addr / SPM_WB dst_addr
    unsigned bytes = 64;          // SPM_CP/WB transfer size
    uint64_t wayMask = 0;         // SPM_ALLOC/DEALLOC way bitmap

    // SPM_CONFIG (each optional; absent fields keep their current value)
    bool hasBacking = false, hasBase = false, hasBound = false;
    bool hasOwner = false, hasEnable = false;
    uint64_t backing = 0, base = 0, bound = 0, owner = 0;
    bool enable = true;

    bool dep = false;             // wait for all older ops before issuing
    bool hasExpectErr = false;
    int expectErr = 0;
    bool hasExpectRdata = false;
    std::vector<uint8_t> expectRdata;  // LE bytes (tiled to the span later)
    std::string label;            // MARK label
};

struct OpResult
{
    int err = 0;                  // fault code (0 = NONE)
    std::vector<uint8_t> rdata;   // returned load data (CACHE_RD / SPM_LD)
};

/* ---------------------------------------------------------------------- */
/* Minimal flat JSON object reader                                         */
/* ---------------------------------------------------------------------- */

struct JVal
{
    enum Kind { Null, Bool, Num, Str, Other } kind = Null;
    bool b = false;
    std::string s;      // string value, or raw text of a number
};

/**
 * Parse one JSON object whose values are scalars (nested arrays/objects are
 * accepted and skipped).  Returns false and sets err on malformed input.
 */
bool parseFlatJson(const std::string &line, std::map<std::string, JVal> &out,
                   std::string &err);

/** Interpret a JSON number or a "0x.." / decimal string as uint64. */
bool jvalToU64(const JVal &v, uint64_t &out);

/** "0x1122" -> {0x22, 0x11}: the hex string is a little-endian value. */
bool hexToLeBytes(const std::string &hex, std::vector<uint8_t> &out);

/** Repeat src cyclically to exactly n bytes (src must be non-empty). */
std::vector<uint8_t> tileBytes(const std::vector<uint8_t> &src, size_t n);

/** Bytes -> "0x.." little-endian hex value (inverse of hexToLeBytes). */
std::string leBytesToHex(const std::vector<uint8_t> &b);

std::string jsonEscape(const std::string &s);

/* ---------------------------------------------------------------------- */
/* SHA-256                                                                 */
/* ---------------------------------------------------------------------- */

class Sha256
{
  public:
    Sha256();
    void update(const uint8_t *data, size_t len);
    std::string hexDigest();      // finalizes

  private:
    void block(const uint8_t *p);
    std::array<uint32_t, 8> h;
    uint8_t buf[64];
    size_t bufLen = 0;
    uint64_t totalLen = 0;
    bool finalized = false;
    std::string digest;
};

} // namespace cacheflex
} // namespace gem5

#endif // __MEM_CACHEFLEX_CF_UTIL_HH__
