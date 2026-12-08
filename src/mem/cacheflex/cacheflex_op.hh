/*
 * CacheFlex operation descriptor carried on packets from the trace driver to CacheFlexL2.
 */
#ifndef __MEM_CACHEFLEX_CACHEFLEX_OP_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_OP_HH__

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "base/extensible.hh"
#include "base/types.hh"
#include "mem/packet.hh"

namespace gem5
{

enum class CfOp : uint8_t
{
    CACHE_RD,
    CACHE_WR,
    SPM_CONFIG,
    SPM_ALLOC,
    SPM_DEALLOC_DISCARD,
    SPM_DEALLOC_PRESERVE,
    SPM_LD,
    SPM_ST,
    SPM_CP,
    SPM_WB,
    INVALID
};

inline CfOp
cfOpFromString(const std::string &s)
{
    if (s == "CACHE_RD") return CfOp::CACHE_RD;
    if (s == "CACHE_WR") return CfOp::CACHE_WR;
    if (s == "SPM_CONFIG") return CfOp::SPM_CONFIG;
    if (s == "SPM_ALLOC") return CfOp::SPM_ALLOC;
    if (s == "SPM_DEALLOC_DISCARD") return CfOp::SPM_DEALLOC_DISCARD;
    if (s == "SPM_DEALLOC_PRESERVE") return CfOp::SPM_DEALLOC_PRESERVE;
    if (s == "SPM_LD") return CfOp::SPM_LD;
    if (s == "SPM_ST") return CfOp::SPM_ST;
    if (s == "SPM_CP") return CfOp::SPM_CP;
    if (s == "SPM_WB") return CfOp::SPM_WB;
    return CfOp::INVALID;
}

inline bool
cfOpIsSpm(CfOp op)
{
    return op != CfOp::CACHE_RD && op != CfOp::CACHE_WR;
}

/** Fault codes mirror contracts/interface_registry.json (cf_params.h). */
inline const char *
cfErrName(int e)
{
    switch (e) {
      case 0: return "NONE";
      case 1: return "ILLEGAL_BITMAP";
      case 2: return "OUT_OF_BOUNDS";
      case 3: return "MISALIGNED";
      case 4: return "BACKING_INVALID";
      case 5: return "NOT_ENABLED";
      case 6: return "BAD_SELECTOR";
      default: return "UNKNOWN";
    }
}

class CacheFlexOpExt : public Extension<Packet, CacheFlexOpExt>
{
  public:
    CfOp op = CfOp::INVALID;
    Addr addr = 0;          // CACHE_* address, SPM_CP src, SPM_WB dst
    uint64_t spmOff = 0;    // logical SPM offset
    uint64_t bytes = 64;    // bridge transfer size
    uint64_t wayMask = 0;
    uint64_t wdata = 0;     // CACHE_WR / SPM_ST data pattern
    uint64_t wstrb = 0xff;
    // SPM_CONFIG fields (only the present ones are applied)
    bool hasBase = false, hasBound = false, hasBacking = false;
    bool hasOwner = false, hasEnable = false;
    uint64_t base = 0, bound = 0, backing = 0, owner = 0, enable = 1;

    // results
    int err = 0;
    std::vector<uint8_t> rdata;

    std::unique_ptr<ExtensionBase>
    clone() const override
    {
        return std::make_unique<CacheFlexOpExt>(*this);
    }
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_OP_HH__
