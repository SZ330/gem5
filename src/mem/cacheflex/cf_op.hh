// SPDX-License-Identifier: BSD-3-Clause
/*
 * CacheFlex gem5 model: operation / result records shared by
 * CacheFlexTraceDriver and CacheFlexL2.
 *
 * Geometry, opcodes, fault subcodes and counter names come from the
 * generated gem5_model/generated/cf_params.h, which is only included by
 * the .cc files (see SConscript); this header stays free of contract
 * constants so the generated SimObject parameter wrappers build without it.
 */

#ifndef __MEM_CACHEFLEX_CF_OP_HH__
#define __MEM_CACHEFLEX_CF_OP_HH__

#include <cstdint>
#include <string>
#include <vector>

#include "base/types.hh"

namespace gem5
{

namespace cacheflex_model
{

enum class OpType : uint8_t
{
    CacheRd,
    CacheWr,
    SpmConfig,
    SpmAlloc,
    SpmDeallocPreserve,
    SpmDeallocDiscard,
    SpmLd,
    SpmSt,
    SpmCp,
    SpmWb,
    MemPreload,
    Fence,
};

const char *opTypeName(OpType t);

/** One decoded trace command. */
struct CfOp
{
    OpType type = OpType::Fence;
    uint64_t seq = 0;          ///< 0-based position in the trace
    unsigned lineNo = 0;       ///< 1-based JSONL line (diagnostics)

    Addr addr = 0;             ///< CACHE_RD/WR addr, SPM_CP src, SPM_WB dst
    uint64_t spmOff = 0;       ///< absolute logical SPM byte offset
    unsigned size = 8;         ///< CACHE_RD/WR access bytes
    unsigned bytes = 64;       ///< SPM_CP/SPM_WB bytes, MEM_PRELOAD bytes
    uint64_t preloadBytes = 0; ///< MEM_PRELOAD length
    uint64_t seed = 0;         ///< MEM_PRELOAD pattern seed

    bool hasWdata = false;
    std::vector<uint8_t> wdata; ///< little-endian bytes
    bool hasWstrb = false;
    std::vector<uint8_t> wstrb; ///< one bool per byte

    uint64_t wayMask = 0;       ///< SPM_ALLOC / SPM_DEALLOC_* rs1 bitmap

    // SPM_CONFIG: either the ISA selector form (sel/value) or field form.
    bool cfgSelForm = false;
    uint64_t cfgSel = 0;
    uint64_t cfgValue = 0;
    bool hasBase = false, hasBound = false, hasBacking = false;
    bool hasEnable = false, hasOwner = false, hasPolicy = false;
    bool hasWayMap = false;
    uint64_t base = 0, bound = 0, backing = 0, enable = 1, owner = 0,
             policy = 0, wayMap = 0;

    bool dep = false;           ///< wait for all earlier ops to complete
    bool noHash = false;        ///< exclude rdata from the data checksum

    // Optional checks.
    bool hasExpectErr = false;
    std::string expectErr;      ///< frozen subcode name or "NONE"
    bool hasExpectRdata = false;
    std::vector<uint8_t> expectRdata;
    bool hasExpectRd = false;
    uint64_t expectRd = 0;
};

/** Completion record returned by CacheFlexL2 for one op. */
struct CfResult
{
    uint64_t seq = 0;
    std::string err;            ///< "" = no fault, else subcode name
    /** mtval/stval of a fault: spm_off, rs1 or spm_backing_ptr for an
     *  spm_fault; 0 for illegal-instruction. */
    uint64_t tval = 0;
    bool hasRdata = false;
    std::vector<uint8_t> rdata;
    bool hasRd = false;
    uint64_t rd = 0;
};

/** Callback interface implemented by the trace driver. */
class CfClient
{
  public:
    virtual ~CfClient() = default;
    /** An issued op has completed (in any order). */
    virtual void cfOpComplete(CfResult &&res) = 0;
    /** A previously refused issue may now succeed. */
    virtual void cfRetry() = 0;
};

} // namespace cacheflex_model
} // namespace gem5

#endif // __MEM_CACHEFLEX_CF_OP_HH__
