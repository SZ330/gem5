// SPDX-License-Identifier: BSD-3-Clause
// (copyright holder to be filled in by the contributor; see gem5 AGENTS.md)
/*
 * CacheFlexTraceDriver: replays a pre-parsed CacheFlex trace (binary form
 * produced by gem5_model/run_gem5.py from the JSONL trace) against a
 * CacheFlexL2 in event-driven timing mode, checks expectations, computes a
 * SHA-256 over all returned read data and writes the JSON receipt.
 *
 * Binary record layout (little endian), after a 16-byte file header
 * "CFTRACE1" + uint64 record count:
 *   u8 op, u8 expect_err, u8 flags, u8 cfg_mask, u32 wstrb,
 *   u64 addr, u64 spm_off, u64 aux, u64 wdata, u64 expect_rdata,
 *   u32 blob_len, u32 reserved, blob[blob_len]
 * flags: bit0 has expect_rdata, bit1 expect_err given, bit2 blob = wdata
 * bytes, bit3 blob = MARK label.  SPM_CONFIG: cfg_mask bit0 owner (wdata),
 * bit1 base (spm_off), bit2 bound (aux), bit3 backing_base (addr).
 */

#ifndef __MEM_CACHEFLEX_TRACE_DRIVER_HH__
#define __MEM_CACHEFLEX_TRACE_DRIVER_HH__

#include <cstdint>
#include <string>
#include <vector>

#include "mem/cacheflex/cacheflex_l2.hh"
#include "params/CacheFlexTraceDriver.hh"
#include "sim/clocked_object.hh"
#include "sim/eventq.hh"

namespace gem5
{

class CacheFlexTraceDriver : public ClockedObject
{
  public:
    CacheFlexTraceDriver(const CacheFlexTraceDriverParams &p);
    void startup() override;

    /** Minimal streaming SHA-256 (FIPS 180-4). */
    class Sha256
    {
      public:
        Sha256();
        void update(const uint8_t *d, size_t n);
        std::string hexdigest();

      private:
        void block(const uint8_t *b);
        uint32_t h[8];
        uint8_t buf[64];
        size_t bufLen = 0;
        uint64_t totalLen = 0;
    };

  private:
    struct Rec
    {
        uint8_t op, expectErr, flags, cfgMask;
        uint32_t wstrb;
        uint64_t addr, spmOff, aux, wdata, expectRdata;
        const uint8_t *blob;
        uint32_t blobLen;
    };

    struct Mark
    {
        std::string label;
        uint64_t cycle;
        uint64_t opIndex;
    };

    CacheFlexL2 *l2;
    const std::string traceBin;
    const std::string receiptPath;
    const std::string traceName;
    const std::string mode;
    const std::string metaJson;
    const Cycles issueLatency;

    std::vector<uint8_t> image;
    size_t pos = 0;
    uint64_t numRecords = 0;
    uint64_t recIndex = 0;

    Rec cur{};
    uint64_t opsExecuted = 0;
    uint64_t errorsChecked = 0;
    uint64_t mismatches = 0;
    uint64_t readBytesHashed = 0;
    std::vector<uint64_t> faultCounts;
    std::vector<std::string> mismatchDetails;
    std::vector<Mark> marks;
    Sha256 sha;
    Tick startTick = 0;
    bool finished = false;

    EventFunctionWrapper issueEvent;

    bool nextRecord(Rec &r);
    void issueNext();
    void onDone(const CacheFlexL2::OpResp &resp);
    void finish();
    void writeReceipt();
    uint64_t cyclesNow() const;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_TRACE_DRIVER_HH__
