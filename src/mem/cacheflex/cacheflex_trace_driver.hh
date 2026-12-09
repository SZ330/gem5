/*
 * CacheFlexTraceDriver: replays a CacheFlex op file (converted from traces/*.jsonl by
 * gem5_model/run_gem5.py: one op per line, "KEY=value" tokens) on a CacheFlexL2 in timing mode, checks
 * expect_err / expect_rdata, hashes all read data (SHA-256), writes the JSON receipt, then exits the
 * simulation loop (exit code 0, or 1 when an expectation failed).
 */
#ifndef __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__

#include <string>
#include <vector>

#include "mem/cacheflex/cacheflex_l2.hh"
#include "params/CacheFlexTraceDriver.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class CacheFlexTraceDriver : public ClockedObject
{
  public:
    CacheFlexTraceDriver(const CacheFlexTraceDriverParams &p);
    void startup() override;

  private:
    struct Entry
    {
        CfOp op;
        unsigned repeat = 1;
        int64_t stride = 0, spmStride = 0;
        bool hasExpectErr = false;
        int expectErr = CF_OK;
        std::vector<uint8_t> expectRdata;
        unsigned line = 0;
        std::string opName;
    };

    CacheFlexL2 *l2;
    std::string opFile, outFile, traceName, mode;
    std::vector<Entry> entries;
    size_t idx = 0;
    unsigned rep = 0;
    uint64_t opsExecuted = 0, faultsSeen = 0;
    Tick startTick = 0;
    std::vector<std::string> failures;
    struct Sha256 { uint32_t h[8]; uint64_t len = 0; uint8_t buf[64]; unsigned n = 0; } sha;

    void load();
    void issueNext();
    void onDone(const CfResult &r);
    void finishRun();
    void shaInit();
    void shaUpdate(const uint8_t *d, size_t n);
    std::string shaFinal();
    void shaBlock(const uint8_t *b);
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__
