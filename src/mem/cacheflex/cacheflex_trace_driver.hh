/*
 * CacheFlexTraceDriver: replays a JSONL CacheFlex trace
 * (gem5_model/TRACE_SCHEMA.md) against a CacheFlexL2, one op at a time,
 * checks expectations, and writes the JSON receipt.
 */

#ifndef __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "mem/cacheflex/cacheflex_l2.hh"
#include "mem/cacheflex/cf_sha256.hh"
#include "params/CacheFlexTraceDriver.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class CacheFlexTraceDriver : public ClockedObject
{
  public:
    CacheFlexTraceDriver(const CacheFlexTraceDriverParams &p);

    void init() override;
    void startup() override;

  private:
    struct TraceOp
    {
        unsigned lineNo = 0;
        /** True for DELAY (handled by the driver, not the L2). */
        bool isDelay = false;
        uint64_t delayCycles = 0;
        cacheflex::OpRequest req;
        /** Expected fault subcode (0 = NONE). */
        uint8_t expectErr = 0;
        std::optional<uint64_t> expectTval;
        /** Expected read data (zero-extended to the read width). */
        std::optional<std::vector<uint8_t>> expectRdata;
    };

    CacheFlexL2 *l2;
    const std::string tracePath;
    const std::string receiptPath;
    const std::string mode;
    const std::string memMode;
    const Cycles issueLatency;

    std::vector<TraceOp> ops;
    size_t nextOp = 0;

    uint64_t opsExecuted = 0;
    uint64_t faults = 0;
    uint64_t checkFailures = 0;
    cacheflex::Sha256 sha;

    EventFunctionWrapper issueEvent;
    EventFunctionWrapper delayDoneEvent;

    void loadTrace();
    void parseLine(const std::string &line, unsigned lineNo);

    void scheduleNextIssue();
    void issueNext();
    void opDone(const cacheflex::OpResult &res);
    void allOpsDone();
    void finish();
    void writeReceipt(Tick simTicks, bool pass);
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__
