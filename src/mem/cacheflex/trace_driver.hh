// SPDX-License-Identifier: BSD-3-Clause
/*
 * CacheFlexTraceDriver: replays a JSONL trace (schema: gem5_model/README.md
 * and specs/GEM5_MODEL_SPEC.md §3) against a CacheFlexL2 in timing mode,
 * checks expect_err / expect_rdata / expect_rd, hashes all returned read
 * data in trace order (data_checksum_sha256), writes the JSON receipt and
 * exits the simulation loop.
 */

#ifndef __MEM_CACHEFLEX_TRACE_DRIVER_HH__
#define __MEM_CACHEFLEX_TRACE_DRIVER_HH__

#include <map>
#include <string>
#include <vector>

#include "mem/cacheflex/cacheflex_l2.hh"
#include "mem/cacheflex/cf_op.hh"
#include "mem/cacheflex/cf_util.hh"
#include "params/CacheFlexTraceDriver.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class CacheFlexTraceDriver : public ClockedObject,
                             public cacheflex_model::CfClient
{
  public:
    using Params = CacheFlexTraceDriverParams;
    explicit CacheFlexTraceDriver(const Params &p);

    void init() override;
    void startup() override;

    void cfOpComplete(cacheflex_model::CfResult &&res) override;
    void cfRetry() override;

  private:
    using CfOp = cacheflex_model::CfOp;

    void loadTrace();
    CfOp parseOp(const std::map<std::string, cacheflex_model::JsonValue> &m,
                 unsigned lineNo, uint64_t seq) const;
    void issue();
    void scheduleIssue(Tick when);
    void markDone(uint64_t seq, std::vector<uint8_t> *data);
    void fail(const std::string &msg);
    void finish();

    CacheFlexL2 *l2;
    const std::string traceFile;
    const std::string receiptFile;
    const std::string mode;
    const std::string memMode;
    const std::string workload;
    const unsigned maxInflight;

    std::vector<CfOp> ops;
    bool sawHeader = false;
    uint64_t headerSeed = 0;  ///< trace header {"seed": N}
    size_t nextIdx = 0;
    unsigned inflight = 0;
    uint64_t opsExecuted = 0;
    std::map<std::string, uint64_t> opsByType;

    // In-order data checksum over out-of-order completions.
    std::vector<uint8_t> done;
    std::map<uint64_t, std::vector<uint8_t>> pendingData;
    uint64_t hashPtr = 0;
    uint64_t hashedBytes = 0;
    cacheflex_model::Sha256 sha;

    uint64_t checksDone = 0;
    uint64_t failures = 0;
    std::vector<std::string> failureMsgs;
    std::map<std::string, uint64_t> faultsSeen;
    /** Faulting ops by op index (receipt fault_log): seq -> result. */
    std::map<uint64_t, cacheflex_model::CfResult> faultLog;

    bool finished = false;
    EventFunctionWrapper issueEvent;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_TRACE_DRIVER_HH__
