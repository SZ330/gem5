/*
 * CacheFlexTraceDriver: replays a JSONL CacheFlex op trace against a
 * CacheFlexL2 in event-driven timing mode.
 *
 *  - Ops issue in program order, at most one per cycle, with up to `window`
 *    ops outstanding.  An op with "dep": true waits until every older op has
 *    completed (pointer chasing / true data dependences).  SPM_CONFIG,
 *    SPM_ALLOC, SPM_DEALLOC_* and MARK are barriers: they issue only when
 *    nothing is outstanding and younger ops wait for them.
 *  - Results retire in program order: expect_err / expect_rdata are checked
 *    and returned load data (CACHE_RD, SPM_LD) is fed into SHA-256.
 *  - When the last op retires the JSON receipt is written and the
 *    simulation loop exits.
 */

#ifndef __MEM_CACHEFLEX_TRACE_DRIVER_HH__
#define __MEM_CACHEFLEX_TRACE_DRIVER_HH__

#include <deque>
#include <string>
#include <utility>
#include <vector>

#include "mem/cacheflex/cacheflex_l2.hh"
#include "mem/cacheflex/cf_util.hh"
#include "params/CacheFlexTraceDriver.hh"
#include "sim/clocked_object.hh"
#include "sim/eventq.hh"

namespace gem5
{

class CacheFlexTraceDriver : public ClockedObject, public CacheFlexL2::Client
{
  public:
    explicit CacheFlexTraceDriver(const CacheFlexTraceDriverParams &p);

    void init() override;
    void startup() override;

    void l2OpDone(uint64_t token, cacheflex::OpResult &&r) override;
    void l2Retry() override;

  private:
    void loadTrace();
    void decodeLine(const std::string &text, uint64_t lineNo);
    void issue();
    void scheduleIssue(Tick when);
    void retire(uint64_t idx, const cacheflex::OpResult &r, Tick issued);
    void finish();

    CacheFlexL2 *l2;
    const std::string tracePath;
    const std::string receiptPath;
    const std::string mode;
    const std::string memMode;
    const unsigned window;

    std::vector<cacheflex::Op> ops;
    size_t nextOp = 0;

    struct RobEntry
    {
        bool done = false;
        Tick issueTick = 0;
        cacheflex::OpResult res;
    };
    std::deque<RobEntry> rob;   // in-flight + not-yet-retired, program order
    uint64_t robBase = 0;       // op index of rob.front()
    unsigned outstanding = 0;   // issued, not completed
    bool barrierInFlight = false;
    bool waitingRetry = false;
    bool finished = false;
    EventFunctionWrapper issueEvent;

    // Results
    cacheflex::Sha256 sha;
    uint64_t opsRetired = 0;
    uint64_t loadBytesHashed = 0;
    uint64_t faultsTotal = 0;
    uint64_t errorsExpected = 0;
    uint64_t errorsUnexpected = 0;
    uint64_t rdataChecked = 0;
    uint64_t rdataMismatches = 0;
    std::vector<std::string> mismatchLog;   // first few, for the receipt
    std::vector<std::pair<std::string, uint64_t>> marks;  // label, cycle

    struct LatStat { uint64_t n = 0, sum = 0, max = 0; };
    LatStat lat[(int)cacheflex::OpType::NumOpTypes];
    uint64_t opCount[(int)cacheflex::OpType::NumOpTypes] = {};
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_TRACE_DRIVER_HH__
