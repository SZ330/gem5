/*
 * CacheFlexTraceDriver: replays a JSONL CacheFlex trace against a
 * CacheFlexL2 in event-driven timing mode, checks per-op expectations,
 * hashes all returned read data (SHA-256, program order) and writes the JSON
 * receipt before calling exitSimLoop.
 *
 * Trace line schema (one flat JSON object per line, see GEM5_MODEL_SPEC §3):
 *   op            : one of the registry's gem5.trace_ops, or LOOP_BEGIN /
 *                   LOOP_END (driver-only, nestable)
 *   addr          : CACHE_RD/WR address (hex string or integer)
 *   size          : CACHE_RD/WR bytes (default: wdata length, else 8); must
 *                   not cross a 64 B line
 *   wdata         : hex, little-endian (LSB = lowest address); replicated
 *                   to the access size / SPM span when shorter
 *   wstrb         : CACHE_WR byte-enable bitmask (default all ones)
 *   src_addr / dst_addr, spm_off, bytes : SPM_CP / SPM_WB / SPM_LD / SPM_ST
 *   way_mask      : SPM_ALLOC / SPM_DEALLOC_*
 *   backing_base, base, bound, owner_id, enable : SPM_CONFIG (each optional;
 *                   absent fields keep their value, enable defaults to true)
 *   expect_err    : fault name or null (absent == null: no fault expected)
 *   expect_rdata  : hex (little-endian, exact length)
 *   expect_rd     : rd value of SPM_ALLOC (WAY_MAP) / SPM_DEALLOC (spills)
 *   repeat, stride, spm_stride : issue the op `repeat` times, adding
 *                   i*stride to its memory address and i*spm_stride to spm_off
 *   dep           : true -> wait until all earlier ops completed (data
 *                   dependence, e.g. pointer chasing)
 *   LOOP_BEGIN    : {"op":"LOOP_BEGIN","count":N,"stride":S,"spm_stride":T}
 *                   body addresses get +iter*S / +iter*T
 *   lstride<d>, lspm<d> (d = 0,1,2): per-op override of the stride /
 *                   spm_stride of the enclosing loop at depth d counted from
 *                   the innermost loop (d = 0)
 */

#ifndef __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__

#include <map>
#include <string>
#include <vector>

#include "mem/cacheflex/cacheflex_l2.hh"
#include "mem/cacheflex/cacheflex_util.hh"
#include "params/CacheFlexTraceDriver.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class CacheFlexTraceDriver : public ClockedObject
{
  public:
    PARAMS(CacheFlexTraceDriver);
    CacheFlexTraceDriver(const Params &p);

    void init() override;
    void startup() override;

  private:
    enum class Kind { Op, LoopBegin, LoopEnd };

    struct Cmd
    {
        Kind kind = Kind::Op;
        cacheflex::Op op;
        unsigned lineNo = 0;
        uint64_t repeat = 1, stride = 0, spmStride = 0;
        // per-op overrides of the enclosing loops' strides, indexed by depth
        // from the innermost loop (lstride0/lspm0 = innermost)
        static constexpr int MAX_LDEPTH = 3;
        bool hasLStride[MAX_LDEPTH] = {}, hasLSpm[MAX_LDEPTH] = {};
        uint64_t lstride[MAX_LDEPTH] = {}, lspm[MAX_LDEPTH] = {};
        bool dep = false;
        int expErr = 0;          // 0 = no fault expected
        bool hasExpRdata = false;
        std::vector<uint8_t> expRdata;
        bool hasExpRd = false;
        uint64_t expRd = 0;
        uint64_t count = 0;      // LOOP_BEGIN
        size_t match = 0;        // index of matching LOOP_BEGIN/END
    };

    struct LoopFrame
    {
        size_t begin;
        uint64_t iter, count;
    };

    void parseTrace();
    Cmd parseLine(const cacheflex::JObj &o, unsigned lineNo);
    /** Produce the next dynamic op; false at end of trace. */
    bool fetch(cacheflex::Op &op, const Cmd *&cmd);
    void processIssue();
    void scheduleIssue();
    void opDone(uint64_t seq, cacheflex::Result &&res);
    void finish(const std::string &status);
    void checkWatchdog();
    void writeReceipt(const std::string &status);
    void expectFail(const Cmd &c, uint64_t seq, const std::string &msg);

    CacheFlexL2 *l2;
    std::vector<Cmd> prog;
    // interpreter state
    size_t pc = 0;
    uint64_t rep = 0;
    std::vector<LoopFrame> loops;

    bool haveHead = false;
    cacheflex::Op head;
    const Cmd *headCmd = nullptr;

    uint64_t nextSeq = 0, outstanding = 0, opsIssued = 0, opsDone = 0;
    uint64_t opErrors = 0, expectFailures = 0;
    std::vector<std::string> failureDetails;
    std::map<uint64_t, const Cmd *> inflightCmd;
    std::map<uint64_t, std::vector<uint8_t>> pendingData;
    uint64_t nextHashSeq = 0, bytesHashed = 0;
    cacheflex::Sha256 sha;
    bool traceDone = false, finished = false, idleRequested = false;
    uint64_t lastWatchdogDone = UINT64_MAX;
    Tick finishTick = 0;

    EventFunctionWrapper issueEvent;
    EventFunctionWrapper watchdogEvent;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_TRACE_DRIVER_HH__
