/*
 * CacheFlexL2: timing model of the CacheFlex 512 KiB / 8-way / 1024-set /
 * 64 B-line L2 whose ways can be repurposed into a software-managed
 * scratchpad (SPM).  Geometry, fault codes and counter names come from
 * gem5_model/generated/cf_params.h (generated from the frozen registry).
 *
 * Modelling rules (see gem5_model/README.md for the full description):
 *
 *  - Ops arrive in program order through tryIssue() (a direct timing
 *    interface used by CacheFlexTraceDriver).  At most one op is accepted
 *    per L2 cycle; an op that moves N*64 B through the data array occupies
 *    the accept port for N cycles (64 B / cycle data-array bandwidth).
 *  - ALL architectural state (hit/miss, victim, PLRU, tag install, SPM
 *    conversion, counters, captured writeback data) is decided when the op
 *    is accepted, in program order.  Only the arrival of memory data is
 *    deferred: a line being filled is marked `pending` and accesses to it
 *    are queued as MSHR targets that are applied in order when the fill
 *    returns.  Counters and returned data are therefore independent of the
 *    memory latency; only timing changes.
 *  - If an op cannot be accepted (no free MSHR / write buffer, the chosen
 *    victim is still being filled, an SPM slot or bridge line has data in
 *    flight, or a management op is waiting for the L2 to drain) it is
 *    rejected without side effects and the client is told to retry later.
 *    Ops are never reordered.
 *  - Every fill, dirty eviction, dirty lazy-conversion writeback, SPM_CP
 *    miss read, SPM_WB memory write and dealloc-preserve spill is a real
 *    timing packet on mem_side.  mem_side packets leave in program order
 *    through one FIFO; a packet whose 64 B line conflicts with an
 *    in-flight packet (anything but read/read) waits at the FIFO head, so
 *    memory sees same-line accesses strictly in program order.
 */

#ifndef __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_L2_HH__

#include <array>
#include <deque>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/statistics.hh"
#include "mem/cacheflex/cf_util.hh"
#include "mem/packet.hh"
#include "mem/port.hh"
#include "params/CacheFlexL2.hh"
#include "sim/clocked_object.hh"
#include "sim/eventq.hh"

namespace gem5
{

class CacheFlexL2 : public ClockedObject
{
  public:
    /** Callback interface of whoever issues ops (the trace driver). */
    class Client
    {
      public:
        virtual ~Client() = default;
        virtual void l2OpDone(uint64_t token, cacheflex::OpResult &&r) = 0;
        /** The L2 rejected an op earlier and may now accept it. */
        virtual void l2Retry() = 0;
    };

    enum class IssueStatus
    {
        Accepted,
        Busy,       // accept port busy this cycle: retry at nextAcceptTick()
        Stalled     // resource / hazard stall: wait for l2Retry()
    };

    explicit CacheFlexL2(const CacheFlexL2Params &p);

    Port &getPort(const std::string &if_name,
                  PortID idx = InvalidPortID) override;

    /** Try to accept one op this cycle (program order). */
    IssueStatus tryIssue(const cacheflex::Op &op, uint64_t token,
                         Client *client);

    Tick nextAcceptTick() const;
    unsigned vlenBits() const { return vlenBits_; }
    unsigned vlenb() const { return vlenBits_ / 8; }
    unsigned numOpsInFlight() const { return opsInFlight; }

    /** Value of a named counter/stat (the 12 counters + byte counters). */
    uint64_t counterValue(const std::string &name) const;

  private:
    /* ------------------------------------------------------------------ */
    /* Storage                                                             */
    /* ------------------------------------------------------------------ */
    struct Line
    {
        Addr tag = 0;           // line address >> log2(line) >> log2(sets)
        bool valid = false;     // normal cache line valid
        bool dirty = false;
        bool isSpm = false;     // state X: SPM slot
        uint8_t owner = 0;
        bool pending = false;   // normal line: fill data in flight
        bool spmPending = false;// SPM slot: SPM_CP data in flight
        std::array<uint8_t, 64> data{};
    };

    Line &line(unsigned set, unsigned way)
    { return lines[set * nWays + way]; }

    /** Normal-cache lookup (never matches is_spm slots). */
    int lookup(Addr lineAddr, unsigned set) const;
    unsigned setOf(Addr a) const;
    Addr tagOf(Addr a) const;
    Addr lineAddrOf(unsigned set, Addr tag) const;

    /* Masked Tree-PLRU over non-SPM ways. */
    void plruTouch(unsigned set, unsigned way);
    int plruVictim(unsigned set, uint64_t eligibleMask) const;
    /** Victim for a miss: invalid non-SPM way first, else masked PLRU. */
    int chooseVictim(unsigned set) const;

    /* ------------------------------------------------------------------ */
    /* SPM control state                                                   */
    /* ------------------------------------------------------------------ */
    uint64_t wayMap = 0;
    bool spmEnable = true;
    uint64_t spmOwner = 0;
    uint64_t spmBase = 0;
    uint64_t spmBound = 128 * 1024;
    uint64_t spmBacking = 0;

    unsigned popcount(uint64_t v) const { return __builtin_popcountll(v); }
    /** Logical 64 B slot offset -> (way, set) using the given WAY_MAP. */
    void slotToPhys(uint64_t off, uint64_t map, unsigned &way,
                    unsigned &set) const;
    /** Fault check for an SPM data op (span bytes at off). */
    int spmAccessCheck(uint64_t off, unsigned span) const;
    static bool inDram(Addr a, uint64_t len);

    /**
     * First-touch conversion of slot (way,set) if it is not yet X for the
     * current owner.  Callers check resources first.  A dirty resident line
     * is written back over mem_side and onWritebackAck runs when the write
     * is acknowledged (it is not called for clean / no conversions).
     */
    enum class Conv { None, Clean, Dirty };
    Conv slotNeedsConversion(unsigned set, unsigned way) const;
    void convertSlot(unsigned set, unsigned way,
                     std::function<void()> onWritebackAck);

    /* ------------------------------------------------------------------ */
    /* Op handlers (return false = stalled, nothing changed)               */
    /* ------------------------------------------------------------------ */
    bool doCacheAccess(const cacheflex::Op &op, uint64_t token, Client *c);
    bool doSpmData(const cacheflex::Op &op, uint64_t token, Client *c);
    bool doSpmCp(const cacheflex::Op &op, uint64_t token, Client *c);
    bool doSpmWb(const cacheflex::Op &op, uint64_t token, Client *c);
    bool doMgmt(const cacheflex::Op &op, uint64_t token, Client *c);

    void applyCacheOp(const cacheflex::Op &op, Line &l,
                      cacheflex::OpResult &res);

    /** Schedule completion of an op at `when` (absolute tick). */
    void completeAt(Tick when, uint64_t token, Client *c,
                    cacheflex::OpResult res);
    /** Completion tracker for ops that wait on several events. */
    struct Joiner
    {
        unsigned waits = 0;
        Tick when = 0;
        uint64_t token = 0;
        Client *client = nullptr;
        cacheflex::OpResult res;
    };
    std::shared_ptr<Joiner> makeJoiner(uint64_t token, Client *c,
                                       Tick minWhen);
    void joinerRelease(const std::shared_ptr<Joiner> &j);

    /* ------------------------------------------------------------------ */
    /* MSHRs                                                               */
    /* ------------------------------------------------------------------ */
    struct Mshr
    {
        unsigned set = 0, way = 0;
        std::vector<std::function<void()>> targets;
    };
    std::unordered_map<Addr, Mshr> mshrs;

    /* ------------------------------------------------------------------ */
    /* mem_side                                                            */
    /* ------------------------------------------------------------------ */
    struct MemTxn : public Packet::SenderState
    {
        Tick readyTick = 0;
        std::function<void(PacketPtr)> onDone;
    };

    class MemSidePort : public RequestPort
    {
      public:
        MemSidePort(const std::string &name, CacheFlexL2 &o)
            : RequestPort(name), owner(o) {}
      protected:
        bool recvTimingResp(PacketPtr pkt) override
        { return owner.recvMemResp(pkt); }
        void recvReqRetry() override { owner.recvMemRetry(); }
        void recvRangeChange() override {}
      private:
        CacheFlexL2 &owner;
    };

    /** Queue a 64 B mem_side transaction (FIFO, program order). */
    void sendMem(Addr lineAddr, bool isWrite, const uint8_t *data,
                 std::function<void(PacketPtr)> onDone,
                 Tick readyTick = MaxTick);
    void trySendMem();
    bool recvMemResp(PacketPtr pkt);
    void recvMemRetry();

    MemSidePort memSide;
    RequestorID requestorId;
    std::deque<PacketPtr> sendQueue;
    bool memBlocked = false;     // waiting for recvReqRetry
    Tick lastSendTick = MaxTick; // one mem_side request per L2 cycle
    struct InFlight { unsigned reads = 0, writes = 0; };
    std::unordered_map<Addr, InFlight> inFlightLines;
    unsigned outstandingReads = 0;   // queued + in flight
    unsigned outstandingWrites = 0;  // queued + in flight
    EventFunctionWrapper sendEvent;

    /* ------------------------------------------------------------------ */
    /* Client retry / accounting                                           */
    /* ------------------------------------------------------------------ */
    void notifyRetry();
    Client *retryClient = nullptr;
    EventFunctionWrapper retryEvent;
    unsigned opsInFlight = 0;
    Tick nextAccept = 0;

    /* ------------------------------------------------------------------ */
    /* Parameters / geometry                                               */
    /* ------------------------------------------------------------------ */
    const unsigned nWays;
    const unsigned nSets;
    const unsigned lineBytes;
    const uint64_t wayBytes;
    const unsigned vlenBits_;
    const Cycles tagLat, dataLat, spmLat, fillLat, convLat, faultLat, mgmtLat;
    const unsigned sweepRate;
    const unsigned portBytes;
    const unsigned numMshrs;
    const unsigned numWriteBuffers;

    std::vector<Line> lines;
    std::vector<uint64_t> plruBits;   // per set, nWays-1 tree bits

    /* ------------------------------------------------------------------ */
    /* Statistics                                                          */
    /* ------------------------------------------------------------------ */
    struct L2Stats : public statistics::Group
    {
        explicit L2Stats(CacheFlexL2 &l2);
        statistics::Scalar cache_reads;
        statistics::Scalar cache_writes;
        statistics::Scalar cache_hits;
        statistics::Scalar cache_misses;
        statistics::Scalar cache_dirty_evictions;
        statistics::Scalar spm_loads;
        statistics::Scalar spm_stores;
        statistics::Scalar spm_cp_ops;
        statistics::Scalar spm_wb_ops;
        statistics::Scalar conv_clean;
        statistics::Scalar conv_dirty;
        statistics::Scalar dealloc_spills;
        statistics::Scalar spm_bytes_transferred;
        statistics::Scalar mem_read_bytes;
        statistics::Scalar mem_write_bytes;
        statistics::Scalar mem_reads;
        statistics::Scalar mem_writes;
        statistics::Scalar faults;
        statistics::Scalar mshr_coalesced;
        statistics::Scalar stall_events;
        statistics::Scalar spm_cp_l2_hits;
        statistics::Scalar spm_wb_l2_hits;
        statistics::Formula cache_miss_rate;
    } stats;

    std::unordered_map<std::string, const statistics::Scalar *> counterMap;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
