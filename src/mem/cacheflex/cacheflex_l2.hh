// SPDX-License-Identifier: BSD-3-Clause
/*
 * CacheFlexL2: 512 KiB / 8-way / 1024-set / 64 B-line L2 whose ways can be
 * repurposed into a software-managed scratchpad (SPM), following
 * specs/ISA_ABI_SPEC.md and specs/GEM5_MODEL_SPEC.md.
 *
 * Timing model (documented in gem5_model/README.md):
 *  - In-order issue, one op per `issue_cycles`-wide pipeline slot; an op
 *    touching N 64 B slots occupies the data array for N cycles.
 *  - Functional state (tags, SPM slots, CSRs, counters) is updated at issue,
 *    in trace order, so architectural results never depend on timing.
 *  - Cache misses and SPM_CP misses allocate an MSHR and issue a real timing
 *    ReadReq over mem_side; their data is installed when the response lands.
 *  - Dirty evictions, dirty lazy conversions, SPM_WB and dealloc spills are
 *    posted WriteReq packets over mem_side (bounded write buffer).
 *  - A CACHE_RD/CACHE_WR to a line whose fill is outstanding is merged into
 *    that MSHR (counted as a miss and an mshr_hit) and completes with it.
 *  - Other hazards (an SPM/bridge op touching a line or slot with a pending
 *    fill, read-vs-write on the same line address, full MSHRs / write
 *    buffer / MSHR target list) stall issue until resolved.
 *  - SPM_CONFIG / SPM_ALLOC / SPM_DEALLOC_* are serializing: they drain all
 *    outstanding reads (and, for deallocation, their own spill writes).
 */

#ifndef __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_L2_HH__

#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/statistics.hh"
#include "mem/cacheflex/cf_op.hh"
#include "mem/packet.hh"
#include "mem/port.hh"
#include "params/CacheFlexL2.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class CacheFlexL2 : public ClockedObject
{
  public:
    using Params = CacheFlexL2Params;
    using CfOp = cacheflex_model::CfOp;
    using CfResult = cacheflex_model::CfResult;
    using CfClient = cacheflex_model::CfClient;

    explicit CacheFlexL2(const Params &p);

    Port &getPort(const std::string &if_name,
                  PortID idx = InvalidPortID) override;
    void init() override;

    void setClient(CfClient *c) { client = c; }

    /**
     * Try to issue one op at the current tick. Returns false (no side
     * effect) if the op must stall; the client is then notified through
     * cfRetry() once something it may be waiting for changes.
     */
    bool tryIssue(const CfOp &op);

    /** Earliest tick at which the pipeline accepts another op. */
    Tick nextIssueTick() const { return pipeFreeTick; }

    /** True when no memory transaction is outstanding or queued. */
    bool drained() const
    {
        return outReads == 0 && outWrites == 0 && sendQueue.empty();
    }

    /** Ask for a cfRetry() once the next memory response arrives. */
    void requestDrainNotify() { clientWaiting = true; }

    unsigned vlenBits() const { return vlen; }

    /** True iff [a, a + n) lies inside the backing memory. */
    bool inMemory(Addr a, uint64_t n) const
    {
        return a >= memBase && n <= memSize && a - memBase <= memSize - n;
    }

    /** Architectural SPM CSR values (for the receipt). */
    uint64_t csrSpmCtl() const { return spmCtl; }
    uint64_t csrSpmBase() const { return spmBase; }
    uint64_t csrSpmBound() const { return spmBound; }
    uint64_t csrSpmBackingPtr() const { return spmBacking; }

    // Counter snapshot for receipts.
    struct CounterSnapshot
    {
        uint64_t cache_reads, cache_writes, cache_hits, cache_misses,
            cache_dirty_evictions, spm_loads, spm_stores, spm_cp_ops,
            spm_wb_ops, conv_clean, conv_dirty, dealloc_spills,
            spm_bytes_transferred, mem_read_bytes, mem_write_bytes;
    };
    CounterSnapshot counters() const;

  private:
    class MemSidePort : public RequestPort
    {
      public:
        MemSidePort(const std::string &name, CacheFlexL2 *owner)
            : RequestPort(name), owner(owner)
        {}

      protected:
        bool recvTimingResp(PacketPtr pkt) override;
        void recvReqRetry() override;
        void recvRangeChange() override {}

      private:
        CacheFlexL2 *owner;
    };

    struct Line
    {
        bool valid = false;
        bool dirty = false;
        bool isSpm = false;   ///< state X (converted SPM slot)
        bool pending = false; ///< fill outstanding (cache line or SPM slot)
        uint16_t owner = 0;
        Addr tag = 0;
    };

    enum class MissKind : uint8_t { CacheFill, SpmCpFill };
    struct MissCtx
    {
        MissKind kind;
        unsigned set, way;
        Addr lineAddr;
        CfOp op;
        /** Secondary CACHE_RD/WR to the same line (MSHR targets). */
        std::vector<CfOp> targets;
    };

    // ---- geometry / params ----
    const unsigned vlen;
    const unsigned vlenb;
    const unsigned spanBytes;      ///< spm_ld/spm_st span S
    const unsigned slotsPerAccess;
    const Cycles hitLatency;
    const Cycles spmLatency;
    const Cycles tagLatency;
    const Cycles fillLatency;
    const Cycles serializeLatency;
    const unsigned numMshrs;
    const unsigned writeBufferEntries;
    const unsigned issueCycles;
    const Addr memBase;
    const Addr memSize;
    RequestorID requestorId;

    MemSidePort memPort;
    CfClient *client = nullptr;

    // ---- architectural state ----
    std::vector<Line> lines;       ///< sets * ways
    std::vector<uint8_t> dataArr;  ///< sets * ways * 64
    std::vector<uint8_t> plru;     ///< 7-bit tree per set
    uint64_t spmCtl = 0;
    uint64_t spmBase = 0;
    uint64_t spmBound = 0;
    uint64_t spmBacking = 0;

    // ---- timing state ----
    Tick pipeFreeTick = 0;
    unsigned outReads = 0;
    unsigned outWrites = 0;
    std::unordered_map<Addr, unsigned> readsInFlight; ///< line addr -> count
    std::unordered_map<PacketPtr, MissCtx> misses;
    /** line index (set * ways + way) -> outstanding cache-fill packet */
    std::unordered_map<size_t, PacketPtr> fillOf;
    std::deque<PacketPtr> sendQueue;
    bool waitingPortRetry = false;
    bool clientWaiting = false;
    /** Deallocation waiting for its spill writes to drain. */
    bool deallocDraining = false;
    CfResult deallocResult;
    Tick deallocSweepDone = 0;

    // ---- helpers ----
    Line &line(unsigned set, unsigned way);
    const Line &line(unsigned set, unsigned way) const;
    uint8_t *lineData(unsigned set, unsigned way);
    unsigned wayMap() const;
    unsigned ownerId() const;
    bool enabled() const;
    static unsigned setOf(Addr a);
    static Addr tagOf(Addr a);
    static Addr lineAddrOf(unsigned set, Addr tag);
    int lookup(Addr a) const;  ///< way of a valid non-X line or -1
    int chooseVictim(unsigned set) const;
    void touchPlru(unsigned set, unsigned way);
    bool slotLocation(uint64_t slotOff, unsigned &set, unsigned &way) const;

    bool readInFlight(Addr lineAddr) const;
    /** Raise spm_fault `fault` on `res`: sticky flag, count, tval. */
    void setFault(CfResult &res, const std::string &fault, uint64_t tval);
    std::string checkSpmAccess(uint64_t off, unsigned span,
                               Addr regAddr, bool bridge) const;
    /** Make slot (set,way) an X slot owned by the current owner. */
    void convertSlot(unsigned set, unsigned way);
    bool slotNeedsDirtyWb(unsigned set, unsigned way) const;

    PacketPtr sendRead(Addr lineAddr, MissCtx &&ctx, Tick when);
    void postWrite(Addr addr, const uint8_t *data, unsigned size, Tick when);
    void trySend();
    void handleResponse(PacketPtr pkt);
    void complete(CfResult &&res, Tick when);
    void notifyClient();
    void occupy(Tick t, unsigned cycles);

    bool issueCache(const CfOp &op, Tick t);
    bool issueSpm(const CfOp &op, Tick t);
    bool issueBridgeCp(const CfOp &op, Tick t);
    bool issueBridgeWb(const CfOp &op, Tick t);
    bool issueConfig(const CfOp &op, Tick t);
    bool issueAlloc(const CfOp &op, Tick t);
    bool issueDealloc(const CfOp &op, Tick t, bool preserve);
    bool issuePreload(const CfOp &op, Tick t);
    void finishDeallocIfDrained();

  public:
    struct CacheFlexL2Stats : public statistics::Group
    {
        explicit CacheFlexL2Stats(statistics::Group *parent);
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
        statistics::Scalar mshr_hits;
        statistics::Scalar spm_faults;
        statistics::Scalar issue_stalls;
        statistics::Formula miss_rate;
    } stats;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
