/*
 * CacheFlexL2: 512 KiB / 8-way / 1024-set / 64 B-line L2 whose ways can be
 * repurposed as a software-managed scratchpad (SPM). See
 * specs/GEM5_MODEL_SPEC.md and specs/ISA_ABI_SPEC.md.
 *
 * Timing model (all latencies are params, in L2 cycles):
 *  - Ops are accepted in order, at most one per cycle, up to max_inflight
 *    concurrently, and apply their functional effect at acceptance. Only an
 *    op waiting for a memory read (cache fill, SPM_CP miss) locks the L2
 *    set(s) it touches until the data returns; a later op touching a locked
 *    set stalls in order, except a CACHE_RD/WR to the very line being
 *    filled, which merges into the fill (MSHR secondary, counted as a hit).
 *    SPM_CONFIG / SPM_ALLOC / SPM_DEALLOC_* wait for the L2 to have no op in
 *    flight and block all later ops until they complete. All memory packets
 *    of an op are sent tag_latency after acceptance, so the mem_side FIFO is
 *    in acceptance order. Together this makes every op's functional effect
 *    identical to executing the trace strictly sequentially.
 *  - CACHE hit: tag_latency + data_latency. Miss: tag_latency, then a 64 B
 *    ReadReq over mem_side, then data_latency after the response. Dirty
 *    victims, dirty conversions and SPM_WB are posted 64 B WriteReqs issued
 *    tag_latency after acceptance (bounded by write_buffer).
 *  - SPM_LD/ST: spm_latency (+1 cycle per extra 64 B slot), +tag_latency if
 *    the access performs a first-touch conversion.
 *  - SPM_CP: conversion of the target slot, then a snoop of the source line
 *    in normal L2 ways (tag+data latency on a hit, ReadReq on a miss, never
 *    allocating), then spm_latency to write the slot.
 *  - SPM_WB: conversion, spm_latency + tag_latency; the memory write is
 *    posted and a resident normal copy of the line is updated (made clean).
 *  - SPM_DEALLOC_*: sweep of sweep_cycles_per_set * 1024 per returned way;
 *    completes when the sweep is done and every spill write has been acked.
 */

#ifndef __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_L2_HH__

#include <array>
#include <deque>
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "base/statistics.hh"
#include "mem/cacheflex/cacheflex_util.hh"
#include "mem/cacheflex/cf_params.h"
#include "mem/packet.hh"
#include "mem/port.hh"
#include "params/CacheFlexL2.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class CacheFlexL2 : public ClockedObject
{
  public:
    using DoneCb = std::function<void(uint64_t, cacheflex::Result &&)>;
    using RetryCb = std::function<void()>;

    static constexpr unsigned NUM_SETS = cf_params::L2_SETS;
    static constexpr unsigned NUM_WAYS = cf_params::L2_WAYS;
    static constexpr unsigned LINE = cf_params::L2_LINE_BYTES;
    static constexpr uint64_t WAY_BYTES = cf_params::L2_WAY_BYTES;

    PARAMS(CacheFlexL2);
    CacheFlexL2(const Params &p);

    Port &getPort(const std::string &if_name,
                  PortID idx = InvalidPortID) override;
    void init() override;

    void setCallbacks(DoneCb done, RetryCb retry);
    /** Offer an op; returns false if it cannot be accepted this cycle (the
     *  retry callback is invoked when resources free up). */
    bool tryIssue(const cacheflex::Op &op);
    /** Invoke cb once no op is in flight and all memory traffic is done. */
    void notifyWhenIdle(std::function<void()> cb);

    unsigned vlenBits() const { return vlen; }
    unsigned spanBytes() const { return vlen / 8; }
    uint64_t physBase() const { return params().phys_base; }
    uint64_t memSize() const { return params().mem_size; }

    /** The 12 architectural counters (registry order). */
    std::vector<std::pair<std::string, uint64_t>> counterValues() const;
    /** spm_bytes_transferred, mem_read_bytes, mem_write_bytes. */
    std::vector<std::pair<std::string, uint64_t>> extraValues() const;

  private:
    struct Line
    {
        uint64_t lineAddr = 0;   // trace physical address >> 6
        bool valid = false;
        bool dirty = false;
        bool isSpm = false;      // 'X' state
        uint8_t owner = 0;
        std::array<uint8_t, cf_params::L2_LINE_BYTES> data{};
    };

    struct OpCtx
    {
        cacheflex::Op op;
        cacheflex::Result res;
        std::vector<unsigned> sets;
        bool global = false;
        std::function<void(const uint8_t *)> onRead;
        unsigned pendingWrites = 0;   // tracked writes (dealloc spills)
        bool locked = false;          // holds busySet locks (pending read)
        bool isFill = false;          // CACHE miss fill (mergeable)
        uint64_t fillLine = 0;
        unsigned fillWay = 0;
        std::vector<OpCtx *> secondaries;   // merged same-line CACHE ops
        bool sweepDone = true;
        bool finishing = false;
    };

    class MemSidePort : public RequestPort
    {
      public:
        MemSidePort(const std::string &name, CacheFlexL2 &o)
            : RequestPort(name), owner(o) {}
      protected:
        bool recvTimingResp(PacketPtr pkt) override
        { return owner.recvTimingResp(pkt); }
        void recvReqRetry() override { owner.recvReqRetry(); }
      private:
        CacheFlexL2 &owner;
    };

    struct MemSenderState : public Packet::SenderState
    {
        OpCtx *ctx;   // non-null only for writes whose ack the op awaits,
                      // and for reads (whose data the op consumes)
        explicit MemSenderState(OpCtx *c) : ctx(c) {}
    };

    // ---- functional helpers
    int lookup(unsigned set, uint64_t lineAddr) const;
    unsigned pickVictim(unsigned set) const;
    void plruTouch(unsigned set, unsigned way);
    bool slotLoc(uint64_t spmOff, unsigned &way, unsigned &set) const;
    unsigned wayRank(unsigned way) const;
    /** Lazy first-touch conversion; returns true if a conversion happened. */
    bool touchSlot(unsigned way, unsigned set, Tick memWhen);
    int checkSpmData(const cacheflex::Op &op, unsigned span) const;
    void updateResidentCopy(uint64_t addr, const uint8_t *data);
    static unsigned setOf(uint64_t addr) { return (addr / LINE) % NUM_SETS; }

    // ---- op execution
    void execute(OpCtx *ctx);
    void execCache(OpCtx *ctx);
    void execSpmLdSt(OpCtx *ctx);
    void execSpmCp(OpCtx *ctx);
    void execSpmWb(OpCtx *ctx);
    void execConfig(OpCtx *ctx);
    void execAlloc(OpCtx *ctx);
    void execDealloc(OpCtx *ctx);
    void finishAt(OpCtx *ctx, Tick when);
    void complete(OpCtx *ctx);
    void maybeFinishDealloc(OpCtx *ctx);
    void lockSets(OpCtx *ctx);
    void unlockSets(OpCtx *ctx);

    // ---- memory side
    void sendMem(bool isWrite, uint64_t traceAddr, const uint8_t *data,
                 Tick when, OpCtx *ctx);
    void processSendEvent();
    void flushDueSends();
    void trySend();
    bool recvTimingResp(PacketPtr pkt);
    void recvReqRetry();
    void checkIdle();
    bool isIdle() const;

    const unsigned vlen;
    const Cycles tagLat, dataLat, spmLat, checkLat, mgmtLat, sweepPerSet;
    const unsigned maxInflight, writeBufferMax;
    RequestorID requestorId;
    MemSidePort memPort;

    std::vector<std::array<Line, cf_params::L2_WAYS>> lines;
    std::vector<uint8_t> plru;
    std::vector<uint16_t> busySet;
    std::map<uint64_t, OpCtx *> fillMap;   // line address -> primary fill
    bool globalBusy = false;
    unsigned inflight = 0;

    // SPM control state
    bool spmEnable = false;
    uint8_t ownerId = 0;
    uint64_t spmBase = 0, spmBound = 0, backingBase = 0;
    uint8_t wayMap = 0;

    // memory traffic
    std::multimap<Tick, PacketPtr> pendingSends;
    std::deque<PacketPtr> memQueue;
    bool waitingRetry = false;
    unsigned readsOutstanding = 0, writesOutstanding = 0;
    EventFunctionWrapper sendEvent;

    DoneCb doneCb;
    RetryCb retryCb;
    std::vector<std::function<void()>> idleCbs;

    struct CFStats : public statistics::Group
    {
        CFStats(CacheFlexL2 &l2);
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
        statistics::Scalar op_faults;
        statistics::Formula cache_miss_rate;
    } stats;

    std::vector<std::pair<std::string, const statistics::Scalar *>> ctrTable;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
