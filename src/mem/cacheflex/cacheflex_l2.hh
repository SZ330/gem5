/*
 * CacheFlexL2: 512 KiB / 8-way / 1024-set / 64 B-line L2 whose ways can be repurposed into a
 * software-managed scratchpad (SPM), mirroring specs/ISA_ABI_SPEC.md and the RTL InclusiveCache
 * extension. Every backing-memory interaction (fills, dirty evictions, dirty lazy conversions,
 * SPM_CP misses, SPM_WB writes, preserve spills) is a real timing packet on mem_side.
 *
 * Timing model: operations are serviced one at a time (in-order trace replay). Each operation is
 * a lookup phase (tag or SPM latency), an optional memory phase whose transactions are issued
 * back-to-back and may overlap, and a data/response phase.
 */
#ifndef __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_L2_HH__

#include <array>
#include <deque>
#include <functional>
#include <vector>

#include "base/statistics.hh"
#include "cf_params.h"
#include "mem/cacheflex/cacheflex_op.hh"
#include "mem/packet.hh"
#include "mem/port.hh"
#include "params/CacheFlexL2.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class CacheFlexL2 : public ClockedObject
{
  public:
    static constexpr unsigned kWays = cf_params::L2_WAYS;
    static constexpr unsigned kSets = cf_params::L2_SETS;
    static constexpr unsigned kLine = cf_params::L2_LINE_BYTES;
    static constexpr uint64_t kWayBytes = cf_params::L2_WAY_BYTES;
    static constexpr unsigned kMaxSpmWays = cf_params::L2_MAX_SPM_WAYS;

    struct Line
    {
        bool valid = false;
        bool dirty = false;
        bool spm = false;
        uint8_t owner = 0;
        Addr tag = 0;
        std::array<uint8_t, kLine> data{};
    };

    /** Architectural counters (also exported as statistics). */
    struct Counters
    {
        uint64_t cache_reads = 0, cache_writes = 0, cache_hits = 0, cache_misses = 0;
        uint64_t cache_dirty_evictions = 0;
        uint64_t spm_loads = 0, spm_stores = 0, spm_cp_ops = 0, spm_wb_ops = 0;
        uint64_t conv_clean = 0, conv_dirty = 0, dealloc_spills = 0;
        uint64_t spm_bytes_transferred = 0, mem_read_bytes = 0, mem_write_bytes = 0;
    };

  private:
    class CpuSidePort : public ResponsePort
    {
        CacheFlexL2 &owner;
      public:
        CpuSidePort(const std::string &name, CacheFlexL2 &o)
            : ResponsePort(name), owner(o) {}
        AddrRangeList getAddrRanges() const override;
        bool recvTimingReq(PacketPtr pkt) override;
        void recvRespRetry() override { owner.trySendResponse(); }
        Tick recvAtomic(PacketPtr) override
        { panic("CacheFlexL2 supports timing mode only"); }
        void recvFunctional(PacketPtr) override
        { panic("CacheFlexL2 supports timing mode only"); }
    };

    class MemSidePort : public RequestPort
    {
        CacheFlexL2 &owner;
      public:
        MemSidePort(const std::string &name, CacheFlexL2 &o)
            : RequestPort(name), owner(o) {}
        bool recvTimingResp(PacketPtr pkt) override
        { return owner.recvMemResp(pkt); }
        void recvReqRetry() override { owner.sendMemQueue(); }
    };

    CpuSidePort cpuSide;
    MemSidePort memSide;
    RequestorID requestorId;

    const unsigned vlenBits;
    const unsigned vlenb;
    const Cycles tagLatency, dataLatency, spmLatency, responseLatency;
    const unsigned sweepSetsPerCycle;
    const Addr dramBase;
    const uint64_t dramSize;

    // ---- storage + CacheFlex state ----
    std::vector<std::array<Line, kWays>> sets;
    std::vector<uint8_t> plru;     // 7-bit tree pseudo-LRU per set
    uint8_t wayMap = 0;
    uint8_t ownerId = 0;
    bool enable = false;
    uint64_t spmBase = 0, spmBound = 0, backing = 0;

    // ---- per-operation state ----
    PacketPtr curPkt = nullptr;
    std::shared_ptr<CacheFlexOpExt> curOp;
    PacketPtr respPkt = nullptr;
    Tick opStart = 0;
    Cycles extraLatency{0};
    std::deque<PacketPtr> memQueue;
    unsigned memOutstanding = 0;
    bool memRetryWait = false;
    std::vector<std::function<void(PacketPtr)>> memCallbacks;
    std::function<void()> onMemDone;

    EventFunctionWrapper lookupEvent, respondEvent;

    Counters ctr;

    struct CFStats : public statistics::Group
    {
        CFStats(statistics::Group *parent);
        statistics::Scalar cache_reads, cache_writes, cache_hits, cache_misses,
            cache_dirty_evictions, spm_loads, spm_stores, spm_cp_ops, spm_wb_ops,
            conv_clean, conv_dirty, dealloc_spills, spm_bytes_transferred,
            mem_read_bytes, mem_write_bytes, ops, faults;
    } stats;

    // ---- helpers ----
    static unsigned setOf(Addr a) { return (a / kLine) % kSets; }
    static Addr tagOf(Addr a) { return (a / kLine) / kSets; }
    Addr lineAddr(unsigned set, Addr tag) const
    { return (tag * kSets + set) * kLine; }
    int lookup(Addr a) const;
    void touch(unsigned set, unsigned way);
    int victim(unsigned set) const;
    bool spmSlot(uint64_t off, unsigned &way, unsigned &set) const;
    int rankOf(unsigned way) const;
    bool inDram(Addr a, uint64_t len) const
    { return a >= dramBase && a + len <= dramBase + dramSize; }
    unsigned spmCapacity() const;

    void memRead(Addr a, std::function<void(PacketPtr)> cb);
    void memWrite(Addr a, const uint8_t *data);
    /** Make slot (way,set) an X slot of the current owner; may queue a dirty writeback. */
    void convert(unsigned way, unsigned set);

    void startOp();
    void execOp();
    void finishOp();
    void sendMemQueue();
    bool recvMemResp(PacketPtr pkt);
    void respond();
    void trySendResponse();

  public:
    CacheFlexL2(const CacheFlexL2Params &p);
    Port &getPort(const std::string &if_name, PortID idx = InvalidPortID) override;
    void init() override;
    const Counters &counters() const { return ctr; }
    unsigned getVlenBits() const { return vlenBits; }
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
