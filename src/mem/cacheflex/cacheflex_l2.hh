// SPDX-License-Identifier: BSD-3-Clause
// (copyright holder to be filled in by the contributor; see gem5 AGENTS.md)
/*
 * CacheFlex L2/SPM timing model (512 KiB / 8-way / 1024-set / 64 B line).
 *
 * Geometry, opcodes and error codes come from the generated header
 * gem5_model/generated/cf_params.h (scripts/gen_contracts.py).  The model
 * keeps full tag + data state (valid, dirty, is_spm, owner, tag, 64 B
 * payload) and talks to memory exclusively through real timing packets on
 * its mem_side RequestPort.
 *
 * Operation model: one CacheFlex operation is issued at a time (blocking
 * L2 front-end, driven by CacheFlexTraceDriver).  Cache fills block
 * completion of the op until the memory response returns; writes (dirty
 * evictions, dirty-conversion writebacks, SPM_WB misses, preserve spills) are
 * posted into a bounded write buffer.  SPM_CP misses are asynchronous bridge
 * operations (spm_status.PENDING_BRIDGE): the op retires once the read is
 * issued, up to bridge_entries may be outstanding, and a later SPM op that
 * touches a slot with a pending copy (or any SPM_DEALLOC / BARRIER) stalls
 * until it lands.  All packets go through a single FIFO send queue, so
 * memory sees them in program order; a write is additionally held back
 * while a read of the same line is in flight (no write-after-read race in
 * MemCtrl, which performs reads functionally at service time).
 */

#ifndef __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_L2_HH__

#include <array>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "base/statistics.hh"
#include "mem/cacheflex/cf_params.h"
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
    static constexpr int kWays = cacheflex_params::kL2Ways;
    static constexpr int kSets = cacheflex_params::kL2Sets;
    static constexpr int kLine = cacheflex_params::kLineBytes;
    static constexpr uint64_t kWayBytes = cacheflex_params::kWayBytes;

    /** One CacheFlex operation as issued by the driver. */
    struct OpReq
    {
        int op = 0;
        uint64_t addr = 0;      // CACHE addr / SPM_CP src / SPM_WB dst
        uint64_t spmOff = 0;    // SPM logical offset
        uint64_t bytes = 0;     // access size (CACHE_*), bridge bytes
        uint64_t wayMask = 0;   // SPM_ALLOC / SPM_DEALLOC_*
        uint32_t wstrb = 0xFF;  // byte strobe for <= 8 B CACHE_WR
        std::vector<uint8_t> wdata;  // full write data (access size)
        // SPM_CONFIG
        bool setOwner = false, setBase = false, setBound = false,
             setBacking = false, setEnable = false, enable = false;
        uint64_t owner = 0, base = 0, bound = 0, backing = 0;
    };

    struct OpResp
    {
        int err = cacheflex_params::ERR_OK;
        std::vector<uint8_t> rdata;
    };

    using DoneCallback = std::function<void(const OpResp &)>;

    CacheFlexL2(const CacheFlexL2Params &p);

    Port &getPort(const std::string &if_name,
                  PortID idx = InvalidPortID) override;

    /** Issue an operation; exactly one may be outstanding. */
    void issue(const OpReq &req, DoneCallback cb);
    bool busy() const { return opBusy; }

    /** Current value of a named counter (12 architectural + extras). */
    double counterValue(const std::string &name) const;
    uint64_t memReadBytes() const;
    uint64_t memWriteBytes() const;
    unsigned vlenBits() const { return vlen; }
    uint8_t wayMap() const { return wayMapReg; }

  private:
    struct Line
    {
        bool valid = false;
        bool dirty = false;
        bool isSpm = false;
        uint8_t owner = 0;
        uint64_t tag = 0;  // full line address (trace address space)
        std::array<uint8_t, cacheflex_params::kLineBytes> data{};
    };

    class MemSidePort : public RequestPort
    {
      public:
        MemSidePort(const std::string &name, CacheFlexL2 *owner)
            : RequestPort(name), l2(owner)
        {}

      protected:
        bool recvTimingResp(PacketPtr pkt) override;
        void recvReqRetry() override;
        void recvRangeChange() override {}

      private:
        CacheFlexL2 *l2;
    };

    /** Per-read sender state: callback consuming the fill data. */
    struct ReadState : public Packet::SenderState
    {
        std::function<void(const uint8_t *)> onData;
        bool bridge = false;
    };

    struct QueuedPkt
    {
        PacketPtr pkt;
        Tick ready;
    };

    // ---- configuration ----
    const unsigned vlen;
    const unsigned vlenb;
    const uint64_t memBase;
    const uint64_t memSize;
    const Cycles tagLatency;
    const Cycles hitLatency;
    const Cycles spmLatency;
    const Cycles fillLatency;
    const Cycles ctrlLatency;
    const Cycles sweepCyclesPerSet;
    const unsigned beatBytes;
    const unsigned wbEntries;
    const unsigned bridgeEntries;
    RequestorID requestorId;

    MemSidePort memPort;

    // ---- architectural state ----
    std::vector<Line> lines;          // kSets * kWays
    std::vector<uint8_t> plru;        // 7 tree bits per set
    uint8_t wayMapReg = 0;
    uint8_t ownerReg = 0;
    bool enableReg = false;     // spm_ctl.ENABLE (reset 0, as in RTL)
    uint64_t baseReg = 0;
    uint64_t boundReg = 0;
    uint64_t backingReg = 0;

    // ---- op / memory bookkeeping ----
    bool opBusy = false;
    DoneCallback doneCb;
    OpResp curResp;
    Tick minDoneTick = 0;
    unsigned readsOutstanding = 0;
    unsigned writesOutstanding = 0;   // queued + in flight
    bool drainRequired = false;
    bool completionScheduled = false;
    OpReq pendingReq;

    unsigned pendingBridge = 0;          // outstanding async SPM_CP reads
    std::vector<uint8_t> slotPending;    // per (set, way): pending SPM_CP
    std::multiset<Addr> inflightReads;   // memory addresses of sent reads
    bool stalledOnHazard = false;
    bool opExecuted = false;   // current op has run execute()

    std::deque<QueuedPkt> sendQueue;
    bool waitingRetry = false;
    Tick lastReadyTick = 0;

    EventFunctionWrapper execEvent;
    EventFunctionWrapper sendEvent;
    EventFunctionWrapper completeEvent;

    // ---- helpers ----
    Line &line(int set, int way) { return lines[set * kWays + way]; }
    static int setOf(uint64_t lineAddr) { return (lineAddr / kLine) % kSets; }
    int findHit(uint64_t lineAddr);
    int chooseVictim(int set);
    void plruTouch(int set, int way);
    int plruVictim(int set, uint8_t eligible);
    int wayOfRank(int rank) const;
    int rankOfWay(int way) const;
    int checkSpmRange(uint64_t off, uint64_t span) const;
    void convertSlot(int set, int way);
    uint64_t toMem(uint64_t traceAddr) const;

    void enqueueRead(uint64_t lineAddr, Tick ready,
                     std::function<void(const uint8_t *)> cb,
                     bool bridge = false);
    bool hazard(const OpReq &r) const;
    void enqueueWrite(uint64_t lineAddr, const uint8_t *data, Tick ready);
    void trySend();
    bool handleResponse(PacketPtr pkt);
    void tryComplete();
    void finishOp();

    void execute();
    int doCacheAccess(const OpReq &r, bool isWrite);
    int doSpmLdSt(const OpReq &r, bool isStore);
    int doSpmCp(const OpReq &r);
    int doSpmWb(const OpReq &r);
    int doAlloc(const OpReq &r);
    int doDealloc(const OpReq &r, bool preserve);
    void doConfig(const OpReq &r);

  public:
    struct L2Stats : public statistics::Group
    {
        L2Stats(statistics::Group *parent);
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
        statistics::Scalar spm_alloc_ops;
        statistics::Scalar spm_dealloc_ops;
        statistics::Scalar spm_faults;
        statistics::Scalar ops;
        statistics::Scalar bridge_async_reads;
        statistics::Scalar hazard_stalls;
        statistics::Scalar war_holds;
        statistics::Formula cache_miss_rate;
    } stats;

  private:
    std::map<std::string, const statistics::Scalar *> counterMap;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
