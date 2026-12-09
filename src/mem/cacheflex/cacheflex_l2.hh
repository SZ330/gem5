/*
 * CacheFlexL2: 512 KiB / 8-way / 1024-set / 64 B CacheFlex L2 + SPM performance model.
 *
 * Operations are executed one at a time (the trace driver submits the next one when the previous one
 * completes). Every op first pays the tag latency; normal hits add the data latency, direct SPM accesses
 * pay the SPM latency instead. All memory traffic is real timing packets on mem_side: fills and
 * spm_cp source reads block the op until the response arrives, write-backs / spm_wb / spills are
 * posted (tracked until drained).
 *
 * Geometry, error codes and limits come from cf_params.h (generated from the CacheFlex registry).
 */
#ifndef __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
#define __MEM_CACHEFLEX_CACHEFLEX_L2_HH__

#include <array>
#include <deque>
#include <functional>
#include <string>
#include <vector>

#include "base/statistics.hh"
#include "mem/cacheflex/cf_params.h"
#include "mem/port.hh"
#include "params/CacheFlexL2.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

enum class CfOpKind
{
    CacheRd, CacheWr, SpmConfig, SpmAlloc, SpmDeallocDiscard, SpmDeallocPreserve,
    SpmLd, SpmSt, SpmCp, SpmWb
};

enum CfErr
{
    CF_OK = 0,
    CF_ERR_ILLEGAL_BITMAP = cf_params::FAULT_ILLEGAL_BITMAP,
    CF_ERR_MISALIGNED = cf_params::FAULT_MISALIGNED,
    CF_ERR_OUT_OF_BOUNDS = cf_params::FAULT_OUT_OF_BOUNDS,
    CF_ERR_BACKING_INVALID = cf_params::FAULT_BACKING_INVALID,
    CF_ERR_NOT_ENABLED = cf_params::FAULT_NOT_ENABLED,
};

struct CfOp
{
    CfOpKind kind = CfOpKind::CacheRd;
    Addr addr = 0;            // CACHE_*: address; SPM_CP: src; SPM_WB: dst
    uint64_t spmOff = 0;
    unsigned bytes = 8;       // CACHE_*: access size; bridges: 64
    std::vector<uint8_t> wdata;
    uint64_t wayMask = 0;
    // SPM_CONFIG (each optional)
    bool setBase = false, setBound = false, setBacking = false, setOwner = false, setEnable = false;
    uint64_t base = 0, bound = 0, backing = 0, owner = 0;
    bool enable = true;
};

struct CfResult
{
    int err = CF_OK;
    std::vector<uint8_t> rdata;
};

class CacheFlexL2 : public ClockedObject
{
  public:
    using Done = std::function<void(const CfResult &)>;

    CacheFlexL2(const CacheFlexL2Params &p);
    Port &getPort(const std::string &if_name, PortID idx = InvalidPortID) override;

    /** Start an op; 'done' is called (from an event) when it completes. Only one op at a time. */
    void submit(const CfOp &op, Done done);
    bool busy() const { return opBusy; }
    /** All posted writes acknowledged. */
    bool drained() const { return outstandingWrites == 0 && sendQueue.empty(); }
    void notifyWhenDrained(std::function<void()> cb);

    unsigned vlenBits() const { return vlen; }
    /** Architectural/structural counters for the receipt, in registry order. */
    std::vector<std::pair<std::string, uint64_t>> counters() const;
    uint64_t memReadBytes() const { return stats.mem_read_bytes.value(); }
    uint64_t memWriteBytes() const { return stats.mem_write_bytes.value(); }

  private:
    static constexpr unsigned Ways = cf_params::L2_WAYS;
    static constexpr unsigned Sets = cf_params::L2_SETS;
    static constexpr unsigned Line = cf_params::L2_LINE_BYTES;
    static constexpr uint64_t WayBytes = cf_params::L2_WAY_BYTES;

    struct Block
    {
        bool valid = false, dirty = false, spm = false;
        uint8_t owner = 0;
        Addr tag = 0;                       // line address for normal lines
        std::array<uint8_t, Line> data{};
    };

    class MemSidePort : public RequestPort
    {
      public:
        MemSidePort(const std::string &name, CacheFlexL2 *o) : RequestPort(name), owner(o) {}
      protected:
        bool recvTimingResp(PacketPtr pkt) override { return owner->recvResp(pkt); }
        void recvReqRetry() override { owner->trySend(); }
      private:
        CacheFlexL2 *owner;
    };

    // ---- configuration / state
    const unsigned vlen;
    const Cycles tagLat, dataLat, spmLat, convLat;
    const Addr memBase;
    const uint64_t memSize;
    RequestorID requestorId;
    MemSidePort memPort;
    std::vector<Block> blocks;                  // Sets x Ways
    std::vector<uint8_t> plru;                  // 7 tree bits per set
    uint8_t wayMap = 0, owner = 0;
    bool enabled = false;
    uint64_t spmBase = 0, spmBound = 0, backing = 0;

    // ---- op in flight
    bool opBusy = false;
    CfOp cur;
    CfResult curRes;
    Done curDone;
    Cycles opCycles{0};                         // latency accumulated by the op itself
    std::function<void(const uint8_t *)> readCont;
    PacketPtr readPkt = nullptr;

    // ---- memory traffic
    std::deque<PacketPtr> sendQueue;
    unsigned outstandingWrites = 0;
    std::vector<std::function<void()>> drainWaiters;

    Block &blk(unsigned set, unsigned way) { return blocks[set * Ways + way]; }
    static unsigned setOf(Addr a) { return (a / Line) % Sets; }
    int lookup(Addr line) const;
    unsigned victim(unsigned set);
    void touchPlru(unsigned set, unsigned way);
    bool spmSlot(uint64_t off, unsigned &set, unsigned &way) const;
    void convert(unsigned set, unsigned way);
    void spillOrUpdate(Addr line, const uint8_t *data);

    void execute();
    void finish();
    void memRead(Addr line, std::function<void(const uint8_t *)> cont);
    void memWrite(Addr line, const uint8_t *data);
    void trySend();
    bool recvResp(PacketPtr pkt);
    void checkDrained();

    void doCache();
    void doSpmData();
    void doDealloc(bool preserve);
    int checkData(uint64_t off, unsigned span) const;

    struct CfStats : public statistics::Group
    {
        CfStats(statistics::Group *parent);
        statistics::Scalar cache_reads, cache_writes, cache_hits, cache_misses, cache_dirty_evictions,
            spm_loads, spm_stores, spm_cp_ops, spm_wb_ops, conv_clean, conv_dirty, dealloc_spills,
            spm_bytes_transferred, mem_read_bytes, mem_write_bytes, faults;
    } stats;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_CACHEFLEX_L2_HH__
