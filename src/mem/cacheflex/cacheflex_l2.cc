#include "mem/cacheflex/cacheflex_l2.hh"

#include <bit>
#include <cstring>
#include <unordered_map>

#include "base/logging.hh"
#include "base/trace.hh"
#include "debug/CacheFlex.hh"
#include "sim/system.hh"

namespace gem5
{

namespace
{
// packet -> completion callback for outstanding memory reads
std::unordered_map<PacketPtr, std::function<void(PacketPtr)>> &
pendingReads()
{
    static std::unordered_map<PacketPtr, std::function<void(PacketPtr)>> m;
    return m;
}
} // anonymous namespace

CacheFlexL2::CFStats::CFStats(statistics::Group *parent)
    : statistics::Group(parent),
      ADD_STAT(cache_reads, statistics::units::Count::get(), "CACHE_RD operations"),
      ADD_STAT(cache_writes, statistics::units::Count::get(), "CACHE_WR operations"),
      ADD_STAT(cache_hits, statistics::units::Count::get(), "normal-way hits"),
      ADD_STAT(cache_misses, statistics::units::Count::get(), "normal-way misses"),
      ADD_STAT(cache_dirty_evictions, statistics::units::Count::get(),
               "dirty victims written back on fills"),
      ADD_STAT(spm_loads, statistics::units::Count::get(), "retired SPM_LD"),
      ADD_STAT(spm_stores, statistics::units::Count::get(), "retired SPM_ST"),
      ADD_STAT(spm_cp_ops, statistics::units::Count::get(), "retired SPM_CP"),
      ADD_STAT(spm_wb_ops, statistics::units::Count::get(), "retired SPM_WB"),
      ADD_STAT(conv_clean, statistics::units::Count::get(),
               "first-touch conversions without writeback"),
      ADD_STAT(conv_dirty, statistics::units::Count::get(),
               "first-touch conversions with a dirty writeback"),
      ADD_STAT(dealloc_spills, statistics::units::Count::get(),
               "X slots spilled by SPM_DEALLOC_PRESERVE"),
      ADD_STAT(spm_bytes_transferred, statistics::units::Byte::get(),
               "bytes moved by SPM_LD/ST/CP/WB"),
      ADD_STAT(mem_read_bytes, statistics::units::Byte::get(),
               "bytes read from backing memory"),
      ADD_STAT(mem_write_bytes, statistics::units::Byte::get(),
               "bytes written to backing memory"),
      ADD_STAT(ops, statistics::units::Count::get(), "operations serviced"),
      ADD_STAT(faults, statistics::units::Count::get(), "operations that raised spm_fault")
{
}

CacheFlexL2::CacheFlexL2(const CacheFlexL2Params &p)
    : ClockedObject(p),
      cpuSide(name() + ".cpu_side", *this),
      memSide(name() + ".mem_side", *this),
      requestorId(p.system->getRequestorId(this)),
      vlenBits(p.vlen_bits), vlenb(p.vlen_bits / 8),
      tagLatency(p.tag_latency), dataLatency(p.data_latency),
      spmLatency(p.spm_latency), responseLatency(p.response_latency),
      sweepSetsPerCycle(std::max(1u, (unsigned)p.sweep_sets_per_cycle)),
      dramBase(p.dram_base), dramSize(p.dram_size),
      sets(kSets), plru(kSets, 0),
      lookupEvent([this]{ execOp(); }, name() + ".lookup"),
      respondEvent([this]{ respond(); }, name() + ".respond"),
      stats(this)
{
    fatal_if(vlenBits != 256 && vlenBits != 512 && vlenBits != 1024,
             "CacheFlexL2: vlen_bits must be 256, 512 or 1024 (got %d)", vlenBits);
    static_assert(cf_params::L2_SIZE_BYTES == kWays * kSets * kLine);
}

Port &
CacheFlexL2::getPort(const std::string &if_name, PortID idx)
{
    if (if_name == "cpu_side")
        return cpuSide;
    if (if_name == "mem_side")
        return memSide;
    return ClockedObject::getPort(if_name, idx);
}

void
CacheFlexL2::init()
{
    ClockedObject::init();
    fatal_if(!cpuSide.isConnected() || !memSide.isConnected(),
             "CacheFlexL2 ports must be connected");
    cpuSide.sendRangeChange();
}

AddrRangeList
CacheFlexL2::CpuSidePort::getAddrRanges() const
{
    return {AddrRange(0, MaxAddr)};
}

static bool cpuRetryNeeded = false;

bool
CacheFlexL2::CpuSidePort::recvTimingReq(PacketPtr pkt)
{
    if (owner.curPkt || owner.respPkt) {
        cpuRetryNeeded = true;
        return false;
    }
    owner.curPkt = pkt;
    owner.startOp();
    return true;
}

// ------------------------------------------------------------------------ geometry helpers

int
CacheFlexL2::lookup(Addr a) const
{
    unsigned s = setOf(a);
    Addr t = tagOf(a);
    for (unsigned w = 0; w < kWays; w++) {
        const Line &l = sets[s][w];
        if (l.valid && !l.spm && l.tag == t)
            return w;
    }
    return -1;
}

void
CacheFlexL2::touch(unsigned set, unsigned way)
{
    // tree PLRU: node bit == 0 -> victim on the left, so point away from the touched way
    uint8_t &b = plru[set];
    unsigned node = 0;
    for (unsigned lvl = 0; lvl < 3; lvl++) {
        unsigned dir = (way >> (2 - lvl)) & 1;
        if (dir) b &= ~(1u << node); else b |= (1u << node);
        node = 2 * node + 1 + dir;
    }
}

int
CacheFlexL2::victim(unsigned set) const
{
    uint8_t allowed = (uint8_t)~wayMap;
    // invalid normal ways first
    for (unsigned w = 0; w < kWays; w++)
        if ((allowed >> w & 1) && !sets[set][w].valid && !sets[set][w].spm)
            return w;
    // masked tree PLRU walk
    auto subtreeHas = [&](unsigned lo, unsigned n) {
        return ((allowed >> lo) & ((1u << n) - 1)) != 0;
    };
    uint8_t b = plru[set];
    unsigned node = 0, lo = 0, n = kWays;
    while (n > 1) {
        unsigned half = n / 2;
        unsigned dir = (b >> node) & 1;
        if (dir == 0 && !subtreeHas(lo, half)) dir = 1;
        else if (dir == 1 && !subtreeHas(lo + half, half)) dir = 0;
        if (dir) lo += half;
        node = 2 * node + 1 + dir;
        n = half;
    }
    panic_if(!(allowed >> lo & 1), "CacheFlexL2: victim selected in an SPM way");
    return lo;
}

int
CacheFlexL2::rankOf(unsigned way) const
{
    return std::popcount((unsigned)(wayMap & ((1u << way) - 1)));
}

unsigned
CacheFlexL2::spmCapacity() const
{
    return std::popcount((unsigned)wayMap) * kWayBytes;
}

bool
CacheFlexL2::spmSlot(uint64_t off, unsigned &way, unsigned &set) const
{
    uint64_t rank = off / kWayBytes;
    set = (off % kWayBytes) / kLine;
    unsigned r = 0;
    for (unsigned w = 0; w < kWays; w++) {
        if (wayMap >> w & 1) {
            if (r == rank) {
                way = w;
                return true;
            }
            r++;
        }
    }
    return false;
}

// ------------------------------------------------------------------------ memory side

void
CacheFlexL2::memRead(Addr a, std::function<void(PacketPtr)> cb)
{
    RequestPtr req = std::make_shared<Request>(a, kLine, 0, requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::ReadReq);
    pkt->allocate();
    pendingReads()[pkt] = std::move(cb);
    memQueue.push_back(pkt);
    ctr.mem_read_bytes += kLine;
}

void
CacheFlexL2::memWrite(Addr a, const uint8_t *data)
{
    RequestPtr req = std::make_shared<Request>(a, kLine, 0, requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::WriteReq);
    pkt->allocate();
    pkt->setData(data);
    memQueue.push_back(pkt);
    ctr.mem_write_bytes += kLine;
}

void
CacheFlexL2::sendMemQueue()
{
    memRetryWait = false;
    while (!memQueue.empty()) {
        PacketPtr pkt = memQueue.front();
        if (!memSide.sendTimingReq(pkt)) {
            memRetryWait = true;
            return;
        }
        memQueue.pop_front();
        memOutstanding++;
    }
}

bool
CacheFlexL2::recvMemResp(PacketPtr pkt)
{
    auto it = pendingReads().find(pkt);
    if (it != pendingReads().end()) {
        auto cb = std::move(it->second);
        pendingReads().erase(it);
        cb(pkt);
    }
    delete pkt;
    panic_if(memOutstanding == 0, "CacheFlexL2: unexpected memory response");
    memOutstanding--;
    if (memOutstanding == 0 && memQueue.empty()) {
        if (onMemDone) {
            auto f = std::move(onMemDone);
            onMemDone = nullptr;
            f();
        }
        finishOp();
    }
    return true;
}

// ------------------------------------------------------------------------ CacheFlex semantics

void
CacheFlexL2::convert(unsigned way, unsigned set)
{
    Line &l = sets[set][way];
    if (l.spm && l.owner == ownerId)
        return;                               // already an X slot of this owner
    if (!l.spm && l.valid && l.dirty) {
        // coherent writeback of the dirty resident line before conversion
        memWrite(lineAddr(set, l.tag), l.data.data());
        ctr.conv_dirty++;
    } else {
        ctr.conv_clean++;
    }
    l.valid = false;
    l.dirty = false;
    l.spm = true;
    l.owner = ownerId;
    l.data.fill(0);
}

void
CacheFlexL2::startOp()
{
    curOp = curPkt->getExtension<CacheFlexOpExt>();
    panic_if(!curOp, "CacheFlexL2: packet without a CacheFlex operation");
    opStart = curTick();
    extraLatency = Cycles(0);
    Cycles lat = cfOpIsSpm(curOp->op) ? spmLatency : tagLatency;
    schedule(lookupEvent, clockEdge(lat));
}

void
CacheFlexL2::execOp()
{
    CacheFlexOpExt &op = *curOp;
    op.err = 0;
    op.rdata.clear();
    stats.ops++;

    auto fault = [&](int code) {
        op.err = code;
        stats.faults++;
    };

    switch (op.op) {
      case CfOp::CACHE_RD:
      case CfOp::CACHE_WR: {
        bool isRd = op.op == CfOp::CACHE_RD;
        if (isRd) ctr.cache_reads++; else ctr.cache_writes++;
        unsigned s = setOf(op.addr);
        Addr t = tagOf(op.addr);
        unsigned off = (op.addr % kLine) & ~7u;
        auto access = [this, isRd, off, s](unsigned w) {
            Line &l = sets[s][w];
            touch(s, w);
            if (isRd) {
                curOp->rdata.assign(l.data.begin() + off, l.data.begin() + off + 8);
            } else {
                for (unsigned b = 0; b < 8; b++)
                    if (curOp->wstrb >> b & 1)
                        l.data[off + b] = (curOp->wdata >> (8 * b)) & 0xff;
                l.dirty = true;
            }
        };
        int w = lookup(op.addr);
        if (w >= 0) {
            ctr.cache_hits++;
            access(w);
        } else {
            ctr.cache_misses++;
            unsigned v = victim(s);
            Line &l = sets[s][v];
            if (l.valid && l.dirty) {
                memWrite(lineAddr(s, l.tag), l.data.data());
                ctr.cache_dirty_evictions++;
            }
            l.valid = false;
            memRead(lineAddr(s, t), [this, s, v, t, access](PacketPtr pkt) {
                Line &nl = sets[s][v];
                nl.valid = true;
                nl.dirty = false;
                nl.spm = false;
                nl.tag = t;
                std::memcpy(nl.data.data(), pkt->getConstPtr<uint8_t>(), kLine);
                access(v);
            });
        }
        break;
      }
      case CfOp::SPM_CONFIG: {
        if (op.hasBase) spmBase = op.base;
        if (op.hasBound) spmBound = op.bound;
        if (op.hasBacking) backing = op.backing;
        if (op.hasOwner) ownerId = op.owner & 0xff;
        enable = op.hasEnable ? (op.enable != 0) : true;
        break;
      }
      case CfOp::SPM_ALLOC: {
        uint64_t m = op.wayMask;
        if (m == 0 || m >= (1u << kWays) || (m & wayMap) ||
            std::popcount((unsigned)(m | wayMap)) > (int)kMaxSpmWays) {
            fault(cf_params::FAULT_ILLEGAL_BITMAP);
            break;
        }
        wayMap |= m;                      // lazy: no flush
        break;
      }
      case CfOp::SPM_DEALLOC_DISCARD:
      case CfOp::SPM_DEALLOC_PRESERVE: {
        bool preserve = op.op == CfOp::SPM_DEALLOC_PRESERVE;
        uint64_t m = op.wayMask;
        if (m == 0 || m >= (1u << kWays) || (m & ~(uint64_t)wayMap)) {
            fault(cf_params::FAULT_ILLEGAL_BITMAP);
            break;
        }
        if (preserve && (backing == 0 || (backing % kLine) || !inDram(backing, spmCapacity()))) {
            fault(cf_params::FAULT_BACKING_INVALID);
            break;
        }
        for (unsigned w = 0; w < kWays; w++) {
            if (!(m >> w & 1))
                continue;
            uint64_t rankBase = (uint64_t)rankOf(w) * kWayBytes;
            for (unsigned s = 0; s < kSets; s++) {
                Line &l = sets[s][w];
                if (!l.spm)
                    continue;              // untouched normal lines survive
                if (preserve && l.owner == ownerId) {
                    memWrite(backing + rankBase + (uint64_t)s * kLine, l.data.data());
                    ctr.dealloc_spills++;
                }
                l = Line{};
            }
        }
        wayMap &= ~m;
        extraLatency = Cycles((kSets * std::popcount((unsigned)m)) / sweepSetsPerCycle);
        break;
      }
      case CfOp::SPM_LD:
      case CfOp::SPM_ST: {
        bool isLd = op.op == CfOp::SPM_LD;
        uint64_t off = op.spmOff, end = off + vlenb;
        if (!enable) { fault(cf_params::FAULT_NOT_ENABLED); break; }
        if (off % vlenb) { fault(cf_params::FAULT_MISALIGNED); break; }
        if (off < spmBase || end > spmBound || end > spmCapacity()) {
            fault(cf_params::FAULT_OUT_OF_BOUNDS);
            break;
        }
        unsigned slots = 0;
        for (uint64_t o = off; o < end; o += std::min<uint64_t>(kLine, vlenb)) {
            unsigned w, s;
            bool ok = spmSlot(o, w, s);
            panic_if(!ok, "CacheFlexL2: SPM offset beyond allocated ways");
            convert(w, s);
            Line &l = sets[s][w];
            unsigned lo = o % kLine, n = std::min<uint64_t>(kLine - lo, end - o);
            for (unsigned b = 0; b < n; b++) {
                if (isLd)
                    op.rdata.push_back(l.data[lo + b]);
                else
                    l.data[lo + b] = (op.wdata >> (8 * ((lo + b) % 8))) & 0xff;
            }
            slots++;
        }
        if (isLd) ctr.spm_loads++; else ctr.spm_stores++;
        ctr.spm_bytes_transferred += vlenb;
        extraLatency = Cycles(slots - 1);
        break;
      }
      case CfOp::SPM_CP:
      case CfOp::SPM_WB: {
        bool isCp = op.op == CfOp::SPM_CP;
        uint64_t off = op.spmOff, end = off + kLine;
        Addr a = op.addr;
        if (!enable) { fault(cf_params::FAULT_NOT_ENABLED); break; }
        if (op.bytes != cf_params::BRIDGE_BYTES || (off % kLine) || (a % kLine)) {
            fault(cf_params::FAULT_MISALIGNED);
            break;
        }
        if (off < spmBase || end > spmBound || end > spmCapacity() || !inDram(a, kLine)) {
            fault(cf_params::FAULT_OUT_OF_BOUNDS);
            break;
        }
        unsigned w, s;
        spmSlot(off, w, s);
        convert(w, s);
        if (isCp) {
            ctr.spm_cp_ops++;
            int hw = lookup(a);
            if (hw >= 0) {
                // newest data (possibly dirty) comes from the normal L2 way: no memory traffic
                sets[s][w].data = sets[setOf(a)][hw].data;
            } else {
                memRead(a, [this, w, s](PacketPtr pkt) {
                    std::memcpy(sets[s][w].data.data(), pkt->getConstPtr<uint8_t>(), kLine);
                });
            }
        } else {
            ctr.spm_wb_ops++;
            memWrite(a, sets[s][w].data.data());
            int hw = lookup(a);
            if (hw >= 0) {
                // keep the cached copy coherent: it now equals memory
                Line &cl = sets[setOf(a)][hw];
                cl.data = sets[s][w].data;
                cl.dirty = false;
            }
        }
        ctr.spm_bytes_transferred += kLine;
        break;
      }
      default:
        panic("CacheFlexL2: invalid operation");
    }

    if (memQueue.empty() && memOutstanding == 0)
        finishOp();
    else
        sendMemQueue();
}

void
CacheFlexL2::finishOp()
{
    Cycles lat = Cycles(dataLatency + responseLatency + extraLatency);
    schedule(respondEvent, clockEdge(lat));
}

void
CacheFlexL2::respond()
{
    // export the architectural counters as gem5 statistics (system.l2.*)
    stats.cache_reads = ctr.cache_reads;
    stats.cache_writes = ctr.cache_writes;
    stats.cache_hits = ctr.cache_hits;
    stats.cache_misses = ctr.cache_misses;
    stats.cache_dirty_evictions = ctr.cache_dirty_evictions;
    stats.spm_loads = ctr.spm_loads;
    stats.spm_stores = ctr.spm_stores;
    stats.spm_cp_ops = ctr.spm_cp_ops;
    stats.spm_wb_ops = ctr.spm_wb_ops;
    stats.conv_clean = ctr.conv_clean;
    stats.conv_dirty = ctr.conv_dirty;
    stats.dealloc_spills = ctr.dealloc_spills;
    stats.spm_bytes_transferred = ctr.spm_bytes_transferred;
    stats.mem_read_bytes = ctr.mem_read_bytes;
    stats.mem_write_bytes = ctr.mem_write_bytes;

    PacketPtr pkt = curPkt;
    curPkt = nullptr;
    curOp.reset();
    if (pkt->needsResponse())
        pkt->makeResponse();
    respPkt = pkt;
    trySendResponse();
}

void
CacheFlexL2::trySendResponse()
{
    if (!respPkt)
        return;
    if (cpuSide.sendTimingResp(respPkt)) {
        respPkt = nullptr;
        if (cpuRetryNeeded) {
            cpuRetryNeeded = false;
            cpuSide.sendRetryReq();
        }
    }
}

} // namespace gem5
