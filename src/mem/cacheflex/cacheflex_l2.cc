#include "mem/cacheflex/cacheflex_l2.hh"

#include <cstring>
#include <memory>

#include "base/logging.hh"
#include "base/trace.hh"
#include "mem/cacheflex/cf_params_inc.hh"
#include "debug/CacheFlex.hh"
#include "mem/request.hh"
#include "sim/system.hh"

namespace gem5
{

namespace cf = cf_params;

namespace
{

// The model moves whole 64 B slots/lines; bridges are one slot.
static_assert(cf::kL2SlotBytes == cf::kL2LineBytes);
static_assert(cf::kBridgeBytes == cf::kL2SlotBytes);
static_assert(cf::kBridgeSlotsPerOp == 1);
// PLRU bits are stored as bit n (node n = 1 .. ways-1) of a uint8_t.
static_assert((cf::kL2Ways & (cf::kL2Ways - 1)) == 0 && cf::kL2Ways <= 8);

/** Mask of the ways (leaves) below PLRU tree node `n` (heap order). */
uint64_t
subtreeWays(uint64_t n)
{
    unsigned depth = 0;
    while ((uint64_t{2} << depth) <= n)
        ++depth;
    const uint64_t span = cf::kL2Ways >> depth;
    const uint64_t first = (n - (uint64_t{1} << depth)) * span;
    return ((uint64_t{1} << span) - 1) << first;
}

} // anonymous namespace

CacheFlexL2::CacheFlexL2(const CacheFlexL2Params &p)
    : ClockedObject(p),
      _vlenBits(p.vlen_bits),
      _spmEnabled(p.spm_enabled),
      _memRange(p.mem_range),
      hitLatency(p.hit_latency),
      spmLatency(p.spm_latency),
      ctrlLatency(p.ctrl_latency),
      requestorId(p.system->getRequestorId(this)),
      memPort(name() + ".mem_side", *this),
      startEvent([this] { startOp(); }, name() + ".startEvent"),
      completeEvent([this] { completeOp(); }, name() + ".completeEvent"),
      readDoneEvent([this] { readDone(); }, name() + ".readDoneEvent"),
      drainEvent([this] { checkDrained(); }, name() + ".drainEvent"),
      stats(this)
{
    const cf::Profile *prof = cf::profileForVlen(_vlenBits);
    fatal_if(!prof, "%s: unsupported vlen_bits %u", name(), _vlenBits);
    _vlenb = prof->vlenb;
    fatal_if(cf::slotsTouched(0, _vlenb) != prof->slotsTouchedPerLdst,
             "%s: profile slot count mismatch", name());
    fatal_if(_memRange.interleaved() ||
                 _memRange.start() % cf::kL2LineBytes != 0 ||
                 _memRange.end() % cf::kL2LineBytes != 0,
             "%s: mem_range must be a contiguous line-aligned range",
             name());

    lines.resize(cf::kL2Sets * cf::kL2Ways);
    dataStore.assign(cf::kL2Sets * cf::kL2Ways * cf::kL2LineBytes, 0);
    plru.assign(cf::kL2Sets, 0);
}

Port &
CacheFlexL2::getPort(const std::string &if_name, PortID idx)
{
    if (if_name == "mem_side")
        return memPort;
    return ClockedObject::getPort(if_name, idx);
}

void
CacheFlexL2::init()
{
    ClockedObject::init();
    fatal_if(!memPort.isConnected(), "%s.mem_side is not connected",
             name());
}

// ---------------------------------------------------------------------------
// Register / geometry helpers
// ---------------------------------------------------------------------------

uint64_t
CacheFlexL2::wayMap() const
{
    return cf::kSpmCtlWayMap.get(spmCtl);
}

uint64_t
CacheFlexL2::ownerId() const
{
    return cf::kSpmCtlOwnerId.get(spmCtl);
}

bool
CacheFlexL2::enabled() const
{
    return cf::kSpmCtlEnable.get(spmCtl) != 0;
}

bool
CacheFlexL2::inMemory(Addr a, uint64_t len) const
{
    const Addr lo = _memRange.start();
    const Addr hi = _memRange.end();  // exclusive
    return a >= lo && a <= hi && len <= hi - a;
}

size_t
CacheFlexL2::lineIndex(unsigned set, unsigned way) const
{
    return size_t{set} * cf::kL2Ways + way;
}

uint8_t *
CacheFlexL2::lineData(unsigned set, unsigned way)
{
    return dataStore.data() + lineIndex(set, way) * cf::kL2LineBytes;
}

unsigned
CacheFlexL2::setOf(Addr a) const
{
    return static_cast<unsigned>((a / cf::kL2LineBytes) % cf::kL2Sets);
}

Addr
CacheFlexL2::tagOf(Addr a) const
{
    return a / cf::kL2WayBytes;
}

Addr
CacheFlexL2::lineAddr(Addr tag, unsigned set) const
{
    return tag * cf::kL2WayBytes + Addr{set} * cf::kL2LineBytes;
}

int
CacheFlexL2::findNormal(Addr a) const
{
    const unsigned set = setOf(a);
    const Addr tag = tagOf(a);
    for (unsigned w = 0; w < cf::kL2Ways; ++w) {
        const Line &l = lines[lineIndex(set, w)];
        if (l.valid && !l.isSpm && l.tag == tag)
            return static_cast<int>(w);
    }
    return -1;
}

unsigned
CacheFlexL2::selectVictim(unsigned set) const
{
    const uint64_t allowed = ~wayMap() & cf::kL2WaysMask;
    panic_if(allowed == 0, "%s: no normal way left", name());

    // 1. Lowest-index invalid allowed way.
    for (unsigned w = 0; w < cf::kL2Ways; ++w) {
        if (((allowed >> w) & 1) && !lines[lineIndex(set, w)].valid)
            return w;
    }

    // 2. Masked Tree-PLRU: bit 0 = left, 1 = right; fall back to the
    //    sibling subtree when the chosen one has no allowed way.
    const uint8_t bits = plru[set];
    uint64_t n = 1;
    while (n < cf::kL2Ways) {
        const uint64_t dir = (bits >> n) & 1;
        uint64_t child = 2 * n + dir;
        if ((subtreeWays(child) & allowed) == 0)
            child = 2 * n + (1 - dir);
        n = child;
    }
    return static_cast<unsigned>(n - cf::kL2Ways);
}

void
CacheFlexL2::plruTouch(unsigned set, unsigned way)
{
    uint8_t bits = plru[set];
    uint64_t n = cf::kL2Ways + way;
    while (n > 1) {
        const uint64_t parent = n / 2;
        const uint8_t bit = static_cast<uint8_t>(1u << parent);
        if (n % 2 == 0)
            bits |= bit;    // came from the left: point right (away)
        else
            bits &= static_cast<uint8_t>(~bit);  // came from the right
        n = parent;
    }
    plru[set] = bits;
}

uint8_t *
CacheFlexL2::slotByte(uint64_t off)
{
    const cf::WaySet ws = cf::logicalToWaySet(wayMap(), off);
    panic_if(!ws.valid, "%s: logical offset %#x outside SPM", name(), off);
    return lineData(ws.set, ws.way) + off % cf::kL2SlotBytes;
}

void
CacheFlexL2::convertSlot(uint64_t off)
{
    const cf::WaySet ws = cf::logicalToWaySet(wayMap(), off);
    panic_if(!ws.valid, "%s: logical offset %#x outside SPM", name(), off);
    Line &l = lines[lineIndex(ws.set, ws.way)];
    if (l.isSpm)
        return;  // already X (any owner): no reconversion
    uint8_t *d = lineData(ws.set, ws.way);
    if (l.valid && l.dirty) {
        sendWrite(lineAddr(l.tag, ws.set), d);
        ++stats.conv_dirty;
        DPRINTF(CacheFlex, "conv_dirty slot %#x (way %u set %u)\n", off,
                ws.way, ws.set);
    } else {
        ++stats.conv_clean;
        DPRINTF(CacheFlex, "conv_clean slot %#x (way %u set %u)\n", off,
                ws.way, ws.set);
    }
    l.valid = true;
    l.dirty = false;
    l.isSpm = true;
    l.owner = ownerId();
    l.tag = 0;
    std::memset(d, 0, cf::kL2LineBytes);
}

// ---------------------------------------------------------------------------
// Op sequencing
// ---------------------------------------------------------------------------

void
CacheFlexL2::issue(const cacheflex::OpRequest &req, OpCallback cb)
{
    panic_if(opBusy, "%s: op issued while another op is in progress",
             name());
    using cacheflex::OpKind;
    const bool spmOp = req.kind != OpKind::CacheRd &&
                       req.kind != OpKind::CacheWr;
    panic_if(spmOp && !_spmEnabled,
             "%s: SPM op issued with spm_enabled=False", name());

    opBusy = true;
    cur = req;
    curCb = std::move(cb);
    curResult = cacheflex::OpResult{};

    Cycles lat = ctrlLatency;
    switch (req.kind) {
      case OpKind::CacheRd:
      case OpKind::CacheWr:
        lat = hitLatency;
        break;
      case OpKind::SpmLd:
      case OpKind::SpmSt:
      case OpKind::SpmCp:
      case OpKind::SpmWb:
        lat = spmLatency;
        break;
      default:
        break;
    }
    schedule(startEvent, clockEdge(lat));
}

void
CacheFlexL2::startOp()
{
    using cacheflex::OpKind;
    switch (cur.kind) {
      case OpKind::CacheRd:
      case OpKind::CacheWr:
        doCacheAccess();
        break;
      case OpKind::SpmConfig:
        doSpmConfig();
        break;
      case OpKind::SpmAlloc:
        doSpmAlloc();
        break;
      case OpKind::SpmDeallocPreserve:
        doSpmDealloc(true);
        break;
      case OpKind::SpmDeallocDiscard:
        doSpmDealloc(false);
        break;
      case OpKind::SpmLd:
        doSpmLdSt(false);
        break;
      case OpKind::SpmSt:
        doSpmLdSt(true);
        break;
      case OpKind::SpmCp:
        doSpmCp();
        break;
      case OpKind::SpmWb:
        doSpmWb();
        break;
    }
}

void
CacheFlexL2::finishOp()
{
    schedule(completeEvent, clockEdge());
}

void
CacheFlexL2::completeOp()
{
    opBusy = false;
    OpCallback cb = std::move(curCb);
    curCb = nullptr;
    const cacheflex::OpResult res = std::move(curResult);
    curResult = cacheflex::OpResult{};
    cb(res);
}

void
CacheFlexL2::setFault(uint8_t subcode, uint64_t tval)
{
    curResult.fault = true;
    curResult.subcode = subcode;
    curResult.tval = tval;
    DPRINTF(CacheFlex, "fault subcode %u tval %#x\n", subcode, tval);
}

// ---------------------------------------------------------------------------
// Normal cache ops
// ---------------------------------------------------------------------------

void
CacheFlexL2::doCacheAccess()
{
    const bool isWrite = cur.kind == cacheflex::OpKind::CacheWr;
    const Addr a = cur.addr;
    const unsigned size = cur.size;
    const unsigned set = setOf(a);
    const uint64_t off = a % cf::kL2LineBytes;
    panic_if(!inMemory(a, size) || off + size > cf::kL2LineBytes,
             "%s: bad cache access %#x size %u", name(), a, size);
    panic_if(isWrite && (cur.wdata.size() != size || cur.wen.size() != size),
             "%s: bad write data", name());

    if (isWrite)
        ++stats.cache_writes;
    else
        ++stats.cache_reads;

    auto access = [this, set, off, size, isWrite](unsigned way) {
        uint8_t *d = lineData(set, way) + off;
        if (isWrite) {
            for (unsigned i = 0; i < size; ++i) {
                if (cur.wen[i])
                    d[i] = cur.wdata[i];
            }
            lines[lineIndex(set, way)].dirty = true;
        } else {
            curResult.rdata.assign(d, d + size);
        }
    };

    const int hitWay = findNormal(a);
    if (hitWay >= 0) {
        ++stats.cache_hits;
        plruTouch(set, hitWay);
        access(hitWay);
        DPRINTF(CacheFlex, "%s %#x hit way %d\n", isWrite ? "WR" : "RD", a,
                hitWay);
        finishOp();
        return;
    }

    ++stats.cache_misses;
    const unsigned victim = selectVictim(set);
    Line &v = lines[lineIndex(set, victim)];
    panic_if(v.isSpm, "%s: victim way %u is an SPM slot", name(), victim);
    if (v.valid && v.dirty) {
        sendWrite(lineAddr(v.tag, set), lineData(set, victim));
        ++stats.cache_dirty_evictions;
    }
    DPRINTF(CacheFlex, "%s %#x miss -> way %u (victim %s)\n",
            isWrite ? "WR" : "RD", a, victim,
            v.valid ? (v.dirty ? "dirty" : "clean") : "invalid");
    v = Line{};  // invalid until the fill returns

    const Addr tag = tagOf(a);
    sendRead(a - off, [this, set, victim, tag, access](const uint8_t *data) {
        std::memcpy(lineData(set, victim), data, cf::kL2LineBytes);
        Line &l = lines[lineIndex(set, victim)];
        l.valid = true;
        l.dirty = false;
        l.isSpm = false;
        l.owner = 0;
        l.tag = tag;
        plruTouch(set, victim);
        access(victim);
        finishOp();
    });
}

// ---------------------------------------------------------------------------
// SPM control ops
// ---------------------------------------------------------------------------

void
CacheFlexL2::doSpmConfig()
{
    // Fields are written in the order listed in TRACE_SCHEMA.md 2.2.
    if (cur.backingBase)
        spmBackingPtr = *cur.backingBase;
    if (cur.base)
        spmBase = *cur.base;
    if (cur.bound)
        spmBound = *cur.bound;
    if (cur.ownerId)
        spmCtl = cf::kSpmCtlOwnerId.set(spmCtl, *cur.ownerId);
    if (cur.enable)
        spmCtl = cf::kSpmCtlEnable.set(spmCtl, *cur.enable);
    if (cur.wayMap) {
        spmCtl = cf::kSpmCtlWayMap.set(
            spmCtl, cf::ctlWriteWayMap(wayMap(), *cur.wayMap));
    }
    finishOp();
}

void
CacheFlexL2::doSpmAlloc()
{
    const cf::FaultCheck fc = cf::checkAllocate(wayMap(), cur.wayMask);
    if (!fc.ok()) {
        setFault(static_cast<uint8_t>(fc.subcode), fc.tval());
    } else {
        spmCtl = cf::kSpmCtlWayMap.set(spmCtl, wayMap() | cur.wayMask);
    }
    finishOp();
}

void
CacheFlexL2::doSpmDealloc(bool preserve)
{
    const uint64_t map = wayMap();
    const uint64_t rs1 =
        preserve ? (cur.wayMask | cf::kDeallocPreserve) : cur.wayMask;

    // The driver rejects way_mask bit 8 (the preserve bit) as a trace
    // error; bits above it pass through and fault in checkDeallocate.

    const uint64_t bitmap = cf::deallocBitmap(rs1);
    const uint64_t me = ownerId();

    // backingWritable: every spill target [ptr + logical_off, +64) of a
    // live X slot owned by OWNER_ID in a returned way (pre-dealloc map)
    // lies inside physical memory.
    bool writable = true;
    if (preserve) {
        for (unsigned w = 0; w < cf::kL2Ways && writable; ++w) {
            if (!(((bitmap & map) >> w) & 1))
                continue;
            for (unsigned s = 0; s < cf::kL2Sets; ++s) {
                const Line &l = lines[lineIndex(s, w)];
                if (!l.isSpm || l.owner != me)
                    continue;
                const uint64_t off = cf::waySetToLogical(map, w, s);
                if (off > ~uint64_t{0} - spmBackingPtr ||
                    !inMemory(spmBackingPtr + off, cf::kL2SlotBytes)) {
                    writable = false;
                    break;
                }
            }
        }
    }

    const cf::FaultCheck fc =
        cf::checkDeallocate(map, rs1, spmBackingPtr, writable);
    if (!fc.ok()) {
        setFault(static_cast<uint8_t>(fc.subcode), fc.tval());
        finishOp();
        return;
    }

    for (unsigned w = 0; w < cf::kL2Ways; ++w) {
        if (!((bitmap >> w) & 1))
            continue;
        for (unsigned s = 0; s < cf::kL2Sets; ++s) {
            Line &l = lines[lineIndex(s, w)];
            if (!l.isSpm)
                continue;  // untouched normal lines stay intact
            if (preserve && l.owner == me) {
                const uint64_t off = cf::waySetToLogical(map, w, s);
                const Addr dst = spmBackingPtr + off;
                sendWrite(dst, lineData(s, w));  // write-through to memory
                // Same effect on cached copies as SPM_WB: a resident normal
                // line is updated in place and left clean (its dirty bit
                // also stands for any L1D copy, which the spill
                // invalidates); never allocates.
                const int nw = findNormal(dst);
                if (nw >= 0) {
                    std::memcpy(lineData(setOf(dst), nw), lineData(s, w),
                                cf::kL2LineBytes);
                    lines[lineIndex(setOf(dst), nw)].dirty = false;
                }
                ++stats.dealloc_spills;
            }
            l = Line{};
        }
    }
    spmCtl = cf::kSpmCtlWayMap.set(spmCtl, cf::deallocResultWayMap(map, rs1));
    finishOp();
}

// ---------------------------------------------------------------------------
// SPM data and bridge ops
// ---------------------------------------------------------------------------

void
CacheFlexL2::doSpmLdSt(bool isStore)
{
    const uint64_t off = cur.spmOff;
    const cf::FaultCheck fc = cf::checkLdSt(enabled(), off, _vlenb, spmBase,
                                            spmBound, wayMap());
    if (!fc.ok()) {
        setFault(static_cast<uint8_t>(fc.subcode), fc.tval());
        finishOp();
        return;
    }
    panic_if(isStore && (cur.wdata.size() != _vlenb ||
                         cur.wen.size() != _vlenb),
             "%s: bad SPM_ST data", name());

    for (uint64_t s = cf::firstSlot(off); s <= cf::lastSlot(off, _vlenb); ++s)
        convertSlot(s * cf::kL2SlotBytes);

    if (isStore) {
        for (unsigned i = 0; i < _vlenb; ++i) {
            if (cur.wen[i])
                *slotByte(off + i) = cur.wdata[i];
        }
        ++stats.spm_stores;
    } else {
        curResult.rdata.resize(_vlenb);
        for (unsigned i = 0; i < _vlenb; ++i)
            curResult.rdata[i] = *slotByte(off + i);
        ++stats.spm_loads;
    }
    stats.spm_bytes_transferred += _vlenb;
    finishOp();
}

void
CacheFlexL2::doSpmCp()
{
    const uint64_t off = cur.spmOff;
    const Addr src = cur.addr;
    const cf::FaultCheck fc = cf::checkBridge(enabled(), off, src, spmBase,
                                              spmBound, wayMap());
    if (!fc.ok()) {
        setFault(static_cast<uint8_t>(fc.subcode), fc.tval());
        finishOp();
        return;
    }
    panic_if(!inMemory(src, cf::kBridgeBytes), "%s: SPM_CP src %#x",
             name(), src);

    auto install = [this, off](const uint8_t *data) {
        convertSlot(off);
        std::memcpy(slotByte(off), data, cf::kBridgeBytes);
        ++stats.spm_cp_ops;
        stats.spm_bytes_transferred += cf::kBridgeBytes;
        finishOp();
    };

    const int way = findNormal(src);
    if (way >= 0) {
        // Snoop: the L2 line holds the newest data (its dirty bit already
        // covers any dirty L1D copy, which RTL folds into L2 as dirty);
        // state unchanged.
        std::vector<uint8_t> copy(lineData(setOf(src), way),
                                  lineData(setOf(src), way) +
                                      cf::kBridgeBytes);
        DPRINTF(CacheFlex, "SPM_CP %#x snoop hit way %d\n", src, way);
        install(copy.data());
    } else {
        sendRead(src, install);
    }
}

void
CacheFlexL2::doSpmWb()
{
    const uint64_t off = cur.spmOff;
    const Addr dst = cur.addr;
    const cf::FaultCheck fc = cf::checkBridge(enabled(), off, dst, spmBase,
                                              spmBound, wayMap());
    if (!fc.ok()) {
        setFault(static_cast<uint8_t>(fc.subcode), fc.tval());
        finishOp();
        return;
    }
    panic_if(!inMemory(dst, cf::kBridgeBytes), "%s: SPM_WB dst %#x",
             name(), dst);

    convertSlot(off);
    const uint8_t *slot = slotByte(off);
    sendWrite(dst, slot);  // write-through to memory
    const int way = findNormal(dst);
    if (way >= 0) {
        // Update the matching normal line in place. It now equals memory,
        // so it is clean (the dirty bit also stands for any L1D copy,
        // which spm_wb invalidates).
        std::memcpy(lineData(setOf(dst), way), slot, cf::kBridgeBytes);
        lines[lineIndex(setOf(dst), way)].dirty = false;
    }
    ++stats.spm_wb_ops;
    stats.spm_bytes_transferred += cf::kBridgeBytes;
    finishOp();
}

// ---------------------------------------------------------------------------
// mem_side traffic: FIFO send queue with retry; writes are posted.
// ---------------------------------------------------------------------------

void
CacheFlexL2::sendWrite(Addr a, const uint8_t *data)
{
    panic_if(!inMemory(a, cf::kL2LineBytes) || a % cf::kL2LineBytes != 0,
             "%s: bad write address %#x", name(), a);
    RequestPtr req = std::make_shared<Request>(a, cf::kL2LineBytes,
                                               Request::Flags{}, requestorId);
    PacketPtr pkt = Packet::createWrite(req);
    pkt->allocate();
    pkt->setData(data);
    enqueue(pkt);
}

void
CacheFlexL2::sendRead(Addr a, std::function<void(const uint8_t *)> cont)
{
    panic_if(!inMemory(a, cf::kL2LineBytes) || a % cf::kL2LineBytes != 0,
             "%s: bad read address %#x", name(), a);
    panic_if(readPending, "%s: second blocking read in one op", name());
    readPending = true;
    readCont = std::move(cont);
    RequestPtr req = std::make_shared<Request>(a, cf::kL2LineBytes,
                                               Request::Flags{}, requestorId);
    PacketPtr pkt = Packet::createRead(req);
    pkt->allocate();
    enqueue(pkt);
}

void
CacheFlexL2::enqueue(PacketPtr pkt)
{
    DPRINTF(CacheFlex, "enqueue %s\n", pkt->print());
    sendQueue.push_back(pkt);
    trySend();
}

void
CacheFlexL2::trySend()
{
    while (!portBlocked && !sendQueue.empty()) {
        PacketPtr pkt = sendQueue.front();
        const bool isRead = pkt->isRead();
        const unsigned size = pkt->getSize();
        ++inFlight;
        if (!memPort.sendTimingReq(pkt)) {
            --inFlight;
            portBlocked = true;
            break;
        }
        sendQueue.pop_front();
        if (isRead)
            stats.mem_read_bytes += size;
        else
            stats.mem_write_bytes += size;
    }
}

void
CacheFlexL2::handleRetry()
{
    panic_if(!portBlocked, "%s: unexpected retry", name());
    portBlocked = false;
    trySend();
}

bool
CacheFlexL2::handleResponse(PacketPtr pkt)
{
    panic_if(inFlight == 0, "%s: unexpected response", name());
    --inFlight;
    if (pkt->isRead()) {
        panic_if(!readPending, "%s: unexpected read response", name());
        const uint8_t *d = pkt->getConstPtr<uint8_t>();
        readData.assign(d, d + pkt->getSize());
        schedule(readDoneEvent, clockEdge());
    }
    delete pkt;
    checkDrained();
    return true;
}

void
CacheFlexL2::readDone()
{
    readPending = false;
    auto cont = std::move(readCont);
    readCont = nullptr;
    cont(readData.data());
}

void
CacheFlexL2::notifyDrained(std::function<void()> cb)
{
    panic_if(drainCb != nullptr, "%s: drain already requested", name());
    drainCb = std::move(cb);
    checkDrained();
}

void
CacheFlexL2::checkDrained()
{
    if (!drainCb || !drained())
        return;
    if (curTick() != clockEdge()) {
        // Complete the drain on an L2 clock edge.
        if (!drainEvent.scheduled())
            schedule(drainEvent, clockEdge());
        return;
    }
    if (drainEvent.scheduled())
        deschedule(drainEvent);
    auto cb = std::move(drainCb);
    drainCb = nullptr;
    cb();
}

bool
CacheFlexL2::MemSidePort::recvTimingResp(PacketPtr pkt)
{
    return owner.handleResponse(pkt);
}

void
CacheFlexL2::MemSidePort::recvReqRetry()
{
    owner.handleRetry();
}

// ---------------------------------------------------------------------------
// Counters / stats
// ---------------------------------------------------------------------------

std::vector<std::pair<std::string, uint64_t>>
CacheFlexL2::counters() const
{
    auto v = [](const statistics::Scalar &s) {
        return static_cast<uint64_t>(s.value());
    };
    return {
        {"cache_reads", v(stats.cache_reads)},
        {"cache_writes", v(stats.cache_writes)},
        {"cache_hits", v(stats.cache_hits)},
        {"cache_misses", v(stats.cache_misses)},
        {"cache_dirty_evictions", v(stats.cache_dirty_evictions)},
        {"spm_loads", v(stats.spm_loads)},
        {"spm_stores", v(stats.spm_stores)},
        {"spm_cp_ops", v(stats.spm_cp_ops)},
        {"spm_wb_ops", v(stats.spm_wb_ops)},
        {"conv_clean", v(stats.conv_clean)},
        {"conv_dirty", v(stats.conv_dirty)},
        {"dealloc_spills", v(stats.dealloc_spills)},
    };
}

uint64_t
CacheFlexL2::memReadBytes() const
{
    return static_cast<uint64_t>(stats.mem_read_bytes.value());
}

uint64_t
CacheFlexL2::memWriteBytes() const
{
    return static_cast<uint64_t>(stats.mem_write_bytes.value());
}

uint64_t
CacheFlexL2::spmBytesTransferred() const
{
    return static_cast<uint64_t>(stats.spm_bytes_transferred.value());
}

CacheFlexL2::L2Stats::L2Stats(statistics::Group *parent)
    : statistics::Group(parent),
      ADD_STAT(cache_reads, statistics::units::Count::get(),
               "CACHE_RD ops"),
      ADD_STAT(cache_writes, statistics::units::Count::get(),
               "CACHE_WR ops"),
      ADD_STAT(cache_hits, statistics::units::Count::get(),
               "Normal cache hits (CACHE_RD/CACHE_WR)"),
      ADD_STAT(cache_misses, statistics::units::Count::get(),
               "Normal cache misses (CACHE_RD/CACHE_WR)"),
      ADD_STAT(cache_dirty_evictions, statistics::units::Count::get(),
               "Dirty victims written back on cache misses"),
      ADD_STAT(spm_loads, statistics::units::Count::get(),
               "Retired SPM_LD ops"),
      ADD_STAT(spm_stores, statistics::units::Count::get(),
               "Retired SPM_ST ops"),
      ADD_STAT(spm_cp_ops, statistics::units::Count::get(),
               "Retired SPM_CP ops"),
      ADD_STAT(spm_wb_ops, statistics::units::Count::get(),
               "Retired SPM_WB ops"),
      ADD_STAT(conv_clean, statistics::units::Count::get(),
               "First-touch conversions without writeback"),
      ADD_STAT(conv_dirty, statistics::units::Count::get(),
               "First-touch conversions with dirty writeback"),
      ADD_STAT(dealloc_spills, statistics::units::Count::get(),
               "X slots spilled by SPM_DEALLOC_PRESERVE"),
      ADD_STAT(spm_bytes_transferred, statistics::units::Byte::get(),
               "Bytes moved by SPM_LD/SPM_ST/SPM_CP/SPM_WB"),
      ADD_STAT(mem_read_bytes, statistics::units::Byte::get(),
               "Bytes of read packets sent on mem_side"),
      ADD_STAT(mem_write_bytes, statistics::units::Byte::get(),
               "Bytes of write packets sent on mem_side")
{
}

} // namespace gem5
