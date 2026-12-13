// SPDX-License-Identifier: BSD-3-Clause
// (copyright holder to be filled in by the contributor; see gem5 AGENTS.md)
/*
 * CacheFlex L2/SPM timing model -- see cacheflex_l2.hh for the overview.
 */

#include "mem/cacheflex/cacheflex_l2.hh"

#include <algorithm>
#include <cstring>

#include "base/logging.hh"
#include "base/trace.hh"
#include "debug/CacheFlex.hh"
#include "sim/system.hh"

namespace gem5
{

using namespace cacheflex_params;

static_assert(CacheFlexL2::kWays <= 8, "PLRU tree bits stored in uint8_t");

static int
popcount8(uint64_t x)
{
    return __builtin_popcountll(x & 0xFF);
}

static uint8_t
rangeMask(int lo, int hi)
{
    uint8_t m = 0;
    for (int i = lo; i < hi; i++)
        m |= (1u << i);
    return m;
}

CacheFlexL2::CacheFlexL2(const CacheFlexL2Params &p)
    : ClockedObject(p),
      vlen(p.vlen_bits),
      vlenb(p.vlen_bits / 8),
      memBase(p.mem_base),
      memSize(p.mem_size),
      tagLatency(p.tag_latency),
      hitLatency(p.hit_latency),
      spmLatency(p.spm_latency),
      fillLatency(p.fill_latency),
      ctrlLatency(p.ctrl_latency),
      sweepCyclesPerSet(p.sweep_cycles_per_set),
      beatBytes(p.beat_bytes),
      wbEntries(p.wb_entries),
      bridgeEntries(p.bridge_entries),
      requestorId(p.system->getRequestorId(this)),
      memPort(p.name + ".mem_side", this),
      lines(kSets * kWays),
      plru(kSets, 0),
      slotPending(kSets * kWays, 0),
      execEvent([this] { execute(); }, name() + ".execEvent"),
      sendEvent([this] { trySend(); }, name() + ".sendEvent"),
      completeEvent([this] { finishOp(); }, name() + ".completeEvent"),
      stats(this)
{
    fatal_if(vlen != 256 && vlen != 512 && vlen != 1024,
             "CacheFlexL2: unsupported vlen_bits %d", vlen);
    fatal_if(beatBytes == 0, "CacheFlexL2: beat_bytes must be > 0");
    fatal_if(bridgeEntries == 0, "CacheFlexL2: bridge_entries must be > 0");
    counterMap = {
        {"cache_reads", &stats.cache_reads},
        {"cache_writes", &stats.cache_writes},
        {"cache_hits", &stats.cache_hits},
        {"cache_misses", &stats.cache_misses},
        {"cache_dirty_evictions", &stats.cache_dirty_evictions},
        {"spm_loads", &stats.spm_loads},
        {"spm_stores", &stats.spm_stores},
        {"spm_cp_ops", &stats.spm_cp_ops},
        {"spm_wb_ops", &stats.spm_wb_ops},
        {"conv_clean", &stats.conv_clean},
        {"conv_dirty", &stats.conv_dirty},
        {"dealloc_spills", &stats.dealloc_spills},
        {"spm_bytes_transferred", &stats.spm_bytes_transferred},
        {"mem_read_bytes", &stats.mem_read_bytes},
        {"mem_write_bytes", &stats.mem_write_bytes},
        {"mem_reads", &stats.mem_reads},
        {"mem_writes", &stats.mem_writes},
        {"spm_alloc_ops", &stats.spm_alloc_ops},
        {"spm_dealloc_ops", &stats.spm_dealloc_ops},
        {"spm_faults", &stats.spm_faults},
        {"ops", &stats.ops},
        {"bridge_async_reads", &stats.bridge_async_reads},
        {"hazard_stalls", &stats.hazard_stalls},
        {"war_holds", &stats.war_holds},
    };
    for (int i = 0; i < kNumCounters; i++) {
        fatal_if(!counterMap.count(kCounterNames[i]),
                 "CacheFlexL2: registry counter %s not modelled",
                 kCounterNames[i]);
    }
}

Port &
CacheFlexL2::getPort(const std::string &if_name, PortID idx)
{
    if (if_name == "mem_side")
        return memPort;
    return ClockedObject::getPort(if_name, idx);
}

double
CacheFlexL2::counterValue(const std::string &n) const
{
    auto it = counterMap.find(n);
    panic_if(it == counterMap.end(), "unknown counter %s", n);
    return it->second->value();
}

uint64_t
CacheFlexL2::memReadBytes() const
{
    return (uint64_t)stats.mem_read_bytes.value();
}

uint64_t
CacheFlexL2::memWriteBytes() const
{
    return (uint64_t)stats.mem_write_bytes.value();
}

// ---------------------------------------------------------------- ports

bool
CacheFlexL2::MemSidePort::recvTimingResp(PacketPtr pkt)
{
    return l2->handleResponse(pkt);
}

void
CacheFlexL2::MemSidePort::recvReqRetry()
{
    l2->waitingRetry = false;
    l2->trySend();
}

uint64_t
CacheFlexL2::toMem(uint64_t a) const
{
    fatal_if(a < memBase || a - memBase + kLine > memSize,
             "CacheFlexL2: address %#x outside modelled memory "
             "[%#x, %#x)", a, memBase, memBase + memSize);
    return a - memBase;
}

void
CacheFlexL2::enqueueRead(uint64_t lineAddr, Tick ready,
                         std::function<void(const uint8_t *)> cb,
                         bool bridge)
{
    RequestPtr req = std::make_shared<Request>(toMem(lineAddr), kLine, 0,
                                               requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::ReadReq);
    pkt->allocate();
    auto *st = new ReadState;
    st->onData = std::move(cb);
    st->bridge = bridge;
    pkt->pushSenderState(st);
    if (bridge)
        pendingBridge++;
    else
        readsOutstanding++;
    stats.mem_reads++;
    stats.mem_read_bytes += kLine;
    ready = std::max(ready, lastReadyTick);
    lastReadyTick = ready;
    sendQueue.push_back({pkt, ready});
    DPRINTF(CacheFlex, "enqueue RD %#x ready %d\n", lineAddr, ready);
    trySend();
}

void
CacheFlexL2::enqueueWrite(uint64_t lineAddr, const uint8_t *data, Tick ready)
{
    RequestPtr req = std::make_shared<Request>(toMem(lineAddr), kLine, 0,
                                               requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::WriteReq);
    pkt->allocate();
    pkt->setData(data);
    writesOutstanding++;
    stats.mem_writes++;
    stats.mem_write_bytes += kLine;
    ready = std::max(ready, lastReadyTick);
    lastReadyTick = ready;
    sendQueue.push_back({pkt, ready});
    DPRINTF(CacheFlex, "enqueue WR %#x ready %d\n", lineAddr, ready);
    trySend();
}

void
CacheFlexL2::trySend()
{
    while (!waitingRetry && !sendQueue.empty()) {
        QueuedPkt &q = sendQueue.front();
        if (q.ready > curTick()) {
            if (!sendEvent.scheduled())
                schedule(sendEvent, q.ready);
            else if (sendEvent.when() > q.ready)
                reschedule(sendEvent, q.ready);
            return;
        }
        bool isRead = q.pkt->isRead();
        if (!isRead && inflightReads.count(q.pkt->getAddr())) {
            // Hold the FIFO: an earlier read of this line is in flight.
            stats.war_holds++;
            return;
        }
        Addr a = q.pkt->getAddr();
        if (!memPort.sendTimingReq(q.pkt)) {
            waitingRetry = true;
            return;
        }
        if (isRead)
            inflightReads.insert(a);
        sendQueue.pop_front();
    }
}

bool
CacheFlexL2::handleResponse(PacketPtr pkt)
{
    if (pkt->isRead()) {
        auto *st = dynamic_cast<ReadState *>(pkt->popSenderState());
        panic_if(!st, "CacheFlexL2: read response without state");
        auto it = inflightReads.find(pkt->getAddr());
        panic_if(it == inflightReads.end(), "untracked read response");
        inflightReads.erase(it);
        st->onData(pkt->getConstPtr<uint8_t>());
        if (st->bridge) {
            panic_if(pendingBridge == 0, "bridge count underflow");
            pendingBridge--;
            if (stalledOnHazard && !hazard(pendingReq)) {
                stalledOnHazard = false;
                if (!execEvent.scheduled())
                    schedule(execEvent, clockEdge(Cycles(1)));
            }
        } else {
            panic_if(readsOutstanding == 0, "read count underflow");
            readsOutstanding--;
            if (readsOutstanding == 0)
                minDoneTick = std::max(minDoneTick, clockEdge(fillLatency));
        }
        delete st;
        trySend();   // a write may have been held behind this read
    } else {
        panic_if(writesOutstanding == 0, "write count underflow");
        writesOutstanding--;
    }
    delete pkt;
    tryComplete();
    return true;
}

// ------------------------------------------------------------ op control

void
CacheFlexL2::issue(const OpReq &req, DoneCallback cb)
{
    panic_if(opBusy, "CacheFlexL2: issue while busy");
    opBusy = true;
    doneCb = std::move(cb);
    curResp = OpResp();
    pendingReq = req;
    opExecuted = false;
    if (hazard(pendingReq)) {
        stalledOnHazard = true;
        stats.hazard_stalls++;
        return;
    }
    execute();
}

bool
CacheFlexL2::hazard(const OpReq &r) const
{
    if (pendingBridge == 0)
        return false;
    auto slotBusy = [this](uint64_t lo) {
        int set = (lo % kWayBytes) / kLine;
        int way = wayOfRank(lo / kWayBytes);
        return slotPending[set * kWays + way] != 0;
    };
    switch (r.op) {
      case OP_SPM_DEALLOC_DISCARD:
      case OP_SPM_DEALLOC_PRESERVE:
      case OP_BARRIER:
        return true;   // drain all pending bridge operations
      case OP_SPM_LD:
      case OP_SPM_ST: {
        if (checkSpmRange(r.spmOff, vlenb) != ERR_OK)
            return false;  // will fault without side effects
        uint64_t first = r.spmOff & ~(uint64_t)(kLine - 1);
        uint64_t last = (r.spmOff + vlenb - 1) & ~(uint64_t)(kLine - 1);
        for (uint64_t lo = first; lo <= last; lo += kLine) {
            if (slotBusy(lo))
                return true;
        }
        return false;
      }
      case OP_SPM_CP:
      case OP_SPM_WB: {
        uint64_t bytes = r.bytes ? r.bytes : kBridgeBytes;
        if (bytes != (uint64_t)kBridgeBytes || r.addr % kBridgeBytes ||
            checkSpmRange(r.spmOff, kBridgeBytes) != ERR_OK)
            return false;
        if (r.op == OP_SPM_CP && pendingBridge >= bridgeEntries)
            return true;   // structural: all bridge entries busy
        return slotBusy(r.spmOff);
      }
      default:
        return false;
    }
}

void
CacheFlexL2::tryComplete()
{
    if (!opBusy || !opExecuted || completionScheduled)
        return;
    if (readsOutstanding)
        return;
    unsigned limit = drainRequired ? 0 : wbEntries;
    if (writesOutstanding > limit)
        return;
    Tick t = std::max(minDoneTick, clockEdge(Cycles(0)));
    completionScheduled = true;
    schedule(completeEvent, t);
}

void
CacheFlexL2::finishOp()
{
    completionScheduled = false;
    opBusy = false;
    DoneCallback cb = std::move(doneCb);
    doneCb = nullptr;
    OpResp r = std::move(curResp);
    cb(r);
}

void
CacheFlexL2::execute()
{
    const OpReq &r = pendingReq;
    panic_if(!opBusy || opExecuted, "CacheFlexL2: spurious execute");
    opExecuted = true;
    drainRequired = false;
    minDoneTick = curTick();
    int err = ERR_OK;
    stats.ops++;
    switch (r.op) {
      case OP_CACHE_RD: err = doCacheAccess(r, false); break;
      case OP_CACHE_WR: err = doCacheAccess(r, true); break;
      case OP_SPM_CONFIG: doConfig(r); break;
      case OP_SPM_ALLOC: err = doAlloc(r); break;
      case OP_SPM_DEALLOC_DISCARD: err = doDealloc(r, false); break;
      case OP_SPM_DEALLOC_PRESERVE: err = doDealloc(r, true); break;
      case OP_SPM_LD: err = doSpmLdSt(r, false); break;
      case OP_SPM_ST: err = doSpmLdSt(r, true); break;
      case OP_SPM_CP: err = doSpmCp(r); break;
      case OP_SPM_WB: err = doSpmWb(r); break;
      case OP_BARRIER:
        drainRequired = true;
        minDoneTick = clockEdge(Cycles(1));
        break;
      default:
        panic("CacheFlexL2: op %d not handled by the L2", r.op);
    }
    curResp.err = err;
    if (err != ERR_OK) {
        // Faults are detected by the range/legality check before any side
        // effect; they cost one SPM-path check latency.
        stats.spm_faults++;
        curResp.rdata.clear();
        minDoneTick = std::max(minDoneTick, clockEdge(spmLatency));
    }
    DPRINTF(CacheFlex, "exec op %s err %d\n", kTraceOpNames[r.op], err);
    tryComplete();
}

// ------------------------------------------------------- tag helpers

int
CacheFlexL2::findHit(uint64_t lineAddr)
{
    int set = setOf(lineAddr);
    for (int w = 0; w < kWays; w++) {
        Line &l = line(set, w);
        if (l.valid && !l.isSpm && l.tag == lineAddr)
            return w;
    }
    return -1;
}

void
CacheFlexL2::plruTouch(int set, int way)
{
    uint8_t &b = plru[set];
    int node = 0, lo = 0, hi = kWays;
    while (hi - lo > 1) {
        int mid = (lo + hi) / 2;
        if (way < mid) {
            b |= (1u << node);      // point away: next victim on the right
            node = 2 * node + 1;
            hi = mid;
        } else {
            b &= ~(1u << node);     // next victim on the left
            node = 2 * node + 2;
            lo = mid;
        }
    }
}

int
CacheFlexL2::plruVictim(int set, uint8_t elig)
{
    uint8_t b = plru[set];
    int node = 0, lo = 0, hi = kWays;
    while (hi - lo > 1) {
        int mid = (lo + hi) / 2;
        bool right = (b >> node) & 1;
        if (right && !(elig & rangeMask(mid, hi)))
            right = false;
        else if (!right && !(elig & rangeMask(lo, mid)))
            right = true;
        if (right) {
            node = 2 * node + 2;
            lo = mid;
        } else {
            node = 2 * node + 1;
            hi = mid;
        }
    }
    return lo;
}

int
CacheFlexL2::chooseVictim(int set)
{
    uint8_t elig = (~wayMapReg) & rangeMask(0, kWays);
    panic_if(!elig, "CacheFlexL2: no normal ways left");
    // Placement rule shared with the RTL: lowest-index invalid non-SPM way
    // first; masked Tree-PLRU only when all non-SPM ways are valid.
    for (int w = 0; w < kWays; w++) {
        if ((elig >> w) & 1) {
            if (!line(set, w).valid)
                return w;
        }
    }
    int v = plruVictim(set, elig);
    panic_if(!((elig >> v) & 1), "PLRU picked SPM way");
    return v;
}

int
CacheFlexL2::wayOfRank(int rank) const
{
    int n = 0;
    for (int w = 0; w < kWays; w++) {
        if ((wayMapReg >> w) & 1) {
            if (n == rank)
                return w;
            n++;
        }
    }
    panic("CacheFlexL2: rank %d beyond WAY_MAP %#x", rank, wayMapReg);
}

int
CacheFlexL2::rankOfWay(int way) const
{
    return popcount8(wayMapReg & ((1u << way) - 1));
}

int
CacheFlexL2::checkSpmRange(uint64_t off, uint64_t span) const
{
    if (!enableReg)
        return ERR_DISABLED;
    if (off % span)
        return ERR_ALIGN;
    uint64_t cap = (uint64_t)popcount8(wayMapReg) * kWayBytes;
    if (off < baseReg || span > boundReg || off > boundReg - span || span > cap || off > cap - span)   // overflow-safe
        return ERR_BOUNDS;
    return ERR_OK;
}

void
CacheFlexL2::convertSlot(int set, int way)
{
    Line &l = line(set, way);
    // another owner's X slot is re-converted (re-zeroed, retagged) like in the RTL: SPM slots are thread-private
    if (l.isSpm && l.owner == ownerReg)
        return;
    if (l.valid && l.dirty) {
        enqueueWrite(l.tag, l.data.data(), clockEdge(Cycles(1)));
        stats.conv_dirty++;
    } else {
        stats.conv_clean++;
    }
    l.valid = false;
    l.dirty = false;
    l.isSpm = true;
    l.owner = ownerReg;
    l.tag = 0;
    l.data.fill(0);
}

// ------------------------------------------------------------ operations

int
CacheFlexL2::doCacheAccess(const OpReq &r, bool isWrite)
{
    uint64_t bytes = r.bytes ? r.bytes : 8;
    fatal_if((bytes & (bytes - 1)) || r.addr % bytes,
             "CacheFlexL2: CACHE access %#x size %d not naturally aligned",
             r.addr, bytes);
    fatal_if(isWrite && r.wdata.size() != bytes,
             "CacheFlexL2: CACHE_WR data size mismatch");
    unsigned nlines = bytes > (uint64_t)kLine ? bytes / kLine : 1;
    unsigned len = bytes > (uint64_t)kLine ? kLine : bytes;
    if (!isWrite)
        curResp.rdata.assign(bytes, 0);
    Tick ready = clockEdge(tagLatency);
    minDoneTick = clockEdge(Cycles(hitLatency + nlines - 1));
    uint32_t strb = bytes <= 8 ? r.wstrb : 0xFFFFFFFFu;
    for (unsigned li = 0; li < nlines; li++) {
        uint64_t lineAddr = (r.addr & ~(uint64_t)(kLine - 1)) + li * kLine;
        unsigned off = (r.addr + li * kLine) % kLine;
        unsigned doff = li * kLine;
        int set = setOf(lineAddr);
        if (isWrite)
            stats.cache_writes++;
        else
            stats.cache_reads++;
        auto apply = [this, isWrite, off, len, doff, strb, bytes](Line &l) {
            if (isWrite) {
                for (unsigned j = 0; j < len; j++) {
                    if (bytes > 8 || ((strb >> j) & 1))
                        l.data[off + j] = pendingReq.wdata[doff + j];
                }
                l.dirty = true;
            } else {
                std::memcpy(&curResp.rdata[doff], &l.data[off], len);
            }
        };
        int way = findHit(lineAddr);
        if (way >= 0) {
            stats.cache_hits++;
            plruTouch(set, way);
            apply(line(set, way));
            continue;
        }
        stats.cache_misses++;
        int v = chooseVictim(set);
        Line &vl = line(set, v);
        if (vl.valid && vl.dirty) {
            enqueueWrite(vl.tag, vl.data.data(), ready);
            stats.cache_dirty_evictions++;
        }
        vl.valid = true;
        vl.dirty = false;
        vl.isSpm = false;
        vl.owner = 0;
        vl.tag = lineAddr;
        plruTouch(set, v);
        enqueueRead(lineAddr, ready, [this, set, v, apply](const uint8_t *d) {
            Line &l = line(set, v);
            std::memcpy(l.data.data(), d, kLine);
            apply(l);
        });
    }
    return ERR_OK;
}

int
CacheFlexL2::doSpmLdSt(const OpReq &r, bool isStore)
{
    uint64_t span = vlenb;
    int err = checkSpmRange(r.spmOff, span);
    if (err != ERR_OK)
        return err;
    if (isStore)
        fatal_if(r.wdata.size() != span, "SPM_ST data size mismatch");
    // Lazy first-touch conversion of every touched 64 B slot, before data.
    uint64_t first = r.spmOff & ~(uint64_t)(kLine - 1);
    uint64_t last = (r.spmOff + span - 1) & ~(uint64_t)(kLine - 1);
    for (uint64_t lo = first; lo <= last; lo += kLine) {
        int set = (lo % kWayBytes) / kLine;
        int way = wayOfRank(lo / kWayBytes);
        convertSlot(set, way);
    }
    if (!isStore)
        curResp.rdata.assign(span, 0);
    for (uint64_t i = 0; i < span; i++) {
        uint64_t lo = r.spmOff + i;
        int set = (lo % kWayBytes) / kLine;
        int way = wayOfRank(lo / kWayBytes);
        Line &l = line(set, way);
        if (isStore)
            l.data[lo % kLine] = r.wdata[i];
        else
            curResp.rdata[i] = l.data[lo % kLine];
    }
    if (isStore)
        stats.spm_stores++;
    else
        stats.spm_loads++;
    stats.spm_bytes_transferred += span;
    minDoneTick = clockEdge(Cycles(spmLatency + (span - 1) / beatBytes));
    return ERR_OK;
}

int
CacheFlexL2::doSpmCp(const OpReq &r)
{
    uint64_t bytes = r.bytes ? r.bytes : kBridgeBytes;
    if (bytes != (uint64_t)kBridgeBytes || r.addr % kBridgeBytes)
        return ERR_ALIGN;
    int err = checkSpmRange(r.spmOff, kBridgeBytes);
    if (err != ERR_OK)
        return err;
    toMem(r.addr);  // validates the source address
    int set = (r.spmOff % kWayBytes) / kLine;
    int way = wayOfRank(r.spmOff / kWayBytes);
    int h = findHit(r.addr);
    stats.spm_cp_ops++;
    stats.spm_bytes_transferred += kBridgeBytes;
    minDoneTick = clockEdge(Cycles(hitLatency + (kLine - 1) / beatBytes));
    if (h >= 0) {
        // Newest data lives in a normal (non-converted) line: snoop it.
        std::array<uint8_t, kLineBytes> buf = line(setOf(r.addr), h).data;
        convertSlot(set, way);
        line(set, way).data = buf;
    } else {
        // Non-allocating asynchronous bridge read from memory: the op
        // retires now; the slot is marked pending until the data lands.
        convertSlot(set, way);
        slotPending[set * kWays + way] = 1;
        stats.bridge_async_reads++;
        enqueueRead(r.addr, clockEdge(tagLatency),
                    [this, set, way](const uint8_t *d) {
                        std::memcpy(line(set, way).data.data(), d, kLine);
                        slotPending[set * kWays + way] = 0;
                    }, true);
    }
    return ERR_OK;
}

int
CacheFlexL2::doSpmWb(const OpReq &r)
{
    uint64_t bytes = r.bytes ? r.bytes : kBridgeBytes;
    if (bytes != (uint64_t)kBridgeBytes || r.addr % kBridgeBytes)
        return ERR_ALIGN;
    int err = checkSpmRange(r.spmOff, kBridgeBytes);
    if (err != ERR_OK)
        return err;
    toMem(r.addr);
    int set = (r.spmOff % kWayBytes) / kLine;
    int way = wayOfRank(r.spmOff / kWayBytes);
    convertSlot(set, way);
    std::array<uint8_t, kLineBytes> buf = line(set, way).data;
    stats.spm_wb_ops++;
    stats.spm_bytes_transferred += kBridgeBytes;
    minDoneTick = clockEdge(Cycles(hitLatency + (kLine - 1) / beatBytes));
    int h = findHit(r.addr);
    if (h >= 0) {
        // Update the resident normal line in place (stays coherent).
        Line &l = line(setOf(r.addr), h);
        l.data = buf;
        l.dirty = true;
    } else {
        enqueueWrite(r.addr, buf.data(), clockEdge(tagLatency));
    }
    return ERR_OK;
}

int
CacheFlexL2::doAlloc(const OpReq &r)
{
    uint64_t m = r.wayMask;
    minDoneTick = clockEdge(ctrlLatency);
    if (m == 0 || m >= (1ull << kWays) || (m & wayMapReg) ||
        popcount8(wayMapReg | m) > kMaxSpmWays)
        return ERR_BITMAP;
    wayMapReg |= (uint8_t)m;  // no bulk flush: conversion is lazy
    stats.spm_alloc_ops++;
    return ERR_OK;
}

int
CacheFlexL2::doDealloc(const OpReq &r, bool preserve)
{
    uint64_t m = r.wayMask;
    minDoneTick = clockEdge(ctrlLatency);
    if (m == 0 || m >= (1ull << kWays) || (m & ~(uint64_t)wayMapReg))
        return ERR_BITMAP;
    if (preserve) {
        uint64_t need = (uint64_t)popcount8(wayMapReg) * kWayBytes;
        if (backingReg == 0 || backingReg % kLine || backingReg < memBase ||
            backingReg - memBase + need > memSize)
            return ERR_BACKING;
    }
    Tick base = clockEdge(ctrlLatency);
    int k = 0;
    for (int w = 0; w < kWays; w++) {
        if (!((m >> w) & 1))
            continue;
        int rank = rankOfWay(w);  // rank in the pre-deallocation WAY_MAP
        for (int s = 0; s < kSets; s++) {
            Line &l = line(s, w);
            if (!l.isSpm)
                continue;  // untouched normal lines stay intact
            if (preserve && l.owner == ownerReg) {
                uint64_t dst = backingReg + (uint64_t)rank * kWayBytes +
                               (uint64_t)s * kLine;
                Tick t = base + clockPeriod() *
                    ((uint64_t)(k * kSets + s) * sweepCyclesPerSet);
                int h = findHit(dst);
                if (h >= 0 && line(setOf(dst), h).valid && !line(setOf(dst), h).isSpm) {
                    // backing line is cached in a normal way: update it in place (no stale copy left behind)
                    Line &c = line(setOf(dst), h);
                    c.data = l.data;
                    c.dirty = true;
                } else {
                    enqueueWrite(dst, l.data.data(), t);
                }
                stats.dealloc_spills++;
            }
            l = Line();
        }
        k++;
    }
    wayMapReg &= ~(uint8_t)m;
    stats.spm_dealloc_ops++;
    drainRequired = true;
    minDoneTick = clockEdge(Cycles(ctrlLatency +
                                   (uint64_t)k * kSets * sweepCyclesPerSet));
    return ERR_OK;
}

void
CacheFlexL2::doConfig(const OpReq &r)
{
    if (r.setEnable)
        enableReg = r.enable;
    if (r.setOwner)
        ownerReg = (uint8_t)(r.owner & ((1u << kOwnerBits) - 1));
    if (r.setBase)
        baseReg = r.base;
    if (r.setBound)
        boundReg = r.bound;
    if (r.setBacking)
        backingReg = r.backing;
    minDoneTick = clockEdge(ctrlLatency);
}

// ------------------------------------------------------------------ stats

CacheFlexL2::L2Stats::L2Stats(statistics::Group *parent)
    : statistics::Group(parent),
      ADD_STAT(cache_reads, statistics::units::Count::get(),
               "CACHE_RD line accesses"),
      ADD_STAT(cache_writes, statistics::units::Count::get(),
               "CACHE_WR line accesses"),
      ADD_STAT(cache_hits, statistics::units::Count::get(),
               "normal cache hits"),
      ADD_STAT(cache_misses, statistics::units::Count::get(),
               "normal cache misses (allocate into non-SPM ways)"),
      ADD_STAT(cache_dirty_evictions, statistics::units::Count::get(),
               "dirty victims written back to memory"),
      ADD_STAT(spm_loads, statistics::units::Count::get(),
               "retired SPM_LD"),
      ADD_STAT(spm_stores, statistics::units::Count::get(),
               "retired SPM_ST"),
      ADD_STAT(spm_cp_ops, statistics::units::Count::get(),
               "retired SPM_CP"),
      ADD_STAT(spm_wb_ops, statistics::units::Count::get(),
               "retired SPM_WB"),
      ADD_STAT(conv_clean, statistics::units::Count::get(),
               "first-touch conversions without writeback"),
      ADD_STAT(conv_dirty, statistics::units::Count::get(),
               "first-touch conversions with dirty writeback"),
      ADD_STAT(dealloc_spills, statistics::units::Count::get(),
               "slots spilled by SPM_DEALLOC_PRESERVE"),
      ADD_STAT(spm_bytes_transferred, statistics::units::Byte::get(),
               "bytes moved by SPM_LD/ST/CP/WB"),
      ADD_STAT(mem_read_bytes, statistics::units::Byte::get(),
               "bytes read over mem_side"),
      ADD_STAT(mem_write_bytes, statistics::units::Byte::get(),
               "bytes written over mem_side"),
      ADD_STAT(mem_reads, statistics::units::Count::get(),
               "read packets over mem_side"),
      ADD_STAT(mem_writes, statistics::units::Count::get(),
               "write packets over mem_side"),
      ADD_STAT(spm_alloc_ops, statistics::units::Count::get(),
               "successful SPM_ALLOC"),
      ADD_STAT(spm_dealloc_ops, statistics::units::Count::get(),
               "successful SPM_DEALLOC_*"),
      ADD_STAT(spm_faults, statistics::units::Count::get(),
               "operations that raised a CacheFlex fault"),
      ADD_STAT(ops, statistics::units::Count::get(),
               "operations executed by the L2"),
      ADD_STAT(bridge_async_reads, statistics::units::Count::get(),
               "SPM_CP misses served by asynchronous bridge reads"),
      ADD_STAT(hazard_stalls, statistics::units::Count::get(),
               "ops stalled on a pending SPM_CP (slot hazard / drain)"),
      ADD_STAT(war_holds, statistics::units::Count::get(),
               "write sends held behind an in-flight read of the line"),
      ADD_STAT(cache_miss_rate, statistics::units::Ratio::get(),
               "cache_misses / (cache_hits + cache_misses)")
{
    cache_miss_rate = cache_misses / (cache_hits + cache_misses);
}

} // namespace gem5
