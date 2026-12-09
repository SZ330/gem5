#include "mem/cacheflex/cacheflex_l2.hh"

#include <bit>
#include <cstring>

#include "base/logging.hh"
#include "base/trace.hh"
#include "debug/CacheFlex.hh"
#include "mem/packet.hh"
#include "mem/request.hh"
#include "sim/system.hh"

namespace gem5
{

CacheFlexL2::CacheFlexL2(const CacheFlexL2Params &p)
    : ClockedObject(p),
      vlen(p.vlen_bits),
      tagLat(p.tag_latency), dataLat(p.data_latency), spmLat(p.spm_latency), convLat(p.conv_latency),
      memBase(p.mem_base), memSize(p.mem_size),
      requestorId(p.system->getRequestorId(this)),
      memPort(name() + ".mem_side", this),
      blocks(Sets * Ways), plru(Sets, 0),
      stats(this)
{
    fatal_if(vlen != 256 && vlen != 512 && vlen != 1024, "CacheFlexL2: vlen_bits must be 256/512/1024");
}

Port &
CacheFlexL2::getPort(const std::string &if_name, PortID idx)
{
    if (if_name == "mem_side")
        return memPort;
    return ClockedObject::getPort(if_name, idx);
}

// ------------------------------------------------------------------ replacement (masked tree-PLRU)
void
CacheFlexL2::touchPlru(unsigned set, unsigned way)
{
    // node bits point to the half that should be evicted next; point them away from 'way'
    unsigned node = 0;
    for (unsigned level = 0; level < 3; level++) {
        unsigned dir = (way >> (2 - level)) & 1;
        if (dir) plru[set] &= ~(1u << node); else plru[set] |= (1u << node);
        node = 2 * node + 1 + dir;
    }
}

unsigned
CacheFlexL2::victim(unsigned set)
{
    const uint8_t allowed = static_cast<uint8_t>(~wayMap);
    panic_if(!allowed, "CacheFlexL2: no normal cache way left");
    for (unsigned w = 0; w < Ways; w++)               // free normal way first
        if ((allowed >> w) & 1 && !blk(set, w).valid && !blk(set, w).spm)
            return w;
    unsigned node = 0, lo = 0, width = Ways;
    while (width > 1) {
        width /= 2;
        unsigned want = (plru[set] >> node) & 1;
        auto anyAllowed = [&](unsigned first) {
            for (unsigned w = first; w < first + width; w++) if ((allowed >> w) & 1) return true;
            return false;
        };
        unsigned dir = anyAllowed(lo + want * width) ? want : 1 - want;
        lo += dir * width;
        node = 2 * node + 1 + dir;
    }
    return lo;
}

int
CacheFlexL2::lookup(Addr line) const
{
    unsigned s = setOf(line);
    for (unsigned w = 0; w < Ways; w++) {
        const Block &b = blocks[s * Ways + w];
        if (b.valid && !b.spm && b.tag == line) return w;
    }
    return -1;
}

// ------------------------------------------------------------------ SPM helpers
bool
CacheFlexL2::spmSlot(uint64_t off, unsigned &set, unsigned &way) const
{
    unsigned rank = off / WayBytes;
    for (unsigned w = 0, r = 0; w < Ways; w++) {
        if (!((wayMap >> w) & 1)) continue;
        if (r++ == rank) { way = w; set = (off % WayBytes) / Line; return true; }
    }
    return false;
}

void
CacheFlexL2::convert(unsigned set, unsigned way)
{
    Block &b = blk(set, way);
    if (b.spm && b.owner == owner) return;
    if (!b.spm && b.valid && b.dirty) {
        memWrite(b.tag, b.data.data());          // coherent write-back of the resident dirty line
        stats.conv_dirty++;
    } else {
        stats.conv_clean++;                       // clean, invalid or another owner's slot
    }
    b.valid = b.dirty = false;
    b.spm = true;
    b.owner = owner;
    b.data.fill(0);
    opCycles += convLat;
}

void
CacheFlexL2::spillOrUpdate(Addr line, const uint8_t *data)
{
    int w = lookup(line);
    if (w >= 0) {                                 // keep a resident normal copy coherent (now clean)
        Block &b = blk(setOf(line), w);
        std::memcpy(b.data.data(), data, Line);
        b.dirty = false;
    }
    memWrite(line, data);
}

int
CacheFlexL2::checkData(uint64_t off, unsigned span) const
{
    if (!enabled) return CF_ERR_NOT_ENABLED;
    if (off % span) return CF_ERR_MISALIGNED;
    uint64_t cap = uint64_t(std::popcount(wayMap)) * WayBytes;
    if (off < spmBase || off + span > spmBound || off + span > cap) return CF_ERR_OUT_OF_BOUNDS;
    return CF_OK;
}

// ------------------------------------------------------------------ op flow
void
CacheFlexL2::submit(const CfOp &op, Done done)
{
    panic_if(opBusy, "CacheFlexL2: op submitted while busy");
    opBusy = true;
    cur = op;
    curRes = CfResult();
    curDone = std::move(done);
    opCycles = Cycles(0);
    // direct spm_ld / spm_st bypass the tag/directory lookup (1 issue cycle); everything else pays it
    const bool direct = op.kind == CfOpKind::SpmLd || op.kind == CfOpKind::SpmSt;
    schedule(new EventFunctionWrapper([this] { execute(); }, name() + ".exec", true),
             clockEdge(direct ? Cycles(1) : tagLat));
}

void
CacheFlexL2::finish()
{
    if (curRes.err != CF_OK) stats.faults++;
    schedule(new EventFunctionWrapper([this] {
        opBusy = false;
        Done d = std::move(curDone);
        d(curRes);
    }, name() + ".done", true), clockEdge(opCycles));
}

void
CacheFlexL2::execute()
{
    switch (cur.kind) {
      case CfOpKind::SpmConfig:
        if (cur.setBase) spmBase = cur.base;
        if (cur.setBound) spmBound = cur.bound;
        if (cur.setBacking) backing = cur.backing;
        if (cur.setOwner) owner = static_cast<uint8_t>(cur.owner);
        if (cur.setEnable) enabled = cur.enable;
        finish();
        return;
      case CfOpKind::SpmAlloc: {
        uint64_t m = cur.wayMask;
        if (m == 0 || m >= (1u << Ways) || (m & wayMap) ||
            std::popcount(uint64_t(wayMap) | m) > int(cf_params::L2_MAX_SPM_WAYS)) {
            curRes.err = CF_ERR_ILLEGAL_BITMAP;   // zero state change
        } else {
            wayMap |= static_cast<uint8_t>(m);    // no bulk flush: conversion is lazy
        }
        finish();
        return;
      }
      case CfOpKind::SpmDeallocDiscard:
        doDealloc(false);
        return;
      case CfOpKind::SpmDeallocPreserve:
        doDealloc(true);
        return;
      case CfOpKind::CacheRd:
      case CfOpKind::CacheWr:
        doCache();
        return;
      default:
        doSpmData();
        return;
    }
}

void
CacheFlexL2::doDealloc(bool preserve)
{
    uint64_t m = cur.wayMask;
    if (m == 0 || m >= (1u << Ways) || (m & ~uint64_t(wayMap))) {
        curRes.err = CF_ERR_ILLEGAL_BITMAP;
        finish();
        return;
    }
    uint64_t cap = uint64_t(std::popcount(wayMap)) * WayBytes;
    if (preserve && (backing == 0 || backing % Line || backing < memBase ||
                     backing + cap > memBase + memSize)) {
        curRes.err = CF_ERR_BACKING_INVALID;      // checked before any side effect
        finish();
        return;
    }
    uint64_t spilled = 0;
    for (unsigned w = 0; w < Ways; w++) {
        if (!((m >> w) & 1)) continue;
        unsigned rank = std::popcount(unsigned(wayMap) & ((1u << w) - 1));
        for (unsigned s = 0; s < Sets; s++) {
            Block &b = blk(s, w);
            if (!b.spm) continue;                 // un-converted normal lines survive
            if (preserve && b.owner == owner) {
                spillOrUpdate(backing + rank * WayBytes + uint64_t(s) * Line, b.data.data());
                stats.dealloc_spills++;
                spilled++;
            }
            b.spm = b.valid = b.dirty = false;
            b.data.fill(0);
        }
    }
    wayMap &= static_cast<uint8_t>(~m);
    opCycles += Cycles(uint64_t(Sets) * std::popcount(m));    // 1 cycle / set / returned way
    curRes.rdata.resize(8);
    std::memcpy(curRes.rdata.data(), &spilled, 8);
    finish();
}

void
CacheFlexL2::doCache()
{
    const bool wr = cur.kind == CfOpKind::CacheWr;
    const Addr line = cur.addr & ~Addr(Line - 1);
    const unsigned off = cur.addr - line;
    fatal_if(off + cur.bytes > Line, "CacheFlexL2: access crosses a line: %#x+%u", cur.addr, cur.bytes);
    (wr ? stats.cache_writes : stats.cache_reads)++;

    auto access = [this, wr, off](unsigned set, unsigned way) {
        Block &b = blk(set, way);
        if (wr) {
            for (unsigned i = 0; i < cur.bytes; i++) b.data[off + i] = cur.wdata[i % cur.wdata.size()];
            b.dirty = true;
        } else {
            curRes.rdata.assign(b.data.begin() + off, b.data.begin() + off + cur.bytes);
        }
        touchPlru(set, way);
        opCycles += dataLat;
        finish();
    };

    unsigned set = setOf(line);
    int w = lookup(line);
    if (w >= 0) {
        stats.cache_hits++;
        access(set, w);
        return;
    }
    stats.cache_misses++;
    unsigned v = victim(set);
    Block &b = blk(set, v);
    if (b.valid && b.dirty) {
        memWrite(b.tag, b.data.data());
        stats.cache_dirty_evictions++;
    }
    b.valid = false;
    if (wr && off == 0 && cur.bytes == Line) {   // full-line write: no fill needed
        b.valid = true; b.dirty = false; b.spm = false; b.tag = line;
        access(set, v);
        return;
    }
    memRead(line, [this, set, v, line, access](const uint8_t *d) {
        Block &nb = blk(set, v);
        nb.valid = true; nb.dirty = false; nb.spm = false; nb.tag = line;
        std::memcpy(nb.data.data(), d, Line);
        access(set, v);
    });
}

void
CacheFlexL2::doSpmData()
{
    const bool bridge = cur.kind == CfOpKind::SpmCp || cur.kind == CfOpKind::SpmWb;
    const unsigned span = bridge ? Line : vlen / 8;
    int err;
    if (bridge) {
        err = !enabled ? CF_ERR_NOT_ENABLED
            : (cur.spmOff % Line || cur.addr % Line || cur.bytes != Line) ? CF_ERR_MISALIGNED
            : checkData(cur.spmOff, Line);
    } else {
        err = checkData(cur.spmOff, span);
    }
    if (err != CF_OK) {                           // full-span check before any side effect
        curRes.err = err;
        finish();
        return;
    }
    // lazy first-touch conversion of every 64 B slot the access touches
    const uint64_t first = cur.spmOff & ~uint64_t(Line - 1);
    const unsigned nslots = (span + Line - 1) / Line;
    for (unsigned k = 0; k < nslots; k++) {
        unsigned s, w;
        spmSlot(first + k * Line, s, w);
        convert(s, w);
    }
    opCycles += spmLat + Cycles(nslots - 1);

    auto slotPtr = [this](uint64_t off) {
        unsigned s, w;
        spmSlot(off & ~uint64_t(Line - 1), s, w);
        return blk(s, w).data.data() + (off % Line);
    };

    switch (cur.kind) {
      case CfOpKind::SpmLd:
        curRes.rdata.resize(span);
        for (unsigned i = 0; i < span; i += std::min<unsigned>(span, Line))
            std::memcpy(curRes.rdata.data() + i, slotPtr(cur.spmOff + i), std::min<unsigned>(span, Line));
        stats.spm_loads++;
        stats.spm_bytes_transferred += span;
        finish();
        return;
      case CfOpKind::SpmSt: {
        std::vector<uint8_t> v(span);
        for (unsigned i = 0; i < span; i++) v[i] = cur.wdata.empty() ? 0 : cur.wdata[i % cur.wdata.size()];
        for (unsigned i = 0; i < span; i += std::min<unsigned>(span, Line))
            std::memcpy(slotPtr(cur.spmOff + i), v.data() + i, std::min<unsigned>(span, Line));
        stats.spm_stores++;
        stats.spm_bytes_transferred += span;
        finish();
        return;
      }
      case CfOpKind::SpmWb:
        spillOrUpdate(cur.addr, slotPtr(cur.spmOff));
        stats.spm_wb_ops++;
        stats.spm_bytes_transferred += Line;
        finish();
        return;
      case CfOpKind::SpmCp: {
        auto install = [this, slotPtr](const uint8_t *d) {
            std::memcpy(slotPtr(cur.spmOff), d, Line);
            stats.spm_cp_ops++;
            stats.spm_bytes_transferred += Line;
            finish();
        };
        int w = lookup(cur.addr);                 // newest data: resident normal line (non-allocating)
        if (w >= 0) {
            opCycles += dataLat;
            install(blk(setOf(cur.addr), w).data.data());
        } else {
            memRead(cur.addr, install);
        }
        return;
      }
      default:
        panic("CacheFlexL2: bad op");
    }
}

// ------------------------------------------------------------------ memory port
void
CacheFlexL2::memRead(Addr line, std::function<void(const uint8_t *)> cont)
{
    fatal_if(line < memBase || line + Line > memBase + memSize, "CacheFlexL2: address %#x outside DRAM", line);
    panic_if(readPkt, "CacheFlexL2: second outstanding read");
    RequestPtr req = std::make_shared<Request>(line - memBase, Line, 0, requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::ReadReq);
    pkt->allocate();
    readPkt = pkt;
    readCont = std::move(cont);
    stats.mem_read_bytes += Line;
    sendQueue.push_back(pkt);
    trySend();
}

void
CacheFlexL2::memWrite(Addr line, const uint8_t *data)
{
    fatal_if(line < memBase || line + Line > memBase + memSize, "CacheFlexL2: address %#x outside DRAM", line);
    RequestPtr req = std::make_shared<Request>(line - memBase, Line, 0, requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::WriteReq);
    pkt->allocate();
    std::memcpy(pkt->getPtr<uint8_t>(), data, Line);
    outstandingWrites++;
    stats.mem_write_bytes += Line;
    sendQueue.push_back(pkt);
    trySend();
}

void
CacheFlexL2::trySend()
{
    while (!sendQueue.empty()) {
        if (!memPort.sendTimingReq(sendQueue.front())) return;    // wait for recvReqRetry
        sendQueue.pop_front();
    }
}

bool
CacheFlexL2::recvResp(PacketPtr pkt)
{
    if (pkt == readPkt) {
        uint8_t buf[Line];
        std::memcpy(buf, pkt->getConstPtr<uint8_t>(), Line);
        delete pkt;
        readPkt = nullptr;
        auto cont = std::move(readCont);
        cont(buf);
    } else {
        delete pkt;
        panic_if(!outstandingWrites, "CacheFlexL2: unexpected response");
        outstandingWrites--;
        checkDrained();
    }
    return true;
}

void
CacheFlexL2::notifyWhenDrained(std::function<void()> cb)
{
    drainWaiters.push_back(std::move(cb));
    checkDrained();
}

void
CacheFlexL2::checkDrained()
{
    if (!drained() || drainWaiters.empty()) return;
    auto w = std::move(drainWaiters);
    drainWaiters.clear();
    for (auto &f : w) f();
}

std::vector<std::pair<std::string, uint64_t>>
CacheFlexL2::counters() const
{
    auto v = [](const statistics::Scalar &s) { return uint64_t(s.value()); };
    return {
        {"cache_reads", v(stats.cache_reads)}, {"cache_writes", v(stats.cache_writes)},
        {"cache_hits", v(stats.cache_hits)}, {"cache_misses", v(stats.cache_misses)},
        {"cache_dirty_evictions", v(stats.cache_dirty_evictions)},
        {"spm_loads", v(stats.spm_loads)}, {"spm_stores", v(stats.spm_stores)},
        {"spm_cp_ops", v(stats.spm_cp_ops)}, {"spm_wb_ops", v(stats.spm_wb_ops)},
        {"conv_clean", v(stats.conv_clean)}, {"conv_dirty", v(stats.conv_dirty)},
        {"dealloc_spills", v(stats.dealloc_spills)},
    };
}

CacheFlexL2::CfStats::CfStats(statistics::Group *parent)
    : statistics::Group(parent),
      ADD_STAT(cache_reads, statistics::units::Count::get(), "CACHE_RD operations"),
      ADD_STAT(cache_writes, statistics::units::Count::get(), "CACHE_WR operations"),
      ADD_STAT(cache_hits, statistics::units::Count::get(), "normal-cache hits"),
      ADD_STAT(cache_misses, statistics::units::Count::get(), "normal-cache misses"),
      ADD_STAT(cache_dirty_evictions, statistics::units::Count::get(), "dirty victims written back"),
      ADD_STAT(spm_loads, statistics::units::Count::get(), "retired SPM_LD"),
      ADD_STAT(spm_stores, statistics::units::Count::get(), "retired SPM_ST"),
      ADD_STAT(spm_cp_ops, statistics::units::Count::get(), "retired SPM_CP"),
      ADD_STAT(spm_wb_ops, statistics::units::Count::get(), "retired SPM_WB"),
      ADD_STAT(conv_clean, statistics::units::Count::get(), "first-touch conversions without write-back"),
      ADD_STAT(conv_dirty, statistics::units::Count::get(), "first-touch conversions with dirty write-back"),
      ADD_STAT(dealloc_spills, statistics::units::Count::get(), "slots spilled by SPM_DEALLOC_PRESERVE"),
      ADD_STAT(spm_bytes_transferred, statistics::units::Byte::get(), "bytes moved by SPM ops"),
      ADD_STAT(mem_read_bytes, statistics::units::Byte::get(), "bytes read over mem_side"),
      ADD_STAT(mem_write_bytes, statistics::units::Byte::get(), "bytes written over mem_side"),
      ADD_STAT(faults, statistics::units::Count::get(), "ops rejected with a CacheFlex error")
{
}

} // namespace gem5
