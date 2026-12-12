// SPDX-License-Identifier: BSD-3-Clause
/*
 * CacheFlexL2 implementation. See cacheflex_l2.hh for the timing model and
 * specs/ISA_ABI_SPEC.md §2 for the architectural rules implemented here.
 */

#include "mem/cacheflex/cacheflex_l2.hh"

#include <bit>
#include <cstring>

#include "base/logging.hh"
#include "base/trace.hh"
#include "cf_params.h"  // generated from contracts/interface_registry.json
#include "debug/CacheFlex.hh"
#include "sim/system.hh"

namespace gem5
{

namespace cf = ::cacheflex;
using namespace cacheflex_model;

namespace
{

constexpr unsigned kWays = cf::kL2Ways;
constexpr unsigned kSets = cf::kL2Sets;
constexpr unsigned kLine = cf::kL2LineBytes;
constexpr uint64_t kWayBytes = cf::kL2WayBytes;
constexpr size_t kMaxMshrTargets = 16;
static_assert(kWays * kSets * kLine == cf::kL2SizeBytes,
              "registry L2 geometry is inconsistent");
static_assert(kWayBytes == kSets * kLine, "way size must be sets * line");
static_assert(std::has_single_bit(kWays), "tree-PLRU needs 2^n ways");
static_assert(cf::kBridgeBytes == kLine && cf::kSpmSlotBytes == kLine,
              "model assumes 64 B bridge / slot granularity");

const cf::Profile &
profileOrFatal(unsigned vlen)
{
    const cf::Profile *p = cf::profileForVlen(vlen);
    fatal_if(!p, "CacheFlexL2: vlen_bits=%u is not a registry profile", vlen);
    return *p;
}

std::string
faultName(cf::SpmFault f)
{
    return std::string(cf::spmFaultName(f));
}

} // anonymous namespace

const char *
cacheflex_model::opTypeName(OpType t)
{
    switch (t) {
      case OpType::CacheRd: return "CACHE_RD";
      case OpType::CacheWr: return "CACHE_WR";
      case OpType::SpmConfig: return "SPM_CONFIG";
      case OpType::SpmAlloc: return "SPM_ALLOC";
      case OpType::SpmDeallocPreserve: return "SPM_DEALLOC_PRESERVE";
      case OpType::SpmDeallocDiscard: return "SPM_DEALLOC_DISCARD";
      case OpType::SpmLd: return "SPM_LD";
      case OpType::SpmSt: return "SPM_ST";
      case OpType::SpmCp: return "SPM_CP";
      case OpType::SpmWb: return "SPM_WB";
      case OpType::MemPreload: return "MEM_PRELOAD";
      case OpType::Fence: return "FENCE";
    }
    return "?";
}

CacheFlexL2::CacheFlexL2(const Params &p)
    : ClockedObject(p),
      vlen(p.vlen_bits),
      vlenb(profileOrFatal(p.vlen_bits).vlenb),
      spanBytes(profileOrFatal(p.vlen_bits).spanBytes),
      slotsPerAccess(profileOrFatal(p.vlen_bits).slotsPerAccess),
      hitLatency(p.hit_latency),
      spmLatency(p.spm_latency),
      tagLatency(p.tag_latency),
      fillLatency(p.fill_latency),
      serializeLatency(p.serialize_latency),
      numMshrs(p.mshrs),
      writeBufferEntries(p.write_buffers),
      issueCycles(p.issue_cycles),
      memBase(p.mem_base),
      memSize(p.mem_size),
      requestorId(p.system->getRequestorId(this)),
      memPort(name() + ".mem_side", this),
      lines(kSets * kWays),
      dataArr(size_t(kSets) * kWays * kLine, 0),
      plru(size_t(kSets) * (kWays - 1), 0),
      stats(this)
{
    fatal_if(numMshrs == 0 || writeBufferEntries == 0 || issueCycles == 0,
             "CacheFlexL2: mshrs, write_buffers and issue_cycles must be > 0");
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
    fatal_if(!memPort.isConnected(), "%s: mem_side is not connected",
             name());
}

// ---------------------------------------------------------------- helpers

CacheFlexL2::Line &
CacheFlexL2::line(unsigned set, unsigned way)
{
    return lines[size_t(set) * kWays + way];
}

const CacheFlexL2::Line &
CacheFlexL2::line(unsigned set, unsigned way) const
{
    return lines[size_t(set) * kWays + way];
}

uint8_t *
CacheFlexL2::lineData(unsigned set, unsigned way)
{
    return &dataArr[(size_t(set) * kWays + way) * kLine];
}

unsigned
CacheFlexL2::wayMap() const
{
    return unsigned(cf::spm_ctl::WAY_MAP.get(spmCtl));
}

unsigned
CacheFlexL2::ownerId() const
{
    return unsigned(cf::spm_ctl::OWNER_ID.get(spmCtl));
}

bool
CacheFlexL2::enabled() const
{
    return cf::spm_ctl::ENABLE.get(spmCtl) != 0;
}

unsigned
CacheFlexL2::setOf(Addr a)
{
    return unsigned((a / kLine) % kSets);
}

Addr
CacheFlexL2::tagOf(Addr a)
{
    return (a / kLine) / kSets;
}

Addr
CacheFlexL2::lineAddrOf(unsigned set, Addr tag)
{
    return (tag * kSets + set) * kLine;
}

int
CacheFlexL2::lookup(Addr a) const
{
    const unsigned s = setOf(a);
    const Addr t = tagOf(a);
    for (unsigned w = 0; w < kWays; ++w) {
        const Line &l = line(s, w);
        if (l.valid && !l.isSpm && l.tag == t)
            return int(w);
    }
    return -1;
}

void
CacheFlexL2::touchPlru(unsigned set, unsigned way)
{
    uint8_t *bits = &plru[size_t(set) * (kWays - 1)];
    unsigned n = 0, lo = 0, size = kWays;
    while (size > 1) {
        const unsigned half = size / 2;
        if (way < lo + half) {
            bits[n] = 1;           // victim side points right (away)
            n = 2 * n + 1;
        } else {
            bits[n] = 0;           // victim side points left (away)
            n = 2 * n + 2;
            lo += half;
        }
        size = half;
    }
}

int
CacheFlexL2::chooseVictim(unsigned set) const
{
    const unsigned wm = wayMap();
    unsigned allowed = 0;
    for (unsigned w = 0; w < kWays; ++w) {
        // Strictly non-SPM ways (WAY_MAP[w] == 0) that are not mid-fill.
        if (!((wm >> w) & 1) && !line(set, w).pending)
            allowed |= 1u << w;
    }
    if (!allowed)
        return -1;
    for (unsigned w = 0; w < kWays; ++w)
        if (((allowed >> w) & 1) && !line(set, w).valid)
            return int(w);

    // Masked tree-PLRU walk: follow the PLRU bit unless that subtree has
    // no allowed way.
    const uint8_t *bits = &plru[size_t(set) * (kWays - 1)];
    unsigned n = 0, lo = 0, size = kWays;
    while (size > 1) {
        const unsigned half = size / 2;
        const unsigned leftMask = ((1u << half) - 1) << lo;
        const unsigned rightMask = ((1u << half) - 1) << (lo + half);
        bool right = bits[n] != 0;
        if (right && !(allowed & rightMask))
            right = false;
        else if (!right && !(allowed & leftMask))
            right = true;
        if (right) {
            n = 2 * n + 2;
            lo += half;
        } else {
            n = 2 * n + 1;
        }
        size = half;
    }
    return int(lo);
}

bool
CacheFlexL2::slotLocation(uint64_t slotOff, unsigned &set,
                          unsigned &way) const
{
    // logical_off = rank * way_bytes + set * 64, rank = ascending physical
    // way order among the ways set in WAY_MAP.
    const uint64_t rank = slotOff / kWayBytes;
    set = unsigned((slotOff % kWayBytes) / kLine);
    const unsigned wm = wayMap();
    uint64_t r = 0;
    for (unsigned w = 0; w < kWays; ++w) {
        if ((wm >> w) & 1) {
            if (r == rank) {
                way = w;
                return true;
            }
            ++r;
        }
    }
    return false;
}

bool
CacheFlexL2::readInFlight(Addr lineAddr) const
{
    auto it = readsInFlight.find(lineAddr);
    return it != readsInFlight.end() && it->second > 0;
}

void
CacheFlexL2::setFault(const std::string &fault)
{
    auto f = cf::spmFaultFromName(fault);
    panic_if(!f, "unknown spm_fault subcode %s", fault);
    spmCtl |= 1ULL << cf::spmFaultFlagBit(*f);
    ++stats.spm_faults;
    DPRINTF(CacheFlex, "spm_fault %s\n", fault);
}

std::string
CacheFlexL2::checkSpmAccess(uint64_t off, unsigned span, Addr regAddr,
                            bool bridge) const
{
    // Frozen order (ISA_ABI_SPEC §2): ENABLE, alignment, bounds.
    if (!enabled())
        return faultName(cf::SpmFault::NOT_ENABLED);
    if (off % span != 0 || (bridge && regAddr % cf::kBridgeAlignBytes != 0))
        return faultName(cf::SpmFault::MISALIGNED);
    const unsigned __int128 end = (unsigned __int128)off + span;
    const unsigned __int128 cap =
        (unsigned __int128)std::popcount(wayMap()) * kWayBytes;
    if (off < spmBase || end > spmBound || end > cap)
        return faultName(cf::SpmFault::OUT_OF_BOUNDS);
    return "";
}

bool
CacheFlexL2::slotNeedsDirtyWb(unsigned set, unsigned way) const
{
    const Line &l = line(set, way);
    const bool ownX = l.isSpm && l.owner == ownerId();
    return !ownX && l.valid && !l.isSpm && l.dirty;
}

void
CacheFlexL2::convertSlot(unsigned set, unsigned way)
{
    Line &l = line(set, way);
    if (l.isSpm && l.owner == ownerId())
        return;  // already X for this owner: no conversion
    panic_if(l.pending, "converting a slot with a pending fill");
    if (l.valid && !l.isSpm && l.dirty) {
        postWrite(lineAddrOf(set, l.tag), lineData(set, way), kLine,
                  curTick());
        ++stats.conv_dirty;
    } else {
        // clean / invalid line, or another owner's X slot
        ++stats.conv_clean;
    }
    l.valid = true;
    l.dirty = false;
    l.isSpm = true;
    l.pending = false;
    l.owner = uint16_t(ownerId());
    l.tag = 0;
    std::memset(lineData(set, way), 0, kLine);
}

void
CacheFlexL2::occupy(Tick t, unsigned cycles)
{
    (void)t;
    pipeFreeTick = clockEdge(Cycles(uint64_t(cycles) * issueCycles));
}

void
CacheFlexL2::complete(CfResult &&res, Tick when)
{
    auto *ev = new EventFunctionWrapper(
        [this, r = std::move(res)]() mutable {
            client->cfOpComplete(std::move(r));
        },
        name() + ".complete", true);
    schedule(ev, std::max(when, curTick()));
}

void
CacheFlexL2::notifyClient()
{
    if (clientWaiting && client) {
        clientWaiting = false;
        client->cfRetry();
    }
}

// ------------------------------------------------------------ memory port

PacketPtr
CacheFlexL2::sendRead(Addr lineAddr, MissCtx &&ctx, Tick when)
{
    RequestPtr req = std::make_shared<Request>(lineAddr, kLine, 0,
                                               requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::ReadReq);
    pkt->allocate();
    misses.emplace(pkt, std::move(ctx));
    ++outReads;
    ++readsInFlight[lineAddr];
    stats.mem_read_bytes += kLine;
    auto *ev = new EventFunctionWrapper(
        [this, pkt]() { sendQueue.push_back(pkt); trySend(); },
        name() + ".sendRead", true);
    schedule(ev, std::max(when + cyclesToTicks(tagLatency), curTick()));
    return pkt;
}

void
CacheFlexL2::postWrite(Addr addr, const uint8_t *data, unsigned size,
                       Tick when)
{
    fatal_if(addr < memBase || addr + size > memBase + memSize,
             "%s: write to %#x outside backing memory", name(), addr);
    RequestPtr req = std::make_shared<Request>(addr, size, 0, requestorId);
    PacketPtr pkt = new Packet(req, MemCmd::WriteReq);
    pkt->allocate();
    pkt->setData(data);
    ++outWrites;
    stats.mem_write_bytes += size;
    auto *ev = new EventFunctionWrapper(
        [this, pkt]() { sendQueue.push_back(pkt); trySend(); },
        name() + ".postWrite", true);
    schedule(ev, std::max(when + cyclesToTicks(tagLatency), curTick()));
}

void
CacheFlexL2::trySend()
{
    while (!waitingPortRetry && !sendQueue.empty()) {
        PacketPtr pkt = sendQueue.front();
        if (!memPort.sendTimingReq(pkt)) {
            waitingPortRetry = true;
            return;
        }
        sendQueue.pop_front();
    }
}

void
CacheFlexL2::MemSidePort::recvReqRetry()
{
    owner->waitingPortRetry = false;
    owner->trySend();
}

bool
CacheFlexL2::MemSidePort::recvTimingResp(PacketPtr pkt)
{
    owner->handleResponse(pkt);
    return true;
}

void
CacheFlexL2::handleResponse(PacketPtr pkt)
{
    if (pkt->isWrite()) {
        panic_if(outWrites == 0, "unexpected write response");
        --outWrites;
        delete pkt;
        finishDeallocIfDrained();
        notifyClient();
        return;
    }

    auto it = misses.find(pkt);
    panic_if(it == misses.end(), "response for unknown read");
    MissCtx ctx = std::move(it->second);
    misses.erase(it);
    --outReads;
    if (--readsInFlight[ctx.lineAddr] == 0)
        readsInFlight.erase(ctx.lineAddr);

    const uint8_t *mem = pkt->getConstPtr<uint8_t>();
    Line &l = line(ctx.set, ctx.way);
    uint8_t *d = lineData(ctx.set, ctx.way);
    CfResult res;
    res.seq = ctx.op.seq;

    if (ctx.kind == MissKind::CacheFill) {
        std::memcpy(d, mem, kLine);
        l.pending = false;
        fillOf.erase(size_t(ctx.set) * kWays + ctx.way);
        // Primary access, then the merged targets in issue order.
        auto apply = [&](const CfOp &op, CfResult &r) {
            const unsigned off = unsigned(op.addr % kLine);
            r.seq = op.seq;
            if (op.type == OpType::CacheWr) {
                for (unsigned i = 0; i < op.size; ++i)
                    if (op.wstrb[i])
                        d[off + i] = op.wdata[i];
                l.dirty = true;
            } else {
                r.hasRdata = true;
                r.rdata.assign(d + off, d + off + op.size);
            }
        };
        apply(ctx.op, res);
        for (const CfOp &t : ctx.targets) {
            CfResult tr;
            apply(t, tr);
            complete(std::move(tr), clockEdge(fillLatency));
        }
    } else {
        // SPM_CP miss: install the fetched line into the (already
        // converted, zeroed) X slot.
        std::memcpy(d, mem, kLine);
        l.pending = false;
    }
    delete pkt;
    complete(std::move(res), clockEdge(fillLatency));
    notifyClient();
}

void
CacheFlexL2::finishDeallocIfDrained()
{
    if (!deallocDraining || outWrites != 0 || curTick() < deallocSweepDone)
        return;
    deallocDraining = false;
    complete(std::move(deallocResult), curTick());
    deallocResult = CfResult();
    notifyClient();
}

// ------------------------------------------------------------------ issue

bool
CacheFlexL2::tryIssue(const CfOp &op)
{
    panic_if(!client, "%s: no client attached", name());
    const Tick t = curTick();
    if (t < pipeFreeTick || deallocDraining) {
        clientWaiting = true;
        ++stats.issue_stalls;
        return false;
    }
    bool ok = false;
    switch (op.type) {
      case OpType::CacheRd:
      case OpType::CacheWr:
        ok = issueCache(op, t);
        break;
      case OpType::SpmLd:
      case OpType::SpmSt:
        ok = issueSpm(op, t);
        break;
      case OpType::SpmCp:
        ok = issueBridgeCp(op, t);
        break;
      case OpType::SpmWb:
        ok = issueBridgeWb(op, t);
        break;
      case OpType::SpmConfig:
        ok = issueConfig(op, t);
        break;
      case OpType::SpmAlloc:
        ok = issueAlloc(op, t);
        break;
      case OpType::SpmDeallocPreserve:
        ok = issueDealloc(op, t, true);
        break;
      case OpType::SpmDeallocDiscard:
        ok = issueDealloc(op, t, false);
        break;
      case OpType::MemPreload:
        ok = issuePreload(op, t);
        break;
      case OpType::Fence:
        panic("FENCE is handled by the trace driver");
    }
    if (!ok) {
        clientWaiting = true;
        ++stats.issue_stalls;
    }
    return ok;
}

bool
CacheFlexL2::issueCache(const CfOp &op, Tick t)
{
    const bool isWr = op.type == OpType::CacheWr;
    const unsigned set = setOf(op.addr);
    const Addr la = op.addr - op.addr % kLine;
    const unsigned off = unsigned(op.addr % kLine);
    int w = lookup(op.addr);

    if (w >= 0) {
        Line &l = line(set, unsigned(w));
        if (l.pending) {
            // MSHR hit: merge as a target of the outstanding fill.
            auto f = fillOf.find(size_t(set) * kWays + unsigned(w));
            panic_if(f == fillOf.end(), "pending line without a fill");
            MissCtx &m = misses.at(f->second);
            if (m.targets.size() >= kMaxMshrTargets)
                return false;
            m.targets.push_back(op);
            if (isWr)
                ++stats.cache_writes;
            else
                ++stats.cache_reads;
            ++stats.cache_misses;
            ++stats.mshr_hits;
            touchPlru(set, unsigned(w));
            occupy(t, 1);
            return true;
        }
        if (isWr) {
            ++stats.cache_writes;
            uint8_t *d = lineData(set, unsigned(w));
            for (unsigned i = 0; i < op.size; ++i)
                if (op.wstrb[i])
                    d[off + i] = op.wdata[i];
            l.dirty = true;
        } else {
            ++stats.cache_reads;
        }
        ++stats.cache_hits;
        touchPlru(set, unsigned(w));
        CfResult res;
        res.seq = op.seq;
        if (!isWr) {
            const uint8_t *d = lineData(set, unsigned(w));
            res.hasRdata = true;
            res.rdata.assign(d + off, d + off + op.size);
        }
        occupy(t, 1);
        complete(std::move(res), clockEdge(hitLatency));
        return true;
    }

    // Miss: allocate only in non-SPM ways.
    if (outReads >= numMshrs)
        return false;
    const int v = chooseVictim(set);
    if (v < 0)
        return false;
    Line &vl = line(set, unsigned(v));
    panic_if(vl.isSpm, "victim in an SPM slot");
    const bool needWb = vl.valid && vl.dirty;
    const Addr victimAddr = lineAddrOf(set, vl.tag);
    if (needWb && (outWrites >= writeBufferEntries ||
                   readInFlight(victimAddr)))
        return false;

    if (isWr)
        ++stats.cache_writes;
    else
        ++stats.cache_reads;
    ++stats.cache_misses;
    if (needWb) {
        postWrite(victimAddr, lineData(set, unsigned(v)), kLine, t);
        ++stats.cache_dirty_evictions;
    }
    vl.valid = true;
    vl.dirty = false;
    vl.isSpm = false;
    vl.pending = true;
    vl.owner = 0;
    vl.tag = tagOf(op.addr);
    touchPlru(set, unsigned(v));
    fillOf[size_t(set) * kWays + unsigned(v)] =
        sendRead(la, MissCtx{MissKind::CacheFill, set, unsigned(v), la, op, {}},
                 t);
    occupy(t, 1);
    return true;
}

bool
CacheFlexL2::issueSpm(const CfOp &op, Tick t)
{
    const bool isSt = op.type == OpType::SpmSt;
    const unsigned span = spanBytes;
    CfResult res;
    res.seq = op.seq;

    const std::string err = checkSpmAccess(op.spmOff, span, 0, false);
    if (!err.empty()) {
        setFault(err);
        res.err = err;
        occupy(t, 1);
        complete(std::move(res), clockEdge(Cycles(1)));
        return true;
    }

    const unsigned nSlots = span >= kLine ? span / kLine : 1;
    const uint64_t firstSlot = op.spmOff - op.spmOff % kLine;
    unsigned sets[4], ways[4];
    panic_if(nSlots > 4, "span too large");
    unsigned writesNeeded = 0;
    for (unsigned i = 0; i < nSlots; ++i) {
        const bool ok = slotLocation(firstSlot + uint64_t(i) * kLine,
                                     sets[i], ways[i]);
        panic_if(!ok, "in-bounds SPM offset has no physical slot");
        const Line &l = line(sets[i], ways[i]);
        if (l.pending)
            return false;
        if (slotNeedsDirtyWb(sets[i], ways[i])) {
            if (readInFlight(lineAddrOf(sets[i], l.tag)))
                return false;
            ++writesNeeded;
        }
    }
    if (writesNeeded && outWrites + writesNeeded > writeBufferEntries)
        return false;

    // Lazy first-touch conversion, counted per 64 B slot (§2).
    for (unsigned i = 0; i < nSlots; ++i)
        convertSlot(sets[i], ways[i]);

    if (isSt) {
        ++stats.spm_stores;
        for (unsigned b = 0; b < span; ++b) {
            if (!op.wstrb[b])
                continue;  // inactive / masked / tail: unchanged
            const uint64_t lo = op.spmOff + b;
            const unsigned i = unsigned((lo - firstSlot) / kLine);
            lineData(sets[i], ways[i])[lo % kLine] = op.wdata[b];
        }
    } else {
        ++stats.spm_loads;
        res.hasRdata = true;
        res.rdata.resize(span);
        for (unsigned b = 0; b < span; ++b) {
            const uint64_t lo = op.spmOff + b;
            const unsigned i = unsigned((lo - firstSlot) / kLine);
            res.rdata[b] = lineData(sets[i], ways[i])[lo % kLine];
        }
    }
    stats.spm_bytes_transferred += span;
    occupy(t, nSlots);
    complete(std::move(res),
             clockEdge(Cycles(spmLatency + Cycles(nSlots - 1))));
    return true;
}

bool
CacheFlexL2::issueBridgeCp(const CfOp &op, Tick t)
{
    CfResult res;
    res.seq = op.seq;
    const std::string err = checkSpmAccess(op.spmOff, cf::kBridgeBytes,
                                           op.addr, true);
    if (!err.empty()) {
        setFault(err);
        res.err = err;
        occupy(t, 1);
        complete(std::move(res), clockEdge(Cycles(1)));
        return true;
    }
    unsigned set, way;
    panic_if(!slotLocation(op.spmOff, set, way), "no slot");
    const Line &sl = line(set, way);
    if (sl.pending)
        return false;

    // Snoop normal (non-X) L2 lines in every way for the source line.
    const int sw = lookup(op.addr);
    const unsigned srcSet = setOf(op.addr);
    if (sw >= 0 && line(srcSet, unsigned(sw)).pending)
        return false;
    if (sw < 0 && outReads >= numMshrs)
        return false;
    const bool needWb = slotNeedsDirtyWb(set, way);
    if (needWb && (outWrites >= writeBufferEntries ||
                   readInFlight(lineAddrOf(set, sl.tag))))
        return false;

    uint8_t src[kLine];
    if (sw >= 0)
        std::memcpy(src, lineData(srcSet, unsigned(sw)), kLine);
    convertSlot(set, way);
    ++stats.spm_cp_ops;
    stats.spm_bytes_transferred += cf::kBridgeBytes;
    occupy(t, 1);
    if (sw >= 0) {
        std::memcpy(lineData(set, way), src, kLine);
        complete(std::move(res), clockEdge(hitLatency));
    } else {
        line(set, way).pending = true;
        sendRead(op.addr,
                 MissCtx{MissKind::SpmCpFill, set, way, op.addr, op, {}}, t);
    }
    return true;
}

bool
CacheFlexL2::issueBridgeWb(const CfOp &op, Tick t)
{
    CfResult res;
    res.seq = op.seq;
    const std::string err = checkSpmAccess(op.spmOff, cf::kBridgeBytes,
                                           op.addr, true);
    if (!err.empty()) {
        setFault(err);
        res.err = err;
        occupy(t, 1);
        complete(std::move(res), clockEdge(Cycles(1)));
        return true;
    }
    fatal_if(op.addr < memBase || op.addr + kLine > memBase + memSize,
             "SPM_WB dst_addr %#x outside memory (trace line %u)", op.addr,
             op.lineNo);
    unsigned set, way;
    panic_if(!slotLocation(op.spmOff, set, way), "no slot");
    const Line &sl = line(set, way);
    if (sl.pending)
        return false;
    const int dw = lookup(op.addr);
    if (dw >= 0 && line(setOf(op.addr), unsigned(dw)).pending)
        return false;
    if (readInFlight(op.addr))
        return false;
    const bool needWb = slotNeedsDirtyWb(set, way);
    if (needWb && readInFlight(lineAddrOf(set, sl.tag)))
        return false;
    if (outWrites + 1 + (needWb ? 1 : 0) > writeBufferEntries)
        return false;

    convertSlot(set, way);
    const uint8_t *d = lineData(set, way);
    // Coherent update of a matching normal L2 line (looked up after the
    // conversion, which may have invalidated a line at this slot).
    const int dw2 = lookup(op.addr);
    if (dw2 >= 0) {
        const unsigned ds = setOf(op.addr);
        std::memcpy(lineData(ds, unsigned(dw2)), d, kLine);
        line(ds, unsigned(dw2)).dirty = false;  // memory gets the same data
    }
    postWrite(op.addr, d, kLine, t);
    ++stats.spm_wb_ops;
    stats.spm_bytes_transferred += cf::kBridgeBytes;
    occupy(t, 1);
    complete(std::move(res), clockEdge(spmLatency));
    return true;
}

bool
CacheFlexL2::issueConfig(const CfOp &op, Tick t)
{
    if (outReads != 0)
        return false;  // serializing
    CfResult res;
    res.seq = op.seq;
    if (op.cfgSelForm) {
        switch (op.cfgSel) {
          case uint64_t(cf::ConfigSelector::spm_ctl):
            spmCtl = cf::spmCtlAfterWrite(spmCtl, op.cfgValue);
            break;
          case uint64_t(cf::ConfigSelector::spm_base):
            spmBase = op.cfgValue;
            break;
          case uint64_t(cf::ConfigSelector::spm_bound):
            spmBound = op.cfgValue;
            break;
          case uint64_t(cf::ConfigSelector::spm_backing_ptr):
            spmBacking = op.cfgValue;
            break;
          default:
            // selector > 3: illegal-instruction (not an spm_fault).
            res.err = "ILLEGAL_INSTRUCTION";
            occupy(t, 1);
            complete(std::move(res), clockEdge(Cycles(1)));
            return true;
        }
    } else {
        if (op.hasBase)
            spmBase = op.base;
        if (op.hasBound)
            spmBound = op.bound;
        if (op.hasBacking)
            spmBacking = op.backing;
        namespace c = cf::spm_ctl;
        uint64_t w = c::ENABLE.put(op.hasEnable ? op.enable : 1) |
                     c::POLICY.put(op.hasPolicy ? op.policy
                                                : c::POLICY.get(spmCtl)) |
                     c::OWNER_ID.put(op.hasOwner ? op.owner : ownerId()) |
                     c::WAY_MAP.put(op.hasWayMap ? op.wayMap : 0) |
                     c::FAULT_FLAGS.mask();  // writing 1 keeps sticky flags
        spmCtl = cf::spmCtlAfterWrite(spmCtl, w);
    }
    res.hasRd = true;
    res.rd = 0;
    occupy(t, 1);
    complete(std::move(res), clockEdge(serializeLatency));
    return true;
}

bool
CacheFlexL2::issueAlloc(const CfOp &op, Tick t)
{
    if (outReads != 0)
        return false;  // serializing
    CfResult res;
    res.seq = op.seq;
    const uint64_t rs1 = op.wayMask;
    const uint64_t req = cf::kSpmAllocRs1WayBitmap.get(rs1);
    const uint64_t wm = wayMap();
    const bool legal = cf::kSpmAllocRs1Reserved.get(rs1) == 0 && req != 0 &&
                       req < (1ULL << kWays) && (req & wm) == 0 &&
                       uint64_t(std::popcount(wm | req)) <= cf::kL2MaxSpmWays;
    if (!legal) {
        const std::string e = faultName(cf::SpmFault::ILLEGAL_BITMAP);
        setFault(e);
        res.err = e;
    } else {
        // No bulk flush: ways convert lazily on first SPM touch.
        spmCtl = (spmCtl & ~cf::spm_ctl::WAY_MAP.mask()) |
                 cf::spm_ctl::WAY_MAP.put(wm | req);
        res.hasRd = true;
        res.rd = wm | req;
    }
    occupy(t, 1);
    complete(std::move(res), clockEdge(serializeLatency));
    return true;
}

bool
CacheFlexL2::issueDealloc(const CfOp &op, Tick t, bool preserve)
{
    if (outReads != 0)
        return false;  // drain pending SPM / bridge operations
    CfResult res;
    res.seq = op.seq;
    const uint64_t rs1 = op.wayMask;
    const uint64_t req = cf::kSpmDeallocRs1WayBitmap.get(rs1);
    const uint64_t wm = wayMap();
    // rs1[8] is the preserve flag (carried by the op type; the driver
    // rejects a way_mask with bit 8 set); any rs1 bit above 8 is illegal.
    // ILLEGAL_BITMAP is checked before BACKING_INVALID.
    const bool legal = cf::kSpmDeallocRs1Reserved.get(rs1) == 0 &&
                       req != 0 && (req & ~wm) == 0;
    if (!legal) {
        const std::string e = faultName(cf::SpmFault::ILLEGAL_BITMAP);
        setFault(e);
        res.err = e;
        occupy(t, 1);
        complete(std::move(res), clockEdge(serializeLatency));
        return true;
    }

    const uint16_t owner = uint16_t(ownerId());
    auto rankOf = [wm](unsigned w) {
        return unsigned(std::popcount(wm & ((1ULL << w) - 1)));
    };
    if (preserve) {
        // Validate every spill target before any side effect.
        bool valid = spmBacking != 0 && spmBacking % kLine == 0;
        for (unsigned w = 0; valid && w < kWays; ++w) {
            if (!((req >> w) & 1))
                continue;
            for (unsigned s = 0; s < kSets; ++s) {
                const Line &l = line(s, w);
                if (!(l.isSpm && l.owner == owner))
                    continue;
                const unsigned __int128 a = (unsigned __int128)spmBacking +
                    uint64_t(rankOf(w)) * kWayBytes + uint64_t(s) * kLine;
                if (a < memBase || a + kLine > (unsigned __int128)memBase +
                                                   memSize) {
                    valid = false;
                    break;
                }
            }
        }
        if (!valid) {
            const std::string e = faultName(cf::SpmFault::BACKING_INVALID);
            setFault(e);
            res.err = e;
            occupy(t, 1);
            complete(std::move(res), clockEdge(serializeLatency));
            return true;
        }
    }

    uint64_t spills = 0;
    for (unsigned w = 0; w < kWays; ++w) {
        if (!((req >> w) & 1))
            continue;
        // logical_off uses the WAY_MAP in effect before clearing (§2).
        const uint64_t rankBase = uint64_t(rankOf(w)) * kWayBytes;
        for (unsigned s = 0; s < kSets; ++s) {
            Line &l = line(s, w);
            if (!l.isSpm)
                continue;  // untouched normal lines stay intact
            if (preserve && l.owner == owner) {
                postWrite(spmBacking + rankBase + uint64_t(s) * kLine,
                          lineData(s, w), kLine, t);
                ++spills;
                ++stats.dealloc_spills;
            }
            l = Line();
            std::memset(lineData(s, w), 0, kLine);
        }
    }
    spmCtl &= ~cf::spm_ctl::WAY_MAP.put(req);

    res.hasRd = true;
    res.rd = spills;
    const unsigned sweep = unsigned(kSets) * unsigned(std::popcount(req));
    occupy(t, sweep);
    deallocDraining = true;
    deallocSweepDone = clockEdge(Cycles(sweep));
    deallocResult = std::move(res);
    auto *ev = new EventFunctionWrapper(
        [this]() { finishDeallocIfDrained(); }, name() + ".sweepDone", true);
    schedule(ev, deallocSweepDone);
    return true;
}

bool
CacheFlexL2::issuePreload(const CfOp &op, Tick t)
{
    // Zero-time functional image load (like loading an ELF), used before
    // the timed part of a trace so reads return non-trivial data.
    if (!drained())
        return false;
    const Addr a0 = op.addr;
    const uint64_t n = op.preloadBytes;
    // (fatal_if pastes its condition into the format: keep '%' out of it)
    const bool misaligned = (a0 | n) & 7;
    fatal_if(misaligned, "MEM_PRELOAD needs 8 B alignment (line %u)",
             op.lineNo);
    fatal_if(a0 < memBase || a0 + n > memBase + memSize,
             "MEM_PRELOAD range outside memory (line %u)", op.lineNo);
    for (Addr la = a0 - a0 % kLine; la < a0 + n; la += kLine)
        fatal_if(lookup(la) >= 0,
                 "MEM_PRELOAD over a line resident in L2 (line %u)",
                 op.lineNo);
    std::vector<uint8_t> buf;
    const uint64_t chunk = 4096;
    for (uint64_t off = 0; off < n; off += chunk) {
        const uint64_t len = std::min(chunk, n - off);
        buf.resize(len);
        for (uint64_t i = 0; i < len; i += 8) {
            uint64_t z = (a0 + off + i) ^ (op.seed * 0x9E3779B97F4A7C15ULL);
            z += 0x9E3779B97F4A7C15ULL;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            z ^= z >> 31;
            std::memcpy(&buf[i], &z, 8);
        }
        RequestPtr req = std::make_shared<Request>(a0 + off, len, 0,
                                                   requestorId);
        Packet pkt(req, MemCmd::WriteReq);
        pkt.dataStatic(buf.data());
        memPort.sendFunctional(&pkt);
    }
    CfResult res;
    res.seq = op.seq;
    (void)t;
    complete(std::move(res), curTick());
    return true;
}

CacheFlexL2::CounterSnapshot
CacheFlexL2::counters() const
{
    auto v = [](const statistics::Scalar &s) { return uint64_t(s.value()); };
    return CounterSnapshot{
        v(stats.cache_reads), v(stats.cache_writes), v(stats.cache_hits),
        v(stats.cache_misses), v(stats.cache_dirty_evictions),
        v(stats.spm_loads), v(stats.spm_stores), v(stats.spm_cp_ops),
        v(stats.spm_wb_ops), v(stats.conv_clean), v(stats.conv_dirty),
        v(stats.dealloc_spills), v(stats.spm_bytes_transferred),
        v(stats.mem_read_bytes), v(stats.mem_write_bytes)};
}

CacheFlexL2::CacheFlexL2Stats::CacheFlexL2Stats(statistics::Group *parent)
    : statistics::Group(parent),
      ADD_STAT(cache_reads, statistics::units::Count::get(),
               "CACHE_RD accesses"),
      ADD_STAT(cache_writes, statistics::units::Count::get(),
               "CACHE_WR accesses"),
      ADD_STAT(cache_hits, statistics::units::Count::get(),
               "normal cache hits (X slots never hit)"),
      ADD_STAT(cache_misses, statistics::units::Count::get(),
               "normal cache misses (allocate in non-SPM ways only)"),
      ADD_STAT(cache_dirty_evictions, statistics::units::Count::get(),
               "dirty victims written back on cache allocation"),
      ADD_STAT(spm_loads, statistics::units::Count::get(),
               "retired spm_ld (spm_cnt_ld)"),
      ADD_STAT(spm_stores, statistics::units::Count::get(),
               "retired spm_st (spm_cnt_st)"),
      ADD_STAT(spm_cp_ops, statistics::units::Count::get(),
               "retired spm_cp (spm_cnt_cp)"),
      ADD_STAT(spm_wb_ops, statistics::units::Count::get(),
               "retired spm_wb (spm_cnt_wb)"),
      ADD_STAT(conv_clean, statistics::units::Count::get(),
               "first-touch conversions without writeback "
               "(spm_cnt_conv_clean)"),
      ADD_STAT(conv_dirty, statistics::units::Count::get(),
               "first-touch conversions with dirty writeback "
               "(spm_cnt_conv_dirty)"),
      ADD_STAT(dealloc_spills, statistics::units::Count::get(),
               "X slots spilled by spm_deallocate(preserve) "
               "(spm_cnt_dealloc_spills)"),
      ADD_STAT(spm_bytes_transferred, statistics::units::Byte::get(),
               "bytes moved by spm_ld/spm_st/spm_cp/spm_wb"),
      ADD_STAT(mem_read_bytes, statistics::units::Byte::get(),
               "bytes read over mem_side"),
      ADD_STAT(mem_write_bytes, statistics::units::Byte::get(),
               "bytes written over mem_side"),
      ADD_STAT(mshr_hits, statistics::units::Count::get(),
               "CACHE_RD/WR merged into an outstanding fill (also misses)"),
      ADD_STAT(spm_faults, statistics::units::Count::get(),
               "spm_fault traps (no architectural side effect)"),
      ADD_STAT(issue_stalls, statistics::units::Count::get(),
               "refused issue attempts (hazard / structural stall)"),
      ADD_STAT(miss_rate, statistics::units::Ratio::get(),
               "cache_misses / (cache_reads + cache_writes)")
{
    miss_rate = cache_misses / (cache_reads + cache_writes);
}

} // namespace gem5
