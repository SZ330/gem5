/*
 * CacheFlexL2 implementation.  See cacheflex_l2.hh for the modelling rules
 * and gem5_model/README.md for the timing assumptions.
 */

#include "mem/cacheflex/cacheflex_l2.hh"

#include <algorithm>
#include <cstring>

#include "base/logging.hh"
#include "base/trace.hh"
#include "cf_params.h"
#include "debug/CacheFlex.hh"
#include "sim/system.hh"

namespace gem5
{

namespace cfp = cacheflex_params;
using cacheflex::Op;
using cacheflex::OpResult;
using cacheflex::OpType;

static_assert(cfp::L2_LINE_BYTES == 64,
              "Line payload array is sized for 64 B lines");
static_assert((cfp::L2_WAYS & (cfp::L2_WAYS - 1)) == 0,
              "Tree-PLRU requires a power-of-two way count");
static_assert(cfp::L2_WAYS <= 64, "way bitmaps are 64-bit");
static_assert(cfp::L2_SETS * cfp::L2_WAYS * cfp::L2_LINE_BYTES ==
              cfp::L2_SIZE_BYTES, "inconsistent L2 geometry");
static_assert(cfp::L2_SETS * cfp::L2_LINE_BYTES == cfp::L2_WAY_BYTES,
              "inconsistent way size");

CacheFlexL2::CacheFlexL2(const CacheFlexL2Params &p)
    : ClockedObject(p),
      memSide(name() + ".mem_side", *this),
      requestorId(p.system->getRequestorId(this)),
      sendEvent([this] { trySendMem(); }, name() + ".sendEvent"),
      retryEvent([this] {
              Client *c = retryClient;
              retryClient = nullptr;
              if (c)
                  c->l2Retry();
          }, name() + ".retryEvent"),
      nWays(cfp::L2_WAYS), nSets(cfp::L2_SETS),
      lineBytes(cfp::L2_LINE_BYTES), wayBytes(cfp::L2_WAY_BYTES),
      vlenBits_(p.vlen_bits),
      tagLat(p.tag_latency), dataLat(p.data_latency), spmLat(p.spm_latency),
      fillLat(p.fill_latency), convLat(p.conv_latency),
      faultLat(p.fault_latency), mgmtLat(p.mgmt_latency),
      sweepRate(std::max(1u, p.sweep_slots_per_cycle)),
      portBytes(std::max(1u, p.port_bytes_per_cycle)),
      numMshrs(std::max(1u, p.mshrs)),
      numWriteBuffers(std::max(1u, p.write_buffers)),
      lines(cfp::L2_SETS * cfp::L2_WAYS),
      plruBits(cfp::L2_SETS, 0),
      stats(*this)
{
    bool ok = false;
    for (int v : cfp::SUPPORTED_VLENS)
        ok |= (unsigned)v == vlenBits_;
    fatal_if(!ok, "CacheFlexL2: unsupported vlen_bits %u", vlenBits_);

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
        {"faults", &stats.faults},
        {"mshr_coalesced", &stats.mshr_coalesced},
        {"stall_events", &stats.stall_events},
        {"spm_cp_l2_hits", &stats.spm_cp_l2_hits},
        {"spm_wb_l2_hits", &stats.spm_wb_l2_hits},
    };
    for (const char *n : cfp::COUNTER_NAMES)
        fatal_if(!counterMap.count(n), "counter %s not modelled", n);
}

Port &
CacheFlexL2::getPort(const std::string &if_name, PortID idx)
{
    if (if_name == "mem_side")
        return memSide;
    return ClockedObject::getPort(if_name, idx);
}

uint64_t
CacheFlexL2::counterValue(const std::string &n) const
{
    auto it = counterMap.find(n);
    panic_if(it == counterMap.end(), "unknown CacheFlex counter %s", n);
    return (uint64_t)it->second->value();
}

Tick
CacheFlexL2::nextAcceptTick() const
{
    return std::max(nextAccept, curTick());
}

/* ------------------------------------------------------------------------ */
/* Geometry helpers                                                          */
/* ------------------------------------------------------------------------ */

unsigned
CacheFlexL2::setOf(Addr a) const
{
    return (a / lineBytes) % nSets;
}

Addr
CacheFlexL2::tagOf(Addr a) const
{
    return a / lineBytes / nSets;
}

Addr
CacheFlexL2::lineAddrOf(unsigned set, Addr tag) const
{
    return (tag * nSets + set) * lineBytes;
}

int
CacheFlexL2::lookup(Addr lineAddr, unsigned set) const
{
    const Addr tag = tagOf(lineAddr);
    for (unsigned w = 0; w < nWays; ++w) {
        const Line &l = lines[set * nWays + w];
        if (l.valid && !l.isSpm && l.tag == tag)
            return (int)w;
    }
    return -1;
}

bool
CacheFlexL2::inDram(Addr a, uint64_t len)
{
    return a >= cfp::DRAM_BASE && len <= cfp::DRAM_SIZE &&
        a - cfp::DRAM_BASE <= cfp::DRAM_SIZE - len;
}

/* ------------------------------------------------------------------------ */
/* Masked Tree-PLRU                                                          */
/*                                                                           */
/* nWays-1 tree nodes per set, node i has children 2i+1 / 2i+2, leaves are   */
/* nodes nWays-1 .. 2*nWays-2 (way = leaf - (nWays-1)).  A node bit of 0     */
/* points at the left subtree as the PLRU side, 1 at the right subtree.      */
/* ------------------------------------------------------------------------ */

void
CacheFlexL2::plruTouch(unsigned set, unsigned way)
{
    uint64_t &bits = plruBits[set];
    unsigned node = way + nWays - 1;
    while (node != 0) {
        unsigned parent = (node - 1) / 2;
        bool isRight = node == 2 * parent + 2;
        // Point the parent away from the accessed child.
        if (isRight)
            bits &= ~(1ULL << parent);
        else
            bits |= (1ULL << parent);
        node = parent;
    }
}

int
CacheFlexL2::plruVictim(unsigned set, uint64_t eligible) const
{
    if (!eligible)
        return -1;
    const uint64_t bits = plruBits[set];
    unsigned node = 0, lo = 0, hi = nWays;
    while (hi - lo > 1) {
        unsigned mid = (lo + hi) / 2;
        uint64_t leftMask = ((1ULL << (mid - lo)) - 1) << lo;
        uint64_t rightMask = ((1ULL << (hi - mid)) - 1) << mid;
        bool goRight = (bits >> node) & 1;
        // Follow the PLRU pointer unless that subtree has no eligible way.
        if (goRight && !(eligible & rightMask))
            goRight = false;
        else if (!goRight && !(eligible & leftMask))
            goRight = true;
        if (goRight) {
            node = 2 * node + 2;
            lo = mid;
        } else {
            node = 2 * node + 1;
            hi = mid;
        }
    }
    return (int)lo;
}

int
CacheFlexL2::chooseVictim(unsigned set) const
{
    const uint64_t all = (nWays == 64) ? ~0ULL : ((1ULL << nWays) - 1);
    const uint64_t eligible = all & ~wayMap;
    // Prefer an invalid (and non-SPM) way among the cache-mode ways.
    for (unsigned w = 0; w < nWays; ++w) {
        if (!((eligible >> w) & 1))
            continue;
        const Line &l = lines[set * nWays + w];
        if (!l.valid && !l.isSpm)
            return (int)w;
    }
    return plruVictim(set, eligible);
}

/* ------------------------------------------------------------------------ */
/* SPM helpers                                                               */
/* ------------------------------------------------------------------------ */

void
CacheFlexL2::slotToPhys(uint64_t off, uint64_t map, unsigned &way,
                        unsigned &set) const
{
    unsigned rank = off / wayBytes;
    set = (off / lineBytes) % nSets;
    for (unsigned w = 0; w < nWays; ++w) {
        if ((map >> w) & 1) {
            if (rank == 0) {
                way = w;
                return;
            }
            --rank;
        }
    }
    panic("CacheFlexL2: SPM offset %#x beyond WAY_MAP %#x", off, map);
}

int
CacheFlexL2::spmAccessCheck(uint64_t off, unsigned span) const
{
    if (!spmEnable)
        return cfp::FAULT_DISABLED;
    if (off % span)
        return cfp::FAULT_MISALIGNED;
    const uint64_t limit =
        std::min<uint64_t>(spmBound, (uint64_t)popcount(wayMap) * wayBytes);
    if (!(spmBase <= off && off + span <= limit))
        return cfp::FAULT_OUT_OF_BOUNDS;
    return cfp::FAULT_NONE;
}

CacheFlexL2::Conv
CacheFlexL2::slotNeedsConversion(unsigned set, unsigned way) const
{
    const Line &l = lines[set * nWays + way];
    if (l.isSpm && l.owner == (uint8_t)spmOwner)
        return Conv::None;
    if (l.isSpm)            // X slot of another owner: re-zero, no writeback
        return Conv::Clean;
    if (l.valid && l.dirty)
        return Conv::Dirty;
    return Conv::Clean;
}

void
CacheFlexL2::convertSlot(unsigned set, unsigned way,
                         std::function<void()> onWritebackAck)
{
    Line &l = line(set, way);
    panic_if(l.pending || l.spmPending, "converting a slot with data in "
             "flight (set %u way %u)", set, way);
    Conv c = slotNeedsConversion(set, way);
    if (c == Conv::None)
        return;
    if (c == Conv::Dirty) {
        // Coherent writeback of the dirty resident line before it becomes X.
        sendMem(lineAddrOf(set, l.tag), true, l.data.data(),
                [cb = std::move(onWritebackAck)](PacketPtr) {
                    if (cb)
                        cb();
                });
        ++stats.conv_dirty;
    } else {
        ++stats.conv_clean;
    }
    DPRINTF(CacheFlex, "convert set %u way %u (%s)\n", set, way,
            c == Conv::Dirty ? "dirty" : "clean");
    l.valid = false;
    l.dirty = false;
    l.isSpm = true;
    l.owner = (uint8_t)spmOwner;
    l.data.fill(0);
}

/* ------------------------------------------------------------------------ */
/* Completion plumbing                                                       */
/* ------------------------------------------------------------------------ */

void
CacheFlexL2::completeAt(Tick when, uint64_t token, Client *c, OpResult res)
{
    when = std::max(when, curTick());
    auto *ev = new EventFunctionWrapper(
        [this, token, c, r = std::move(res)]() mutable {
            panic_if(opsInFlight == 0, "op completion underflow");
            --opsInFlight;
            c->l2OpDone(token, std::move(r));
            notifyRetry();
        }, name() + ".opDone", true);
    schedule(ev, when);
}

std::shared_ptr<CacheFlexL2::Joiner>
CacheFlexL2::makeJoiner(uint64_t token, Client *c, Tick minWhen)
{
    auto j = std::make_shared<Joiner>();
    j->waits = 1;           // released by the issuing handler itself
    j->when = minWhen;
    j->token = token;
    j->client = c;
    return j;
}

void
CacheFlexL2::joinerRelease(const std::shared_ptr<Joiner> &j)
{
    panic_if(j->waits == 0, "joiner over-release");
    if (--j->waits == 0)
        completeAt(j->when, j->token, j->client, std::move(j->res));
}

void
CacheFlexL2::notifyRetry()
{
    if (retryClient && !retryEvent.scheduled())
        schedule(retryEvent, clockEdge());
}

/* ------------------------------------------------------------------------ */
/* Issue                                                                     */
/* ------------------------------------------------------------------------ */

CacheFlexL2::IssueStatus
CacheFlexL2::tryIssue(const Op &op, uint64_t token, Client *client)
{
    if (curTick() < nextAccept)
        return IssueStatus::Busy;

    // Default: the accept port is free again next cycle.  Handlers that
    // move more than portBytes through the data array extend this.
    const Tick savedNext = nextAccept;
    nextAccept = clockEdge(Cycles(1));

    bool accepted = false;
    switch (op.type) {
      case OpType::CacheRd:
      case OpType::CacheWr:
        accepted = doCacheAccess(op, token, client);
        break;
      case OpType::SpmLd:
      case OpType::SpmSt:
        accepted = doSpmData(op, token, client);
        break;
      case OpType::SpmCp:
        accepted = doSpmCp(op, token, client);
        break;
      case OpType::SpmWb:
        accepted = doSpmWb(op, token, client);
        break;
      case OpType::SpmConfig:
      case OpType::SpmAlloc:
      case OpType::SpmDeallocDiscard:
      case OpType::SpmDeallocPreserve:
        accepted = doMgmt(op, token, client);
        break;
      default:
        panic("CacheFlexL2: op %s not handled by the L2",
              cacheflex::opTypeName(op.type));
    }

    if (!accepted) {
        nextAccept = savedNext;
        ++stats.stall_events;
        retryClient = client;
        return IssueStatus::Stalled;
    }
    ++opsInFlight;
    return IssueStatus::Accepted;
}

void
CacheFlexL2::applyCacheOp(const Op &op, Line &l, OpResult &res)
{
    const unsigned off = op.addr % lineBytes;
    if (op.type == OpType::CacheRd) {
        res.rdata.assign(l.data.begin() + off,
                         l.data.begin() + off + op.size);
    } else {
        for (unsigned i = 0; i < op.size; ++i) {
            if (i >= 64 || ((op.wstrb >> i) & 1))
                l.data[off + i] = op.wdata[i % op.wdata.size()];
        }
        l.dirty = true;
    }
}

bool
CacheFlexL2::doCacheAccess(const Op &op, uint64_t token, Client *c)
{
    const bool isRead = op.type == OpType::CacheRd;
    if (!inDram(op.addr, op.size) ||
        (op.addr % lineBytes) + op.size > lineBytes || op.size == 0) {
        OpResult r;
        r.err = cfp::FAULT_ADDR_INVALID;
        ++stats.faults;
        completeAt(clockEdge(faultLat), token, c, std::move(r));
        return true;
    }

    const Addr la = op.addr - (op.addr % lineBytes);
    const unsigned set = setOf(la);
    const int w = lookup(la, set);

    if (w >= 0) {
        Line &l = line(set, w);
        if (isRead) ++stats.cache_reads; else ++stats.cache_writes;
        ++stats.cache_hits;
        plruTouch(set, w);
        if (l.pending) {
            // Tag hit on a line whose fill is in flight: merge as an MSHR
            // target, applied in program order when the data arrives.
            auto it = mshrs.find(la);
            panic_if(it == mshrs.end(), "pending line without MSHR");
            ++stats.mshr_coalesced;
            if (!isRead)
                l.dirty = true;
            it->second.targets.push_back([this, op, token, c, set, w] {
                OpResult r;
                applyCacheOp(op, line(set, w), r);
                completeAt(clockEdge(fillLat), token, c, std::move(r));
            });
            return true;
        }
        OpResult r;
        applyCacheOp(op, l, r);
        completeAt(clockEdge(tagLat + dataLat), token, c, std::move(r));
        return true;
    }

    // ---- miss: check every resource before committing anything ----
    if (outstandingReads >= numMshrs)
        return false;
    const int v = chooseVictim(set);
    panic_if(v < 0, "no cache-mode victim way (WAY_MAP %#x)", wayMap);
    Line &vl = line(set, v);
    if (vl.pending)
        return false;       // PLRU victim still being filled: wait for it
    const bool dirtyVictim = vl.valid && vl.dirty;
    if (dirtyVictim && outstandingWrites >= numWriteBuffers)
        return false;

    if (isRead) ++stats.cache_reads; else ++stats.cache_writes;
    ++stats.cache_misses;
    if (dirtyVictim) {
        ++stats.cache_dirty_evictions;
        sendMem(lineAddrOf(set, vl.tag), true, vl.data.data(), nullptr);
    }
    DPRINTF(CacheFlex, "miss %#x set %u -> way %u%s\n", la, set, v,
            dirtyVictim ? " (dirty victim)" : "");

    vl.tag = tagOf(la);
    vl.valid = true;
    vl.dirty = !isRead;
    vl.isSpm = false;
    vl.owner = 0;
    vl.pending = true;
    vl.data.fill(0);
    plruTouch(set, v);

    Mshr &m = mshrs[la];
    m.set = set;
    m.way = v;
    m.targets.push_back([this, op, token, c, set, v] {
        OpResult r;
        applyCacheOp(op, line(set, v), r);
        completeAt(clockEdge(fillLat), token, c, std::move(r));
    });

    sendMem(la, false, nullptr, [this, la](PacketPtr pkt) {
        auto it = mshrs.find(la);
        panic_if(it == mshrs.end(), "fill without MSHR");
        Mshr mm = std::move(it->second);
        mshrs.erase(it);
        Line &fl = line(mm.set, mm.way);
        std::memcpy(fl.data.data(), pkt->getConstPtr<uint8_t>(), 64);
        fl.pending = false;
        for (auto &t : mm.targets)
            t();
    });
    return true;
}

bool
CacheFlexL2::doSpmData(const Op &op, uint64_t token, Client *c)
{
    const bool isLoad = op.type == OpType::SpmLd;
    const unsigned span = vlenb();
    const int err = spmAccessCheck(op.spmOff, span);
    if (err) {
        OpResult r;
        r.err = err;
        ++stats.faults;
        completeAt(clockEdge(faultLat), token, c, std::move(r));
        return true;
    }

    // Physical slots touched: 1 (32 B half or 64 B) or 2 (VLEN=1024).
    const unsigned nSlots = std::max(1u, span / lineBytes);
    struct Touch { unsigned way, set, byteOff, len; };
    std::vector<Touch> touches;
    unsigned dirtyConv = 0, nConv = 0;
    for (unsigned k = 0; k < nSlots; ++k) {
        const uint64_t soff = op.spmOff + (uint64_t)k * lineBytes;
        Touch t;
        slotToPhys(soff - soff % lineBytes, wayMap, t.way, t.set);
        t.byteOff = soff % lineBytes;
        t.len = std::min(span, lineBytes);
        const Line &l = lines[t.set * nWays + t.way];
        if (l.pending || l.spmPending)
            return false;
        Conv cv = slotNeedsConversion(t.set, t.way);
        nConv += cv != Conv::None;
        dirtyConv += cv == Conv::Dirty;
        touches.push_back(t);
    }
    if (dirtyConv && outstandingWrites + dirtyConv > numWriteBuffers)
        return false;

    // ---- commit ----
    const unsigned beats = (span + portBytes - 1) / portBytes;
    nextAccept = clockEdge(Cycles(beats));
    auto j = makeJoiner(token, c,
        clockEdge(spmLat + Cycles(beats - 1) + Cycles(convLat * nConv)));
    std::vector<uint8_t> wdata;
    if (!isLoad)
        wdata = cacheflex::tileBytes(op.wdata, span);
    unsigned pos = 0;
    for (const Touch &t : touches) {
        if (slotNeedsConversion(t.set, t.way) == Conv::Dirty) {
            // The op completes only after the coherent writeback is acked.
            ++j->waits;
            convertSlot(t.set, t.way, [this, j] {
                j->when = std::max(j->when, clockEdge(Cycles(1)));
                joinerRelease(j);
            });
        } else {
            convertSlot(t.set, t.way, nullptr);
        }
        Line &l = line(t.set, t.way);
        if (isLoad) {
            j->res.rdata.insert(j->res.rdata.end(),
                                l.data.begin() + t.byteOff,
                                l.data.begin() + t.byteOff + t.len);
        } else {
            std::memcpy(l.data.data() + t.byteOff, wdata.data() + pos,
                        t.len);
        }
        pos += t.len;
    }
    if (isLoad) ++stats.spm_loads; else ++stats.spm_stores;
    stats.spm_bytes_transferred += span;
    joinerRelease(j);
    return true;
}

bool
CacheFlexL2::doSpmCp(const Op &op, uint64_t token, Client *c)
{
    int err = spmAccessCheck(op.spmOff, cfp::BRIDGE_BYTES);
    if (!err && (op.memAddr % cfp::BRIDGE_BYTES ||
                 !inDram(op.memAddr, cfp::BRIDGE_BYTES)))
        err = cfp::FAULT_ADDR_INVALID;
    if (err) {
        OpResult r;
        r.err = err;
        ++stats.faults;
        completeAt(clockEdge(faultLat), token, c, std::move(r));
        return true;
    }

    unsigned way, set;
    slotToPhys(op.spmOff, wayMap, way, set);
    const Line &sl = lines[set * nWays + way];
    if (sl.pending || sl.spmPending)
        return false;
    const Conv cv = slotNeedsConversion(set, way);

    const Addr la = op.memAddr;
    const unsigned sset = setOf(la);
    int sw = lookup(la, sset);
    // If the source line is the very line being converted into this slot,
    // conversion removes it from the cache (writing it back if dirty) and
    // the copy must then come from memory.
    if (sw >= 0 && (unsigned)sw == way && sset == set && cv != Conv::None)
        sw = -1;
    if (sw >= 0 && line(sset, sw).pending)
        return false;
    if (sw < 0 && outstandingReads >= numMshrs)
        return false;
    if (cv == Conv::Dirty && outstandingWrites >= numWriteBuffers)
        return false;

    // ---- commit ----
    auto j = makeJoiner(token, c, clockEdge(Cycles(convLat *
                                            (cv != Conv::None))));
    if (cv == Conv::Dirty) {
        ++j->waits;
        convertSlot(set, way, [this, j] {
            j->when = std::max(j->when, clockEdge(Cycles(1)));
            joinerRelease(j);
        });
    } else {
        convertSlot(set, way, nullptr);
    }

    Line &slot = line(set, way);
    if (sw >= 0) {
        // Coherent read of the newest data from the normal L2 line (no
        // cache state change), then a 64 B write into the SPM slot.
        std::memcpy(slot.data.data(), line(sset, sw).data.data(), 64);
        ++stats.spm_cp_l2_hits;
        j->when = std::max(j->when,
                           clockEdge(tagLat + dataLat + Cycles(1) +
                                     Cycles(convLat * (cv != Conv::None))));
    } else {
        // Miss: read from memory without allocating in the L2.
        slot.spmPending = true;
        ++j->waits;
        sendMem(la, false, nullptr, [this, j, set, way](PacketPtr pkt) {
            Line &s = line(set, way);
            std::memcpy(s.data.data(), pkt->getConstPtr<uint8_t>(), 64);
            s.spmPending = false;
            j->when = std::max(j->when, clockEdge(Cycles(1)));
            joinerRelease(j);
        });
    }
    ++stats.spm_cp_ops;
    stats.spm_bytes_transferred += cfp::BRIDGE_BYTES;
    joinerRelease(j);
    return true;
}

bool
CacheFlexL2::doSpmWb(const Op &op, uint64_t token, Client *c)
{
    int err = spmAccessCheck(op.spmOff, cfp::BRIDGE_BYTES);
    if (!err && (op.memAddr % cfp::BRIDGE_BYTES ||
                 !inDram(op.memAddr, cfp::BRIDGE_BYTES)))
        err = cfp::FAULT_ADDR_INVALID;
    if (err) {
        OpResult r;
        r.err = err;
        ++stats.faults;
        completeAt(clockEdge(faultLat), token, c, std::move(r));
        return true;
    }

    unsigned way, set;
    slotToPhys(op.spmOff, wayMap, way, set);
    const Line &sl = lines[set * nWays + way];
    if (sl.pending || sl.spmPending)
        return false;
    const Conv cv = slotNeedsConversion(set, way);

    const Addr la = op.memAddr;
    const unsigned dset = setOf(la);
    int dw = lookup(la, dset);
    if (dw >= 0 && (unsigned)dw == way && dset == set && cv != Conv::None)
        dw = -1;        // destination line is converted away first
    if (dw >= 0 && line(dset, dw).pending)
        return false;
    const unsigned needWrites = (cv == Conv::Dirty) + (dw < 0);
    if (needWrites && outstandingWrites + needWrites > numWriteBuffers)
        return false;

    // ---- commit ----
    auto j = makeJoiner(token, c, clockEdge(Cycles(convLat *
                                            (cv != Conv::None))));
    if (cv == Conv::Dirty) {
        ++j->waits;
        convertSlot(set, way, [this, j] {
            j->when = std::max(j->when, clockEdge(Cycles(1)));
            joinerRelease(j);
        });
    } else {
        convertSlot(set, way, nullptr);
    }

    const Line &slot = line(set, way);
    if (dw >= 0) {
        // Destination cached in a normal way: update it in place.
        Line &dl = line(dset, dw);
        std::memcpy(dl.data.data(), slot.data.data(), 64);
        dl.dirty = true;
        ++stats.spm_wb_l2_hits;
        j->when = std::max(j->when,
                           clockEdge(Cycles(1) + tagLat + dataLat +
                                     Cycles(convLat * (cv != Conv::None))));
    } else {
        // Not cached: write through to memory without allocating.
        ++j->waits;
        sendMem(la, true, slot.data.data(), [this, j](PacketPtr) {
            j->when = std::max(j->when, clockEdge(Cycles(1)));
            joinerRelease(j);
        });
    }
    ++stats.spm_wb_ops;
    stats.spm_bytes_transferred += cfp::BRIDGE_BYTES;
    joinerRelease(j);
    return true;
}

bool
CacheFlexL2::doMgmt(const Op &op, uint64_t token, Client *c)
{
    // Management ops drain the L2: no op in flight, no fill outstanding.
    if (opsInFlight != 0 || !mshrs.empty())
        return false;

    OpResult r;
    const uint64_t all = (1ULL << nWays) - 1;
    switch (op.type) {
      case OpType::SpmConfig:
        // base/bound are WARL 64 B aligned; owner is OWNER_ID_BITS wide.
        if (op.hasEnable) spmEnable = op.enable;
        if (op.hasOwner)
            spmOwner = op.owner & ((1ULL << cfp::L2_OWNER_ID_BITS) - 1);
        if (op.hasBase) spmBase = op.base & ~(uint64_t)(lineBytes - 1);
        if (op.hasBound) spmBound = op.bound & ~(uint64_t)(lineBytes - 1);
        if (op.hasBacking) spmBacking = op.backing;
        completeAt(clockEdge(mgmtLat), token, c, std::move(r));
        return true;

      case OpType::SpmAlloc: {
        const uint64_t m = op.wayMask;
        if (m == 0 || m > all || (m & wayMap) ||
            popcount(wayMap | m) > cfp::L2_MAX_SPM_WAYS) {
            r.err = cfp::FAULT_BITMAP_ILLEGAL;
            ++stats.faults;
            completeAt(clockEdge(faultLat), token, c, std::move(r));
            return true;
        }
        // No bulk flush: resident lines stay until first SPM touch.
        wayMap |= m;
        DPRINTF(CacheFlex, "alloc %#x -> WAY_MAP %#x\n", m, wayMap);
        completeAt(clockEdge(mgmtLat), token, c, std::move(r));
        return true;
      }

      case OpType::SpmDeallocDiscard:
      case OpType::SpmDeallocPreserve: {
        const bool preserve = op.type == OpType::SpmDeallocPreserve;
        const uint64_t m = op.wayMask;
        if (m == 0 || (m & ~wayMap)) {
            r.err = cfp::FAULT_DEALLOC_ILLEGAL;
        } else if (preserve &&
                   (spmBacking == 0 || spmBacking % lineBytes ||
                    !inDram(spmBacking,
                            (uint64_t)popcount(wayMap) * wayBytes))) {
            r.err = cfp::FAULT_BACKING_INVALID;
        }
        if (r.err) {
            ++stats.faults;
            completeAt(clockEdge(faultLat), token, c, std::move(r));
            return true;
        }

        const uint64_t oldMap = wayMap;
        const unsigned nReturned = popcount(m);
        const uint64_t sweepCycles =
            ((uint64_t)nReturned * nSets + sweepRate - 1) / sweepRate;
        auto j = makeJoiner(token, c,
                            clockEdge(Cycles(sweepCycles) + mgmtLat));
        uint64_t slotIdx = 0;
        for (unsigned w = 0; w < nWays; ++w) {
            if (!((m >> w) & 1))
                continue;
            // Rank of w within the WAY_MAP *before* clearing.
            const unsigned rank = popcount(oldMap & ((1ULL << w) - 1));
            for (unsigned s = 0; s < nSets; ++s, ++slotIdx) {
                Line &l = line(s, w);
                if (!l.isSpm)
                    continue;   // untouched normal lines stay intact
                if (preserve && l.owner == (uint8_t)spmOwner) {
                    const Addr dst = spmBacking +
                        (uint64_t)rank * wayBytes + (uint64_t)s * lineBytes;
                    ++j->waits;
                    sendMem(dst, true, l.data.data(),
                            [this, j](PacketPtr) {
                                j->when = std::max(j->when,
                                                   clockEdge(Cycles(1)));
                                joinerRelease(j);
                            },
                            clockEdge(Cycles(slotIdx / sweepRate)));
                    ++stats.dealloc_spills;
                }
                l.valid = false;
                l.dirty = false;
                l.isSpm = false;
                l.owner = 0;
                l.data.fill(0);
            }
        }
        wayMap &= ~m;
        DPRINTF(CacheFlex, "dealloc %#x (%s) -> WAY_MAP %#x\n", m,
                preserve ? "preserve" : "discard", wayMap);
        joinerRelease(j);
        return true;
      }

      default:
        panic("not a management op");
    }
}

/* ------------------------------------------------------------------------ */
/* mem_side                                                                  */
/* ------------------------------------------------------------------------ */

void
CacheFlexL2::sendMem(Addr lineAddr, bool isWrite, const uint8_t *data,
                     std::function<void(PacketPtr)> onDone, Tick readyTick)
{
    RequestPtr req = std::make_shared<Request>(lineAddr, lineBytes, 0,
                                               requestorId);
    PacketPtr pkt = new Packet(req, isWrite ? MemCmd::WriteReq
                                            : MemCmd::ReadReq);
    pkt->allocate();
    if (isWrite)
        pkt->setData(data);
    auto *st = new MemTxn;
    st->readyTick = readyTick == MaxTick ? clockEdge(tagLat) : readyTick;
    st->onDone = std::move(onDone);
    pkt->pushSenderState(st);
    sendQueue.push_back(pkt);
    if (isWrite) {
        ++outstandingWrites;
        ++stats.mem_writes;
        stats.mem_write_bytes += lineBytes;
    } else {
        ++outstandingReads;
        ++stats.mem_reads;
        stats.mem_read_bytes += lineBytes;
    }
    trySendMem();
}

void
CacheFlexL2::trySendMem()
{
    while (!memBlocked && !sendQueue.empty()) {
        PacketPtr pkt = sendQueue.front();
        auto *st = dynamic_cast<MemTxn *>(pkt->senderState);
        panic_if(!st, "CacheFlexL2: packet without MemTxn");
        // One request per L2 cycle, and not before the op's tag phase.
        Tick ready = std::max(st->readyTick, lastSendTick == MaxTick ?
                              0 : lastSendTick + clockPeriod());
        if (ready > curTick()) {
            if (!sendEvent.scheduled())
                schedule(sendEvent, ready);
            else if (sendEvent.when() > ready)
                reschedule(sendEvent, ready);
            return;
        }
        // Same-line ordering: only read/read may overlap.
        const Addr la = pkt->getAddr();
        auto it = inFlightLines.find(la);
        if (it != inFlightLines.end() &&
            (pkt->isWrite() || it->second.writes > 0))
            return;     // retried when the conflicting response returns
        if (!memSide.sendTimingReq(pkt)) {
            memBlocked = true;
            return;
        }
        lastSendTick = curTick();
        InFlight &f = inFlightLines[la];
        if (pkt->isWrite()) ++f.writes; else ++f.reads;
        sendQueue.pop_front();
    }
}

bool
CacheFlexL2::recvMemResp(PacketPtr pkt)
{
    auto *st = dynamic_cast<MemTxn *>(pkt->popSenderState());
    panic_if(!st, "CacheFlexL2: response without MemTxn");
    const Addr la = pkt->getAddr();
    auto it = inFlightLines.find(la);
    panic_if(it == inFlightLines.end(), "response for unknown line %#x", la);
    if (pkt->isWrite()) {
        --it->second.writes;
        --outstandingWrites;
    } else {
        --it->second.reads;
        --outstandingReads;
    }
    if (it->second.reads == 0 && it->second.writes == 0)
        inFlightLines.erase(it);
    if (st->onDone)
        st->onDone(pkt);
    delete st;
    delete pkt;
    trySendMem();
    notifyRetry();
    return true;
}

void
CacheFlexL2::recvMemRetry()
{
    memBlocked = false;
    trySendMem();
}

/* ------------------------------------------------------------------------ */
/* Statistics                                                                */
/* ------------------------------------------------------------------------ */

CacheFlexL2::L2Stats::L2Stats(CacheFlexL2 &l2)
    : statistics::Group(&l2),
      ADD_STAT(cache_reads, statistics::units::Count::get(),
               "CACHE_RD ops executed (normal cache reads)"),
      ADD_STAT(cache_writes, statistics::units::Count::get(),
               "CACHE_WR ops executed (normal cache writes)"),
      ADD_STAT(cache_hits, statistics::units::Count::get(),
               "Normal cache tag hits (incl. hits on lines being filled)"),
      ADD_STAT(cache_misses, statistics::units::Count::get(),
               "Normal cache misses (allocate in non-SPM ways)"),
      ADD_STAT(cache_dirty_evictions, statistics::units::Count::get(),
               "Dirty victims written back on cache misses"),
      ADD_STAT(spm_loads, statistics::units::Count::get(),
               "Successful SPM_LD ops"),
      ADD_STAT(spm_stores, statistics::units::Count::get(),
               "Successful SPM_ST ops"),
      ADD_STAT(spm_cp_ops, statistics::units::Count::get(),
               "Successful SPM_CP ops"),
      ADD_STAT(spm_wb_ops, statistics::units::Count::get(),
               "Successful SPM_WB ops"),
      ADD_STAT(conv_clean, statistics::units::Count::get(),
               "First-touch conversions without writeback"),
      ADD_STAT(conv_dirty, statistics::units::Count::get(),
               "First-touch conversions with dirty writeback"),
      ADD_STAT(dealloc_spills, statistics::units::Count::get(),
               "X slots spilled by SPM_DEALLOC_PRESERVE"),
      ADD_STAT(spm_bytes_transferred, statistics::units::Byte::get(),
               "Bytes moved by SPM_LD/ST/CP/WB"),
      ADD_STAT(mem_read_bytes, statistics::units::Byte::get(),
               "Bytes read from memory over mem_side"),
      ADD_STAT(mem_write_bytes, statistics::units::Byte::get(),
               "Bytes written to memory over mem_side"),
      ADD_STAT(mem_reads, statistics::units::Count::get(),
               "Read packets sent over mem_side"),
      ADD_STAT(mem_writes, statistics::units::Count::get(),
               "Write packets sent over mem_side"),
      ADD_STAT(faults, statistics::units::Count::get(),
               "Ops that raised spm_fault / address faults"),
      ADD_STAT(mshr_coalesced, statistics::units::Count::get(),
               "Cache accesses merged into an in-flight fill"),
      ADD_STAT(stall_events, statistics::units::Count::get(),
               "Issue attempts rejected for resources or hazards"),
      ADD_STAT(spm_cp_l2_hits, statistics::units::Count::get(),
               "SPM_CP sources served from a normal L2 line"),
      ADD_STAT(spm_wb_l2_hits, statistics::units::Count::get(),
               "SPM_WB destinations updated in a normal L2 line"),
      ADD_STAT(cache_miss_rate, statistics::units::Ratio::get(),
               "cache_misses / (cache_reads + cache_writes)")
{
    cache_miss_rate = cache_misses / (cache_reads + cache_writes);
}

} // namespace gem5
