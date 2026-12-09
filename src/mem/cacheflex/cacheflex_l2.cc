#include "mem/cacheflex/cacheflex_l2.hh"

#include <algorithm>
#include <bit>
#include <cstring>

#include "base/logging.hh"
#include "base/trace.hh"
#include "debug/CacheFlex.hh"
#include "sim/system.hh"

namespace gem5
{

using namespace cacheflex;

CacheFlexL2::CacheFlexL2(const Params &p)
    : ClockedObject(p),
      vlen(p.vlen_bits),
      tagLat(p.tag_latency), dataLat(p.data_latency), spmLat(p.spm_latency),
      checkLat(p.check_latency), mgmtLat(p.mgmt_latency),
      sweepPerSet(p.sweep_cycles_per_set),
      maxInflight(p.max_inflight), writeBufferMax(p.write_buffer),
      requestorId(p.system->getRequestorId(this)),
      memPort(name() + ".mem_side", *this),
      lines(NUM_SETS), plru(NUM_SETS, 0), busySet(NUM_SETS, 0),
      sendEvent([this] { processSendEvent(); }, name() + ".sendEvent"),
      stats(*this)
{
    fatal_if(vlen != 256 && vlen != 512 && vlen != 1024,
             "CacheFlexL2: vlen_bits must be 256, 512 or 1024 (got %u)", vlen);
    bool known = false;
    for (unsigned v : cf_params::VLEN_PROFILES)
        known |= (v == vlen);
    fatal_if(!known, "vlen_bits %u not in registry profiles", vlen);
    fatal_if(maxInflight == 0, "max_inflight must be >= 1");
    static_assert(cf_params::L2_SETS * cf_params::L2_WAYS *
                  cf_params::L2_LINE_BYTES == cf_params::L2_SIZE_BYTES,
                  "registry geometry is inconsistent");
    static_assert(cf_params::L2_WAYS == 8, "tree-PLRU assumes 8 ways");

    const statistics::Scalar *ctrs[] = {
        &stats.cache_reads, &stats.cache_writes, &stats.cache_hits,
        &stats.cache_misses, &stats.cache_dirty_evictions, &stats.spm_loads,
        &stats.spm_stores, &stats.spm_cp_ops, &stats.spm_wb_ops,
        &stats.conv_clean, &stats.conv_dirty, &stats.dealloc_spills};
    static_assert(sizeof(ctrs) / sizeof(ctrs[0]) == cf_params::NUM_COUNTERS);
    for (int i = 0; i < cf_params::NUM_COUNTERS; i++) {
        fatal_if(ctrs[i]->name() != cf_params::COUNTERS[i],
                 "stat %s does not match registry counter %s",
                 ctrs[i]->name(), cf_params::COUNTERS[i]);
        ctrTable.emplace_back(cf_params::COUNTERS[i], ctrs[i]);
    }
}

CacheFlexL2::CFStats::CFStats(CacheFlexL2 &l2)
    : statistics::Group(&l2),
      ADD_STAT(cache_reads, statistics::units::Count::get(),
               "CACHE_RD operations"),
      ADD_STAT(cache_writes, statistics::units::Count::get(),
               "CACHE_WR operations"),
      ADD_STAT(cache_hits, statistics::units::Count::get(),
               "CACHE_RD/WR hits (normal lines only)"),
      ADD_STAT(cache_misses, statistics::units::Count::get(),
               "CACHE_RD/WR misses"),
      ADD_STAT(cache_dirty_evictions, statistics::units::Count::get(),
               "Dirty victims written back on cache misses"),
      ADD_STAT(spm_loads, statistics::units::Count::get(),
               "Retired SPM_LD"),
      ADD_STAT(spm_stores, statistics::units::Count::get(),
               "Retired SPM_ST"),
      ADD_STAT(spm_cp_ops, statistics::units::Count::get(),
               "Retired SPM_CP"),
      ADD_STAT(spm_wb_ops, statistics::units::Count::get(),
               "Retired SPM_WB"),
      ADD_STAT(conv_clean, statistics::units::Count::get(),
               "First-touch conversions without writeback"),
      ADD_STAT(conv_dirty, statistics::units::Count::get(),
               "First-touch conversions with dirty writeback"),
      ADD_STAT(dealloc_spills, statistics::units::Count::get(),
               "64 B SPM slots spilled by SPM_DEALLOC_PRESERVE"),
      ADD_STAT(spm_bytes_transferred, statistics::units::Byte::get(),
               "Bytes moved by retired SPM_LD/ST/CP/WB"),
      ADD_STAT(mem_read_bytes, statistics::units::Byte::get(),
               "Bytes read from backing memory over mem_side"),
      ADD_STAT(mem_write_bytes, statistics::units::Byte::get(),
               "Bytes written to backing memory over mem_side"),
      ADD_STAT(op_faults, statistics::units::Count::get(),
               "Ops that raised an SPM fault (not retired)"),
      ADD_STAT(cache_miss_rate, statistics::units::Ratio::get(),
               "cache_misses / (cache_hits + cache_misses)",
               cache_misses / (cache_hits + cache_misses))
{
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
    fatal_if(!memPort.isConnected(), "CacheFlexL2.mem_side not connected");
}

void
CacheFlexL2::setCallbacks(DoneCb done, RetryCb retry)
{
    doneCb = std::move(done);
    retryCb = std::move(retry);
}

std::vector<std::pair<std::string, uint64_t>>
CacheFlexL2::counterValues() const
{
    std::vector<std::pair<std::string, uint64_t>> v;
    for (auto &[n, s] : ctrTable)
        v.emplace_back(n, (uint64_t)s->value());
    return v;
}

std::vector<std::pair<std::string, uint64_t>>
CacheFlexL2::extraValues() const
{
    return {{"spm_bytes_transferred",
             (uint64_t)stats.spm_bytes_transferred.value()},
            {"mem_read_bytes", (uint64_t)stats.mem_read_bytes.value()},
            {"mem_write_bytes", (uint64_t)stats.mem_write_bytes.value()},
            {"op_faults", (uint64_t)stats.op_faults.value()}};
}

// ------------------------------------------------------------ functional

int
CacheFlexL2::lookup(unsigned set, uint64_t lineAddr) const
{
    // Hits ignore converted (X) lines; un-converted lines that sit in SPM
    // ways stay hittable until first touch.
    for (unsigned w = 0; w < NUM_WAYS; w++) {
        const Line &l = lines[set][w];
        if (l.valid && !l.isSpm && l.lineAddr == lineAddr)
            return w;
    }
    return -1;
}

void
CacheFlexL2::plruTouch(unsigned set, unsigned way)
{
    // 7-bit tree; bit = 0 -> next victim is in the left half.
    unsigned node = 0, lo = 0, hi = NUM_WAYS;
    uint8_t &b = plru[set];
    while (hi - lo > 1) {
        unsigned mid = (lo + hi) / 2;
        if (way < mid) {
            b |= (1u << node);        // point away: right
            node = 2 * node + 1;
            hi = mid;
        } else {
            b &= ~(1u << node);       // point away: left
            node = 2 * node + 2;
            lo = mid;
        }
    }
}

unsigned
CacheFlexL2::pickVictim(unsigned set) const
{
    const unsigned elig = (~wayMap) & 0xFF;
    panic_if(elig == 0, "no normal cache way available");
    // Prefer an invalid normal way (lowest index).
    for (unsigned w = 0; w < NUM_WAYS; w++) {
        if (!(elig & (1u << w)))
            continue;
        panic_if(lines[set][w].isSpm, "X line in a non-SPM way");
        if (!lines[set][w].valid)
            return w;
    }
    // Masked tree-PLRU walk restricted to ways with WAY_MAP[w] == 0.
    unsigned node = 0, lo = 0, hi = NUM_WAYS;
    const uint8_t b = plru[set];
    auto any = [&](unsigned l, unsigned h) {
        unsigned m = ((1u << h) - 1) & ~((1u << l) - 1);
        return (elig & m) != 0;
    };
    while (hi - lo > 1) {
        unsigned mid = (lo + hi) / 2;
        bool right = (b >> node) & 1;
        if (right && !any(mid, hi))
            right = false;
        else if (!right && !any(lo, mid))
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

unsigned
CacheFlexL2::wayRank(unsigned way) const
{
    return std::popcount((unsigned)(wayMap & ((1u << way) - 1)));
}

bool
CacheFlexL2::slotLoc(uint64_t spmOff, unsigned &way, unsigned &set) const
{
    uint64_t rank = spmOff / WAY_BYTES;
    set = (spmOff % WAY_BYTES) / LINE;
    unsigned r = 0;
    for (unsigned w = 0; w < NUM_WAYS; w++) {
        if (wayMap & (1u << w)) {
            if (r == rank) {
                way = w;
                return true;
            }
            r++;
        }
    }
    return false;
}

int
CacheFlexL2::checkSpmData(const Op &op, unsigned span) const
{
    // Check order frozen in the registry: NOT_ENABLED, MISALIGNED,
    // OUT_OF_BOUNDS -- over the whole span, before any side effect.
    if (!spmEnable)
        return cf_params::FAULT_NOT_ENABLED;
    if (op.spmOff % span)
        return cf_params::FAULT_MISALIGNED;
    if (op.type == OpType::SpmCp || op.type == OpType::SpmWb) {
        if (op.bytes != cf_params::BRIDGE_BYTES ||
            op.addr % cf_params::BRIDGE_BYTES)
            return cf_params::FAULT_MISALIGNED;
    }
    const uint64_t cap = (uint64_t)std::popcount((unsigned)wayMap) *
                         WAY_BYTES;
    if (op.spmOff < spmBase || op.spmOff + span > spmBound ||
        op.spmOff + span > cap)
        return cf_params::FAULT_OUT_OF_BOUNDS;
    return 0;
}

bool
CacheFlexL2::touchSlot(unsigned way, unsigned set, Tick memWhen)
{
    Line &l = lines[set][way];
    if (l.isSpm && l.owner == ownerId)
        return false;
    if (l.valid && !l.isSpm && l.dirty) {
        sendMem(true, l.lineAddr * LINE, l.data.data(), memWhen, nullptr);
        stats.conv_dirty++;
        DPRINTF(CacheFlex, "conv_dirty way %u set %u (wb %#x)\n", way, set,
                l.lineAddr * LINE);
    } else {
        stats.conv_clean++;
        DPRINTF(CacheFlex, "conv_clean way %u set %u\n", way, set);
    }
    l.valid = false;
    l.dirty = false;
    l.isSpm = true;
    l.owner = ownerId;
    l.lineAddr = 0;
    l.data.fill(0);
    return true;
}

void
CacheFlexL2::updateResidentCopy(uint64_t addr, const uint8_t *data)
{
    int w = lookup(setOf(addr), addr / LINE);
    if (w >= 0) {
        Line &l = lines[setOf(addr)][w];
        memcpy(l.data.data(), data, LINE);
        l.dirty = false;   // memory now holds exactly this line
    }
}

// ----------------------------------------------------------------- issue

bool
CacheFlexL2::tryIssue(const Op &op)
{
    flushDueSends();
    if (globalBusy || inflight >= maxInflight)
        return false;
    const bool mgmt = op.type == OpType::SpmConfig ||
                      op.type == OpType::SpmAlloc ||
                      op.type == OpType::SpmDeallocDiscard ||
                      op.type == OpType::SpmDeallocPreserve;
    if (mgmt && inflight > 0)
        return false;
    if (!mgmt && writesOutstanding >= writeBufferMax)
        return false;

    // Determine the L2 sets the op touches (legality only depends on SPM
    // control state, which cannot change while non-mgmt ops are in flight).
    std::vector<unsigned> sets;
    switch (op.type) {
      case OpType::CacheRd:
      case OpType::CacheWr:
        sets.push_back(setOf(op.addr));
        break;
      case OpType::SpmLd:
      case OpType::SpmSt:
        if (checkSpmData(op, spanBytes()) == 0) {
            unsigned n = spanBytes() > LINE ? spanBytes() / LINE : 1;
            uint64_t first = op.spmOff / LINE * LINE;
            for (unsigned i = 0; i < n; i++) {
                unsigned w = 0, s = 0;
                bool ok = slotLoc(first + i * LINE, w, s);
                panic_if(!ok, "slotLoc failed after bounds check");
                sets.push_back(s);
            }
        }
        break;
      case OpType::SpmCp:
      case OpType::SpmWb:
        if (checkSpmData(op, cf_params::BRIDGE_BYTES) == 0) {
            unsigned w = 0, s = 0;
            bool ok = slotLoc(op.spmOff, w, s);
            panic_if(!ok, "slotLoc failed after bounds check");
            sets.push_back(s);
            sets.push_back(setOf(op.addr));
        }
        break;
      default:
        break;
    }
    bool busy = false;
    for (unsigned s : sets)
        busy |= busySet[s] != 0;
    if (busy) {
        // MSHR merge: a CACHE op to the line currently being filled.
        auto it = (op.type == OpType::CacheRd || op.type == OpType::CacheWr)
            ? fillMap.find(op.addr / LINE) : fillMap.end();
        if (it == fillMap.end())
            return false;
        OpCtx *prim = it->second;
        OpCtx *sec = new OpCtx;
        sec->op = op;
        if (op.type == OpType::CacheRd)
            stats.cache_reads++;
        else
            stats.cache_writes++;
        stats.cache_hits++;   // sequentially, the line is resident
        plruTouch(setOf(op.addr), prim->fillWay);
        prim->secondaries.push_back(sec);
        inflight++;
        DPRINTF(CacheFlex, "merge seq %llu into fill of %#x\n",
                (unsigned long long)op.seq, op.addr / LINE * LINE);
        return true;
    }

    OpCtx *ctx = new OpCtx;
    ctx->op = op;
    ctx->sets = sets;
    ctx->global = mgmt;
    if (mgmt)
        globalBusy = true;
    inflight++;
    DPRINTF(CacheFlex, "accept seq %llu %s\n", (unsigned long long)op.seq,
            opName(op.type));
    execute(ctx);
    return true;
}

void
CacheFlexL2::execute(OpCtx *ctx)
{
    switch (ctx->op.type) {
      case OpType::CacheRd:
      case OpType::CacheWr: execCache(ctx); break;
      case OpType::SpmLd:
      case OpType::SpmSt: execSpmLdSt(ctx); break;
      case OpType::SpmCp: execSpmCp(ctx); break;
      case OpType::SpmWb: execSpmWb(ctx); break;
      case OpType::SpmConfig: execConfig(ctx); break;
      case OpType::SpmAlloc: execAlloc(ctx); break;
      case OpType::SpmDeallocDiscard:
      case OpType::SpmDeallocPreserve: execDealloc(ctx); break;
      default: panic("bad op");
    }
}

void
CacheFlexL2::execCache(OpCtx *ctx)
{
    const Op &op = ctx->op;
    const bool isRd = op.type == OpType::CacheRd;
    const unsigned set = setOf(op.addr);
    const uint64_t la = op.addr / LINE;
    const unsigned off = op.addr % LINE;
    panic_if(op.size == 0 || off + op.size > LINE, "bad cache access size");

    if (isRd)
        stats.cache_reads++;
    else
        stats.cache_writes++;

    int w = lookup(set, la);
    if (w >= 0) {
        stats.cache_hits++;
        plruTouch(set, w);
        Line &l = lines[set][w];
        if (isRd) {
            ctx->res.rdata.assign(l.data.begin() + off,
                                  l.data.begin() + off + op.size);
        } else {
            for (unsigned i = 0; i < op.size; i++)
                if (op.wmask[i])
                    l.data[off + i] = op.wdata[i];
            l.dirty = true;
        }
        finishAt(ctx, clockEdge(tagLat + dataLat));
        return;
    }

    stats.cache_misses++;
    const Tick memWhen = clockEdge(tagLat);
    unsigned v = pickVictim(set);
    Line &l = lines[set][v];
    if (l.valid && l.dirty) {
        stats.cache_dirty_evictions++;
        sendMem(true, l.lineAddr * LINE, l.data.data(), memWhen, nullptr);
    }
    l.lineAddr = la;
    l.valid = true;
    l.dirty = false;
    l.isSpm = false;
    l.data.fill(0);
    plruTouch(set, v);

    bool fullLine = !isRd && op.size == LINE &&
        std::all_of(op.wmask.begin(), op.wmask.end(), [](uint8_t m) {
            return m != 0; });
    if (fullLine) {
        std::copy(op.wdata.begin(), op.wdata.end(), l.data.begin());
        l.dirty = true;
        finishAt(ctx, clockEdge(tagLat + dataLat));
        return;
    }
    Line *lp = &l;
    ctx->isFill = true;
    ctx->fillLine = la;
    ctx->fillWay = v;
    fillMap[la] = ctx;
    ctx->onRead = [this, ctx, lp](const uint8_t *d) {
        memcpy(lp->data.data(), d, LINE);
        // primary first, then merged secondaries, in acceptance order
        unsigned k = 0;
        auto apply = [&](OpCtx *c) {
            const Op &o = c->op;
            const unsigned off = o.addr % LINE;
            if (o.type == OpType::CacheRd) {
                c->res.rdata.assign(lp->data.begin() + off,
                                    lp->data.begin() + off + o.size);
            } else {
                for (unsigned i = 0; i < o.size; i++)
                    if (o.wmask[i])
                        lp->data[off + i] = o.wdata[i];
                lp->dirty = true;
            }
            finishAt(c, clockEdge(dataLat + Cycles(k++)));
        };
        apply(ctx);
        for (OpCtx *sec : ctx->secondaries)
            apply(sec);
        ctx->secondaries.clear();
        fillMap.erase(ctx->fillLine);
    };
    sendMem(false, la * LINE, nullptr, memWhen, ctx);
}

void
CacheFlexL2::execSpmLdSt(OpCtx *ctx)
{
    const Op &op = ctx->op;
    const bool isLd = op.type == OpType::SpmLd;
    const unsigned span = spanBytes();
    int err = checkSpmData(op, span);
    if (err) {
        ctx->res.err = err;
        stats.op_faults++;
        finishAt(ctx, clockEdge(checkLat));
        return;
    }
    const unsigned nslots = span > LINE ? span / LINE : 1;
    const uint64_t first = op.spmOff / LINE * LINE;
    const unsigned inLine = op.spmOff % LINE;   // 0 or 32 at VLEN=256
    bool conv = false;
    const Tick memWhen = clockEdge(tagLat);
    for (unsigned i = 0; i < nslots; i++) {
        unsigned w = 0, s = 0;
        slotLoc(first + i * LINE, w, s);
        conv |= touchSlot(w, s, memWhen);
    }
    if (isLd)
        ctx->res.rdata.resize(span);
    for (unsigned i = 0; i < nslots; i++) {
        unsigned w = 0, s = 0;
        slotLoc(first + i * LINE, w, s);
        Line &l = lines[s][w];
        unsigned n = std::min<unsigned>(span, LINE);
        if (isLd)
            memcpy(ctx->res.rdata.data() + i * LINE, l.data.data() + inLine,
                   n);
        else
            memcpy(l.data.data() + inLine, op.wdata.data() + i * LINE, n);
    }
    if (isLd)
        stats.spm_loads++;
    else
        stats.spm_stores++;
    stats.spm_bytes_transferred += span;
    Cycles lat = spmLat + Cycles(nslots - 1) + (conv ? tagLat : Cycles(0));
    finishAt(ctx, clockEdge(lat));
}

void
CacheFlexL2::execSpmCp(OpCtx *ctx)
{
    const Op &op = ctx->op;
    int err = checkSpmData(op, cf_params::BRIDGE_BYTES);
    if (err) {
        ctx->res.err = err;
        stats.op_faults++;
        finishAt(ctx, clockEdge(checkLat));
        return;
    }
    unsigned w = 0, s = 0;
    slotLoc(op.spmOff, w, s);
    const Tick memWhen = clockEdge(tagLat);
    // Conversion of the destination slot happens before the data op: if
    // the source line itself sits un-converted in that slot and is dirty, it
    // is written back first and then re-read from memory below.
    touchSlot(w, s, memWhen);
    Line *slot = &lines[s][w];
    stats.spm_cp_ops++;
    stats.spm_bytes_transferred += cf_params::BRIDGE_BYTES;

    int sw = lookup(setOf(op.addr), op.addr / LINE);
    if (sw >= 0) {
        // Newest data is in a normal L2 way (dirty or clean): no allocation.
        memcpy(slot->data.data(), lines[setOf(op.addr)][sw].data.data(),
               LINE);
        finishAt(ctx, clockEdge(tagLat + dataLat + spmLat));
        return;
    }
    ctx->onRead = [this, ctx, slot](const uint8_t *d) {
        memcpy(slot->data.data(), d, LINE);
        finishAt(ctx, clockEdge(spmLat));
    };
    sendMem(false, op.addr, nullptr, memWhen, ctx);
}

void
CacheFlexL2::execSpmWb(OpCtx *ctx)
{
    const Op &op = ctx->op;
    int err = checkSpmData(op, cf_params::BRIDGE_BYTES);
    if (err) {
        ctx->res.err = err;
        stats.op_faults++;
        finishAt(ctx, clockEdge(checkLat));
        return;
    }
    unsigned w = 0, s = 0;
    slotLoc(op.spmOff, w, s);
    // The conversion writeback (if any) must reach memory before the SPM_WB
    // write: the slot may hold the very line SPM_WB targets.
    const Tick memWhen = clockEdge(tagLat);
    bool conv = touchSlot(w, s, memWhen);
    const Line &slot = lines[s][w];
    sendMem(true, op.addr, slot.data.data(), memWhen, nullptr);
    updateResidentCopy(op.addr, slot.data.data());
    stats.spm_wb_ops++;
    stats.spm_bytes_transferred += cf_params::BRIDGE_BYTES;
    finishAt(ctx, clockEdge(spmLat + tagLat + (conv ? tagLat : Cycles(0))));
}

void
CacheFlexL2::execConfig(OpCtx *ctx)
{
    const Op &op = ctx->op;
    if (op.hasBacking) backingBase = op.backing;
    if (op.hasBase) spmBase = op.base;
    if (op.hasBound) spmBound = op.bound;
    if (op.hasOwner) ownerId = (uint8_t)op.owner;
    spmEnable = op.hasEnable ? op.enable : true;
    DPRINTF(CacheFlex, "SPM_CONFIG en %d owner %u base %#x bound %#x "
            "backing %#x\n", spmEnable, ownerId, spmBase, spmBound,
            backingBase);
    finishAt(ctx, clockEdge(mgmtLat));
}

void
CacheFlexL2::execAlloc(OpCtx *ctx)
{
    const uint64_t m = ctx->op.wayMask;
    const uint64_t all = (1ull << NUM_WAYS) - 1;
    bool legal = m != 0 && m <= all && (m & wayMap) == 0 &&
                 (uint64_t)std::popcount((unsigned)(wayMap | m)) <=
                     cf_params::L2_MAX_SPM_WAYS;
    if (!legal) {
        ctx->res.err = cf_params::FAULT_ILLEGAL_BITMAP;
        stats.op_faults++;
    } else {
        wayMap |= (uint8_t)m;   // no bulk flush: lazy conversion on touch
    }
    ctx->res.hasRd = true;
    ctx->res.rd = wayMap;
    finishAt(ctx, clockEdge(legal ? mgmtLat : checkLat));
}

void
CacheFlexL2::execDealloc(OpCtx *ctx)
{
    const bool preserve = ctx->op.type == OpType::SpmDeallocPreserve;
    const uint64_t m = ctx->op.wayMask;
    const uint64_t all = (1ull << NUM_WAYS) - 1;
    ctx->res.hasRd = true;
    ctx->res.rd = 0;
    if (m == 0 || m > all || (m & ~(uint64_t)wayMap) != 0) {
        ctx->res.err = cf_params::FAULT_ILLEGAL_BITMAP;
        stats.op_faults++;
        finishAt(ctx, clockEdge(checkLat));
        return;
    }
    if (preserve) {
        // Validate the backing pointer for every possible target first
        // (zero side effects on failure).
        unsigned maxRank = 0;
        for (unsigned w = 0; w < NUM_WAYS; w++)
            if (m & (1u << w))
                maxRank = std::max(maxRank, wayRank(w));
        const uint64_t end = (uint64_t)(maxRank + 1) * WAY_BYTES;
        bool ok = backingBase != 0 && backingBase % LINE == 0 &&
                  backingBase >= physBase() &&
                  backingBase - physBase() + end <= memSize();
        if (!ok) {
            ctx->res.err = cf_params::FAULT_BACKING_INVALID;
            stats.op_faults++;
            finishAt(ctx, clockEdge(checkLat));
            return;
        }
    }
    const Tick memWhen = clockEdge(tagLat);
    uint64_t spills = 0;
    for (unsigned w = 0; w < NUM_WAYS; w++) {
        if (!(m & (1u << w)))
            continue;
        const uint64_t rankBase = (uint64_t)wayRank(w) * WAY_BYTES;
        for (unsigned s = 0; s < NUM_SETS; s++) {
            Line &l = lines[s][w];
            if (!l.isSpm)
                continue;   // un-converted normal lines survive
            if (preserve && l.owner == ownerId) {
                uint64_t dst = backingBase + rankBase + (uint64_t)s * LINE;
                ctx->pendingWrites++;
                sendMem(true, dst, l.data.data(), memWhen, ctx);
                updateResidentCopy(dst, l.data.data());
                stats.dealloc_spills++;
                spills++;
            }
            l.valid = false;
            l.dirty = false;
            l.isSpm = false;
            l.owner = 0;
            l.lineAddr = 0;
            l.data.fill(0);
        }
    }
    wayMap &= (uint8_t)~m;
    ctx->res.rd = spills;
    DPRINTF(CacheFlex, "dealloc mask %#x preserve %d spills %llu\n",
            (unsigned)m, preserve, (unsigned long long)spills);
    ctx->sweepDone = false;
    Cycles sweep(sweepPerSet * NUM_SETS * std::popcount((unsigned)m));
    schedule(new EventFunctionWrapper([this, ctx] {
                 ctx->sweepDone = true;
                 maybeFinishDealloc(ctx);
             }, name() + ".sweepDone", true),
             clockEdge(sweep));
}

void
CacheFlexL2::maybeFinishDealloc(OpCtx *ctx)
{
    if (ctx->sweepDone && ctx->pendingWrites == 0 && !ctx->finishing)
        finishAt(ctx, clockEdge());
}

void
CacheFlexL2::finishAt(OpCtx *ctx, Tick when)
{
    panic_if(ctx->finishing, "op finished twice");
    ctx->finishing = true;
    schedule(new EventFunctionWrapper([this, ctx] { complete(ctx); },
                                      name() + ".complete", true),
             std::max(when, curTick()));
}

void
CacheFlexL2::lockSets(OpCtx *ctx)
{
    panic_if(ctx->locked, "double lock");
    ctx->locked = true;
    for (unsigned s : ctx->sets)
        busySet[s]++;
}

void
CacheFlexL2::unlockSets(OpCtx *ctx)
{
    if (!ctx->locked)
        return;
    ctx->locked = false;
    for (unsigned s : ctx->sets)
        busySet[s]--;
}

void
CacheFlexL2::complete(OpCtx *ctx)
{
    panic_if(ctx->locked, "op completed while holding set locks");
    if (ctx->global)
        globalBusy = false;
    inflight--;
    uint64_t seq = ctx->op.seq;
    Result res = std::move(ctx->res);
    delete ctx;
    if (doneCb)
        doneCb(seq, std::move(res));
    if (retryCb)
        retryCb();
    checkIdle();
}

// ------------------------------------------------------------ memory side

void
CacheFlexL2::sendMem(bool isWrite, uint64_t traceAddr, const uint8_t *data,
                     Tick when, OpCtx *ctx)
{
    fatal_if(traceAddr % LINE, "unaligned memory request %#x", traceAddr);
    fatal_if(traceAddr < physBase() || traceAddr - physBase() + LINE >
             memSize(),
             "address %#x outside the modelled memory [%#x, %#x)",
             traceAddr, physBase(), physBase() + memSize());
    const Addr memAddr = traceAddr - physBase();
    RequestPtr req = std::make_shared<Request>(memAddr, LINE, 0,
                                               requestorId);
    PacketPtr pkt = new Packet(req, isWrite ? MemCmd::WriteReq
                                            : MemCmd::ReadReq);
    pkt->allocate();
    if (isWrite) {
        pkt->setData(data);
        writesOutstanding++;
        stats.mem_write_bytes += LINE;
    } else {
        readsOutstanding++;
        stats.mem_read_bytes += LINE;
        panic_if(!ctx, "untracked read");
        lockSets(ctx);   // released when the data returns
    }
    pkt->pushSenderState(new MemSenderState(ctx));
    pendingSends.emplace(when, pkt);
    Tick first = pendingSends.begin()->first;
    if (!sendEvent.scheduled())
        schedule(sendEvent, std::max(first, curTick()));
    else if (sendEvent.when() > first)
        reschedule(sendEvent, std::max(first, curTick()));
}

void
CacheFlexL2::flushDueSends()
{
    bool moved = false;
    while (!pendingSends.empty() &&
           pendingSends.begin()->first <= curTick()) {
        memQueue.push_back(pendingSends.begin()->second);
        pendingSends.erase(pendingSends.begin());
        moved = true;
    }
    if (moved)
        trySend();
}

void
CacheFlexL2::processSendEvent()
{
    flushDueSends();
    if (!pendingSends.empty() && !sendEvent.scheduled())
        schedule(sendEvent, pendingSends.begin()->first);
}

void
CacheFlexL2::trySend()
{
    while (!memQueue.empty() && !waitingRetry) {
        if (memPort.sendTimingReq(memQueue.front()))
            memQueue.pop_front();
        else
            waitingRetry = true;
    }
}

void
CacheFlexL2::recvReqRetry()
{
    waitingRetry = false;
    trySend();
}

bool
CacheFlexL2::recvTimingResp(PacketPtr pkt)
{
    auto *ss = safe_cast<MemSenderState *>(pkt->popSenderState());
    OpCtx *ctx = ss->ctx;
    delete ss;
    if (pkt->isRead()) {
        readsOutstanding--;
        panic_if(!ctx || !ctx->onRead, "read response without consumer");
        ctx->onRead(pkt->getConstPtr<uint8_t>());
        unlockSets(ctx);
        if (retryCb)
            retryCb();
    } else {
        writesOutstanding--;
        if (ctx) {
            ctx->pendingWrites--;
            maybeFinishDealloc(ctx);
        }
        if (retryCb)
            retryCb();
    }
    delete pkt;
    checkIdle();
    return true;
}

bool
CacheFlexL2::isIdle() const
{
    return inflight == 0 && pendingSends.empty() && memQueue.empty() &&
           readsOutstanding == 0 && writesOutstanding == 0;
}

void
CacheFlexL2::notifyWhenIdle(std::function<void()> cb)
{
    idleCbs.push_back(std::move(cb));
    checkIdle();
}

void
CacheFlexL2::checkIdle()
{
    if (idleCbs.empty() || !isIdle())
        return;
    auto cbs = std::move(idleCbs);
    idleCbs.clear();
    for (auto &cb : cbs)
        schedule(new EventFunctionWrapper(cb, name() + ".idle", true),
                 curTick());
}

} // namespace gem5
