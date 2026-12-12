// SPDX-License-Identifier: BSD-3-Clause
#include "mem/cacheflex/trace_driver.hh"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>

#include "base/logging.hh"
#include "base/trace.hh"
#include "cf_params.h"  // generated from contracts/interface_registry.json
#include "debug/CacheFlex.hh"
#include "sim/sim_exit.hh"

namespace gem5
{

namespace cf = ::cacheflex;
using namespace cacheflex_model;

namespace
{

const std::set<std::string> kAllowedKeys = {
    "op", "addr", "size", "wdata", "wstrb", "spm_off", "src_addr",
    "dst_addr", "bytes", "way_mask", "sel", "value", "base", "bound",
    "backing_base", "enable", "owner_id", "policy", "way_map", "seed",
    "dep", "nohash", "expect_err", "expect_rdata", "expect_rd",
    // free-form annotations, ignored
    "note", "phase", "tag", "comment"};

uint64_t
splitmix(uint64_t z)
{
    z += 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

std::vector<uint8_t>
patternBytes(uint64_t key, unsigned n)
{
    std::vector<uint8_t> v(n);
    for (unsigned i = 0; i < n; i += 8) {
        const uint64_t z = splitmix(key + i);
        std::memcpy(&v[i], &z, std::min(8u, n - i));
    }
    return v;
}

std::string
hexOf(const std::vector<uint8_t> &b)
{
    // little-endian byte vector -> "0x" + most-significant byte first
    static const char *d = "0123456789abcdef";
    std::string s = "0x";
    for (size_t i = b.size(); i-- > 0;) {
        s += d[b[i] >> 4];
        s += d[b[i] & 15];
    }
    return s;
}

} // anonymous namespace

CacheFlexTraceDriver::CacheFlexTraceDriver(const Params &p)
    : ClockedObject(p),
      l2(p.l2),
      traceFile(p.trace_file),
      receiptFile(p.receipt_file),
      mode(p.mode),
      memMode(p.mem_mode),
      workload(p.workload),
      maxInflight(p.max_inflight),
      issueEvent([this] { issue(); }, name() + ".issue")
{
    fatal_if(mode != "BL" && mode != "CF", "mode must be BL or CF");
    fatal_if(maxInflight == 0, "max_inflight must be > 0");
}

void
CacheFlexTraceDriver::init()
{
    ClockedObject::init();
    l2->setClient(this);
    loadTrace();
}

void
CacheFlexTraceDriver::startup()
{
    scheduleIssue(clockEdge());
}

// ---------------------------------------------------------------- parsing

CacheFlexTraceDriver::CfOp
CacheFlexTraceDriver::parseOp(const std::map<std::string, JsonValue> &m,
                              unsigned lineNo, uint64_t seq) const
{
    auto where = [&]() {
        return traceFile + ":" + std::to_string(lineNo);
    };
    auto has = [&](const char *k) { return m.count(k) != 0; };
    auto u64 = [&](const char *k) -> uint64_t {
        const JsonValue &v = m.at(k);
        const char *s = v.text.c_str();
        char *end = nullptr;
        uint64_t x = 0;
        if (v.kind == JsonValue::String) {
            errno = 0;
            x = std::strtoull(s, &end, 0);
        } else if (v.kind == JsonValue::Number && v.text[0] != '-') {
            errno = 0;
            x = std::strtoull(s, &end, 10);
        } else if (v.kind == JsonValue::Bool) {
            return v.boolean ? 1 : 0;
        } else {
            fatal("%s: '%s' must be an unsigned integer", where(), k);
        }
        fatal_if(!end || *end || errno, "%s: bad integer '%s' for '%s'",
                 where(), v.text, k);
        return x;
    };
    auto bytesOf = [&](const char *k) -> std::vector<uint8_t> {
        const JsonValue &v = m.at(k);
        fatal_if(v.kind != JsonValue::String, "%s: '%s' must be a hex string",
                 where(), k);
        std::string h = v.text;
        if (h.rfind("0x", 0) == 0 || h.rfind("0X", 0) == 0)
            h = h.substr(2);
        fatal_if(h.empty(), "%s: empty hex for '%s'", where(), k);
        if (h.size() % 2)
            h = "0" + h;
        std::vector<uint8_t> b(h.size() / 2);
        for (size_t i = 0; i < b.size(); ++i) {
            const std::string pair = h.substr(h.size() - 2 * (i + 1), 2);
            char *end = nullptr;
            b[i] = uint8_t(std::strtoul(pair.c_str(), &end, 16));
            fatal_if(*end, "%s: bad hex digit in '%s'", where(), k);
        }
        return b;
    };
    auto strobeOf = [&](const char *k, unsigned n) -> std::vector<uint8_t> {
        std::vector<uint8_t> s(n, 1);
        if (!has(k))
            return s;
        std::vector<uint8_t> b;
        if (m.at(k).kind == JsonValue::Number) {
            uint64_t x = u64(k);
            for (unsigned i = 0; i < 8; ++i)
                b.push_back(uint8_t(x >> (8 * i)));
        } else {
            b = bytesOf(k);
        }
        for (unsigned i = 0; i < n; ++i)
            s[i] = (i / 8 < b.size()) ? ((b[i / 8] >> (i % 8)) & 1) : 0;
        // (fatal_if pastes its condition into the format: keep '%' out)
        for (size_t i = n; i < b.size() * 8; ++i) {
            const bool extra = (b[i / 8] >> (i & 7)) & 1;
            fatal_if(extra, "%s: '%s' has bits beyond %u bytes", where(), k,
                     n);
        }
        return s;
    };
    auto need = [&](const char *k) {
        fatal_if(!has(k), "%s: missing field '%s'", where(), k);
    };

    for (const auto &kv : m)
        fatal_if(!kAllowedKeys.count(kv.first), "%s: unknown field '%s'",
                 where(), kv.first);
    need("op");
    fatal_if(m.at("op").kind != JsonValue::String, "%s: op must be a string",
             where());
    const std::string name = m.at("op").text;

    CfOp op;
    op.seq = seq;
    op.lineNo = lineNo;
    const unsigned span = cf::profileForVlen(l2->vlenBits())->spanBytes;

    if (name == "CACHE_RD" || name == "CACHE_WR") {
        const bool wr = name == "CACHE_WR";
        op.type = wr ? OpType::CacheWr : OpType::CacheRd;
        need("addr");
        op.addr = u64("addr");
        std::vector<uint8_t> wd;
        if (wr && has("wdata"))
            wd = bytesOf("wdata");
        op.size = has("size") ? unsigned(u64("size"))
                              : (wd.empty() ? 8u : unsigned(wd.size()));
        const bool bad_size = op.size == 0 || op.size > 64 ||
                              (op.addr & 63) + op.size > 64;
        fatal_if(bad_size,
                 "%s: access of %u bytes at %#x must stay inside one 64 B "
                 "line", where(), op.size, op.addr);
        if (wr) {
            fatal_if(wd.size() > op.size, "%s: wdata longer than size",
                     where());
            if (wd.empty())
                wd = patternBytes(has("seed") ? u64("seed")
                                              : op.addr + headerSeed * 0x9E3779B97F4A7C15ULL,
                                  op.size);
            wd.resize(op.size, 0);
            op.hasWdata = true;
            op.wdata = std::move(wd);
            op.wstrb = strobeOf("wstrb", op.size);
            op.hasWstrb = true;
        }
    } else if (name == "SPM_LD" || name == "SPM_ST") {
        const bool st = name == "SPM_ST";
        op.type = st ? OpType::SpmSt : OpType::SpmLd;
        need("spm_off");
        op.spmOff = u64("spm_off");
        if (st) {
            std::vector<uint8_t> wd =
                has("wdata") ? bytesOf("wdata")
                : patternBytes(has("seed") ? u64("seed")
                                           : (op.spmOff ^ 0x5350ULL) +
                                                 headerSeed * 0x9E3779B97F4A7C15ULL,
                               span);
            fatal_if(wd.size() > span, "%s: wdata longer than the %u B span",
                     where(), span);
            wd.resize(span, 0);
            op.hasWdata = true;
            op.wdata = std::move(wd);
            op.wstrb = strobeOf("wstrb", span);
            op.hasWstrb = true;
        }
    } else if (name == "SPM_CP" || name == "SPM_WB") {
        const bool cp = name == "SPM_CP";
        op.type = cp ? OpType::SpmCp : OpType::SpmWb;
        need("spm_off");
        op.spmOff = u64("spm_off");
        need(cp ? "src_addr" : "dst_addr");
        op.addr = u64(cp ? "src_addr" : "dst_addr");
        op.bytes = has("bytes") ? unsigned(u64("bytes")) : 64;
        // Frozen bridge granularity: exactly one 64 B slot at every VLEN.
        fatal_if(op.bytes != cf::kBridgeBytes,
                 "%s: %s bytes must be %u (frozen bridge granularity)",
                 where(), name, unsigned(cf::kBridgeBytes));
    } else if (name == "SPM_CONFIG") {
        op.type = OpType::SpmConfig;
        if (has("sel")) {
            need("value");
            op.cfgSelForm = true;
            op.cfgSel = u64("sel");
            op.cfgValue = u64("value");
        } else {
            if ((op.hasBase = has("base")))
                op.base = u64("base");
            if ((op.hasBound = has("bound")))
                op.bound = u64("bound");
            if ((op.hasBacking = has("backing_base")))
                op.backing = u64("backing_base");
            if ((op.hasEnable = has("enable")))
                op.enable = u64("enable");
            if ((op.hasOwner = has("owner_id")))
                op.owner = u64("owner_id");
            if ((op.hasPolicy = has("policy")))
                op.policy = u64("policy");
            if ((op.hasWayMap = has("way_map")))
                op.wayMap = u64("way_map");
        }
    } else if (name == "SPM_ALLOC" || name == "SPM_DEALLOC_PRESERVE" ||
               name == "SPM_DEALLOC_DISCARD") {
        op.type = name == "SPM_ALLOC" ? OpType::SpmAlloc
                  : name == "SPM_DEALLOC_PRESERVE"
                      ? OpType::SpmDeallocPreserve
                      : OpType::SpmDeallocDiscard;
        need("way_mask");
        op.wayMask = u64("way_mask");
        // way_mask is rs1 without the preserve flag rs1[8], which the op
        // name supplies: a dealloc way_mask with bit 8 set is a malformed
        // trace. Higher bits (>= 9 for dealloc, >= 8 for alloc) pass
        // through and raise ILLEGAL_BITMAP in the model.
        fatal_if(op.type != OpType::SpmAlloc &&
                     cf::kSpmDeallocRs1Preserve.get(op.wayMask),
                 "%s: %s way_mask sets bit 8 (the preserve flag is given "
                 "by the op name)", where(), name);
    } else if (name == "MEM_PRELOAD") {
        op.type = OpType::MemPreload;
        need("addr");
        need("bytes");
        op.addr = u64("addr");
        op.preloadBytes = u64("bytes");
        op.seed = has("seed") ? u64("seed") : headerSeed;
    } else if (name == "FENCE") {
        op.type = OpType::Fence;
    } else {
        fatal("%s: unknown op '%s'", where(), name);
    }

    // Every trace address must lie inside the backing memory
    // ([0x80000000, 0x90000000) with run_gem5.py).
    auto inMem = [&](Addr a, uint64_t n, const char *what) {
        fatal_if(!l2->inMemory(a, n),
                 "%s: %s %#x (+%llu B) outside backing memory", where(), what,
                 a, (unsigned long long)n);
    };
    if (op.type == OpType::CacheRd || op.type == OpType::CacheWr)
        inMem(op.addr, op.size, "addr");
    else if (op.type == OpType::SpmCp)
        inMem(op.addr, op.bytes, "src_addr");
    else if (op.type == OpType::SpmWb)
        inMem(op.addr, op.bytes, "dst_addr");
    else if (op.type == OpType::MemPreload)
        inMem(op.addr, op.preloadBytes, "addr");

    op.dep = has("dep") && u64("dep") != 0;
    op.noHash = has("nohash") && u64("nohash") != 0;
    if (has("expect_err")) {
        op.hasExpectErr = true;
        const JsonValue &v = m.at("expect_err");
        op.expectErr = v.kind == JsonValue::Null ? "NONE" : v.text;
        if (op.expectErr.empty())
            op.expectErr = "NONE";
        fatal_if(op.expectErr != "NONE" &&
                     op.expectErr != "ILLEGAL_INSTRUCTION" &&
                     !cf::spmFaultFromName(op.expectErr),
                 "%s: expect_err '%s' is not a frozen subcode name",
                 where(), op.expectErr);
    }
    if (has("expect_rdata")) {
        op.hasExpectRdata = true;
        op.expectRdata = bytesOf("expect_rdata");
    }
    if (has("expect_rd")) {
        op.hasExpectRd = true;
        op.expectRd = u64("expect_rd");
    }
    return op;
}

void
CacheFlexTraceDriver::loadTrace()
{
    std::ifstream in(traceFile);
    fatal_if(!in, "cannot open trace %s", traceFile);
    std::string text;
    unsigned lineNo = 0;
    std::map<std::string, JsonValue> m;
    std::string err;
    while (std::getline(in, text)) {
        ++lineNo;
        size_t b = text.find_first_not_of(" \t\r");
        if (b == std::string::npos || text[b] == '#')
            continue;  // blank lines and '#' comments are skipped
        if (!parseFlatJson(text, m, err))
            fatal("%s:%u: %s", traceFile, lineNo, err);
        if (!m.count("op")) {
            // Optional trace header (first object only): {"seed": N} sets
            // the default seed of MEM_PRELOAD and pattern CACHE_WR/SPM_ST.
            fatal_if(!ops.empty() || sawHeader,
                     "%s:%u: object without 'op' (only allowed as the "
                     "first line, as the trace header)", traceFile, lineNo);
            for (const auto &kv : m)
                fatal_if(kv.first != "seed" && kv.first != "note" &&
                             kv.first != "comment" && kv.first != "tag",
                         "%s:%u: unknown trace header field '%s'",
                         traceFile, lineNo, kv.first);
            sawHeader = true;
            if (m.count("seed")) {
                const JsonValue &v = m.at("seed");
                char *end = nullptr;
                headerSeed = std::strtoull(v.text.c_str(), &end,
                                           v.kind == JsonValue::String ? 0
                                                                       : 10);
                fatal_if(v.kind == JsonValue::Bool ||
                             v.kind == JsonValue::Null || !end || *end,
                         "%s:%u: bad header seed", traceFile, lineNo);
            }
            continue;
        }
        ops.push_back(parseOp(m, lineNo, ops.size()));
    }
    fatal_if(ops.empty(), "trace %s has no commands", traceFile);
    done.assign(ops.size(), 0);
    inform("CacheFlexTraceDriver: %llu ops from %s (VLEN=%u, mode=%s)",
           (unsigned long long)ops.size(), traceFile, l2->vlenBits(), mode);
}

// ------------------------------------------------------------------ issue

void
CacheFlexTraceDriver::scheduleIssue(Tick when)
{
    if (finished)
        return;
    when = std::max(when, curTick());
    if (issueEvent.scheduled()) {
        if (issueEvent.when() <= when)
            return;
        reschedule(issueEvent, when);
    } else {
        schedule(issueEvent, when);
    }
}

void
CacheFlexTraceDriver::issue()
{
    while (!finished) {
        if (nextIdx == ops.size()) {
            if (inflight != 0)
                return;  // completion reschedules us
            if (!l2->drained()) {
                // wait for posted writes to drain; the L2 notifies us
                l2->requestDrainNotify();
                return;
            }
            finish();
            return;
        }
        const CfOp &op = ops[nextIdx];
        if (op.type == OpType::Fence) {
            if (inflight != 0)
                return;  // completion reschedules us
            if (!l2->drained()) {
                l2->requestDrainNotify();
                return;
            }
            ++opsByType["FENCE"];
            ++opsExecuted;
            markDone(op.seq, nullptr);
            ++nextIdx;
            continue;
        }
        if ((op.dep && inflight != 0) || inflight >= maxInflight)
            return;  // completion reschedules us
        if (curTick() < l2->nextIssueTick()) {
            scheduleIssue(l2->nextIssueTick());
            return;
        }
        if (!l2->tryIssue(op))
            return;  // L2 calls cfRetry() when something changes
        ++inflight;
        ++opsExecuted;
        ++opsByType[opTypeName(op.type)];
        ++nextIdx;
    }
}

void
CacheFlexTraceDriver::cfRetry()
{
    scheduleIssue(clockEdge());
}

void
CacheFlexTraceDriver::fail(const std::string &msg)
{
    ++failures;
    if (failureMsgs.size() < 50)
        failureMsgs.push_back(msg);
    warn("CacheFlexTraceDriver: %s", msg);
}

void
CacheFlexTraceDriver::cfOpComplete(CfResult &&res)
{
    panic_if(inflight == 0, "completion with nothing in flight");
    --inflight;
    const CfOp &op = ops.at(res.seq);
    const std::string where =
        "line " + std::to_string(op.lineNo) + " " + opTypeName(op.type);

    if (!res.err.empty()) {
        ++faultsSeen[res.err];
        CfResult &f = faultLog[res.seq];
        f.seq = res.seq;
        f.err = res.err;
        f.hasTval = res.hasTval;
        f.tval = res.tval;
    }
    if (op.hasExpectErr) {
        ++checksDone;
        const std::string got = res.err.empty() ? "NONE" : res.err;
        if (got != op.expectErr)
            fail(where + ": expect_err " + op.expectErr + " got " + got);
    } else if (!res.err.empty()) {
        fail(where + ": unexpected fault " + res.err);
    }
    if (op.hasExpectRdata) {
        ++checksDone;
        if (!res.hasRdata || res.rdata.size() < op.expectRdata.size() ||
            !std::equal(op.expectRdata.begin(), op.expectRdata.end(),
                        res.rdata.begin())) {
            std::vector<uint8_t> got = res.rdata;
            if (got.size() > op.expectRdata.size())
                got.resize(op.expectRdata.size());
            fail(where + ": expect_rdata " + hexOf(op.expectRdata) +
                 " got " + (res.hasRdata ? hexOf(got) : "<none>"));
        }
    }
    if (op.hasExpectRd) {
        ++checksDone;
        if (!res.hasRd || res.rd != op.expectRd)
            fail(where + ": expect_rd " + std::to_string(op.expectRd) +
                 " got " + (res.hasRd ? std::to_string(res.rd) : "<none>"));
    }
    markDone(res.seq, res.hasRdata && !op.noHash ? &res.rdata : nullptr);
    scheduleIssue(clockEdge());
}

void
CacheFlexTraceDriver::markDone(uint64_t seq, std::vector<uint8_t> *data)
{
    done[seq] = 1;
    if (data)
        pendingData.emplace(seq, std::move(*data));
    while (hashPtr < done.size() && done[hashPtr]) {
        auto it = pendingData.find(hashPtr);
        if (it != pendingData.end()) {
            sha.update(it->second.data(), it->second.size());
            hashedBytes += it->second.size();
            pendingData.erase(it);
        }
        ++hashPtr;
    }
}

// ----------------------------------------------------------------- finish

void
CacheFlexTraceDriver::finish()
{
    finished = true;
    panic_if(hashPtr != ops.size(), "checksum pointer did not reach the end");
    const std::string digest = sha.hexDigest();
    const auto c = l2->counters();
    const Tick ticks = curTick();
    const uint64_t cycles = ticks / clockPeriod();
    const bool pass = failures == 0;

    std::ostringstream o;
    o << "{\n";
    o << "  \"engine\": \"gem5\",\n";
    o << "  \"model\": \"CacheFlexL2+CacheFlexTraceDriver\",\n";
    o << "  \"vlen_bits\": " << l2->vlenBits() << ",\n";
    o << "  \"mode\": \"" << mode << "\",\n";
    o << "  \"mem_mode\": \"" << jsonEscape(memMode) << "\",\n";
    o << "  \"workload\": \"" << jsonEscape(workload) << "\",\n";
    o << "  \"trace\": \"" << jsonEscape(traceFile) << "\",\n";
    o << "  \"ops_executed\": " << opsExecuted << ",\n";
    o << "  \"cycles\": " << cycles << ",\n";
    o << "  \"sim_ticks\": " << ticks << ",\n";
    o << "  \"clock_period_ticks\": " << clockPeriod() << ",\n";
    o << "  \"data_checksum_sha256\": \"" << digest << "\",\n";
    o << "  \"checksum_bytes\": " << hashedBytes << ",\n";
    o << "  \"dram_read_bytes\": " << c.mem_read_bytes << ",\n";
    o << "  \"dram_write_bytes\": " << c.mem_write_bytes << ",\n";
    o << "  \"counters\": {\n";
    o << "    \"cache_reads\": " << c.cache_reads << ",\n";
    o << "    \"cache_writes\": " << c.cache_writes << ",\n";
    o << "    \"cache_hits\": " << c.cache_hits << ",\n";
    o << "    \"cache_misses\": " << c.cache_misses << ",\n";
    o << "    \"cache_dirty_evictions\": " << c.cache_dirty_evictions
      << ",\n";
    o << "    \"" << cf::kArchCounters[0].receiptKey << "\": " << c.spm_loads
      << ",\n";
    o << "    \"" << cf::kArchCounters[1].receiptKey << "\": "
      << c.spm_stores << ",\n";
    o << "    \"" << cf::kArchCounters[2].receiptKey << "\": "
      << c.spm_cp_ops << ",\n";
    o << "    \"" << cf::kArchCounters[3].receiptKey << "\": "
      << c.spm_wb_ops << ",\n";
    o << "    \"" << cf::kArchCounters[4].receiptKey << "\": "
      << c.conv_clean << ",\n";
    o << "    \"" << cf::kArchCounters[5].receiptKey << "\": "
      << c.conv_dirty << ",\n";
    o << "    \"" << cf::kArchCounters[6].receiptKey << "\": "
      << c.dealloc_spills << "\n";
    o << "  },\n";
    o << "  \"csrs\": {\"spm_ctl\": " << l2->csrSpmCtl()
      << ", \"spm_base\": " << l2->csrSpmBase()
      << ", \"spm_bound\": " << l2->csrSpmBound()
      << ", \"spm_backing_ptr\": " << l2->csrSpmBackingPtr() << "},\n";
    o << "  \"spm_bytes_transferred\": " << c.spm_bytes_transferred << ",\n";
    o << "  \"mem_read_bytes\": " << c.mem_read_bytes << ",\n";
    o << "  \"mem_write_bytes\": " << c.mem_write_bytes << ",\n";
    o << "  \"ops_by_type\": {";
    bool first = true;
    for (const auto &kv : opsByType) {
        o << (first ? "" : ", ") << "\"" << kv.first << "\": " << kv.second;
        first = false;
    }
    o << "},\n";
    o << "  \"faults\": {";
    first = true;
    for (const auto &kv : faultsSeen) {
        o << (first ? "" : ", ") << "\"" << jsonEscape(kv.first)
          << "\": " << kv.second;
        first = false;
    }
    o << "},\n";
    // One entry per faulting op in trace order: op index, trace line,
    // subcode and the mtval/stval an spm_fault writes (null otherwise).
    o << "  \"fault_log\": [";
    first = true;
    for (const auto &kv : faultLog) {
        const CfResult &f = kv.second;
        const CfOp &op = ops.at(f.seq);
        o << (first ? "\n" : ",\n") << "    {\"op_index\": " << f.seq
          << ", \"line\": " << op.lineNo << ", \"op\": \""
          << opTypeName(op.type) << "\", \"err\": \"" << jsonEscape(f.err)
          << "\", \"tval\": ";
        if (f.hasTval)
            o << "\"0x" << std::hex << f.tval << std::dec << "\"";
        else
            o << "null";
        o << "}";
        first = false;
    }
    o << (first ? "" : "\n  ") << "],\n";
    o << "  \"checks\": " << checksDone << ",\n";
    o << "  \"check_failures\": " << failures << ",\n";
    o << "  \"failure_messages\": [";
    for (size_t i = 0; i < failureMsgs.size(); ++i)
        o << (i ? ", " : "") << "\"" << jsonEscape(failureMsgs[i]) << "\"";
    o << "],\n";
    o << "  \"status\": \"" << (pass ? "PASS" : "FAIL") << "\"\n";
    o << "}\n";

    if (!receiptFile.empty()) {
        std::ofstream out(receiptFile);
        fatal_if(!out, "cannot write receipt %s", receiptFile);
        out << o.str();
    }
    inform("CacheFlexTraceDriver: %s ops=%llu cycles=%llu failures=%llu",
           pass ? "PASS" : "FAIL", (unsigned long long)opsExecuted,
           (unsigned long long)cycles, (unsigned long long)failures);
    exitSimulationLoopClassic(pass ? "cacheflex trace complete"
                                   : "cacheflex trace failed",
                              pass ? 0 : 1);
}

} // namespace gem5
