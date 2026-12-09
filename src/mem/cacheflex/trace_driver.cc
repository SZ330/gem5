/*
 * CacheFlexTraceDriver implementation.  Trace schema: gem5_model/README.md.
 */

#include "mem/cacheflex/trace_driver.hh"

#include <fstream>
#include <sstream>

#include "base/logging.hh"
#include "base/trace.hh"
#include "cf_params.h"
#include "debug/CacheFlexDriver.hh"
#include "sim/sim_exit.hh"

namespace gem5
{

namespace cfp = cacheflex_params;
using cacheflex::JVal;
using cacheflex::Op;
using cacheflex::OpResult;
using cacheflex::OpType;

namespace
{

struct FaultName
{
    const char *name;
    int code;
};

const FaultName faultNames[] = {
    {"NONE", cfp::FAULT_NONE},
    {"BITMAP_ILLEGAL", cfp::FAULT_BITMAP_ILLEGAL},
    {"DEALLOC_ILLEGAL", cfp::FAULT_DEALLOC_ILLEGAL},
    {"OUT_OF_BOUNDS", cfp::FAULT_OUT_OF_BOUNDS},
    {"MISALIGNED", cfp::FAULT_MISALIGNED},
    {"DISABLED", cfp::FAULT_DISABLED},
    {"BACKING_INVALID", cfp::FAULT_BACKING_INVALID},
    {"BAD_SELECTOR", cfp::FAULT_BAD_SELECTOR},
    {"ADDR_INVALID", cfp::FAULT_ADDR_INVALID},
};

const char *
faultName(int code)
{
    for (const auto &f : faultNames)
        if (f.code == code)
            return f.name;
    return "UNKNOWN";
}

/**
 * Expand LE bytes to an n-byte access.  Accesses of <= 8 bytes use value
 * semantics (the hex string is an integer, zero-extended); wider accesses
 * tile the given byte string (leading zeros in the hex are significant).
 */
bool
expandData(const std::vector<uint8_t> &in, size_t n,
           std::vector<uint8_t> &out)
{
    if (n <= 8) {
        out.assign(n, 0);
        for (size_t i = 0; i < in.size(); ++i) {
            if (i < n)
                out[i] = in[i];
            else if (in[i] != 0)
                return false;      // value does not fit
        }
        return true;
    }
    if (in.size() > n)
        return false;
    out = cacheflex::tileBytes(in, n);
    return true;
}

} // anonymous namespace

CacheFlexTraceDriver::CacheFlexTraceDriver(
        const CacheFlexTraceDriverParams &p)
    : ClockedObject(p),
      l2(p.l2),
      tracePath(p.trace),
      receiptPath(p.receipt),
      mode(p.mode),
      memMode(p.mem_mode),
      window(std::max(1u, p.window)),
      issueEvent([this] { issue(); }, name() + ".issueEvent")
{
    fatal_if(!l2, "CacheFlexTraceDriver needs an l2");
}

void
CacheFlexTraceDriver::init()
{
    ClockedObject::init();
    loadTrace();
}

void
CacheFlexTraceDriver::loadTrace()
{
    std::ifstream in(tracePath);
    fatal_if(!in, "CacheFlexTraceDriver: cannot open trace %s", tracePath);
    std::string text;
    uint64_t lineNo = 0;
    while (std::getline(in, text)) {
        ++lineNo;
        size_t b = text.find_first_not_of(" \t\r\n");
        if (b == std::string::npos || text[b] == '#')
            continue;
        decodeLine(text, lineNo);
    }
    inform("CacheFlexTraceDriver: %d ops from %s (vlen %d)", (int)ops.size(),
           tracePath, l2->vlenBits());
}

void
CacheFlexTraceDriver::decodeLine(const std::string &text, uint64_t lineNo)
{
    std::map<std::string, JVal> kv;
    std::string err;
    fatal_if(!cacheflex::parseFlatJson(text, kv, err),
             "%s:%llu: JSON error: %s", tracePath, lineNo, err);

    auto where = [&]() {
        return tracePath + ":" + std::to_string(lineNo);
    };
    auto has = [&](const char *k) { return kv.count(k) != 0; };
    auto u64 = [&](const char *k) -> uint64_t {
        auto it = kv.find(k);
        fatal_if(it == kv.end(), "%s: missing field '%s'", where(), k);
        uint64_t v;
        fatal_if(!cacheflex::jvalToU64(it->second, v),
                 "%s: field '%s' is not an integer", where(), k);
        return v;
    };
    auto boolean = [&](const char *k) -> bool {
        const JVal &v = kv.at(k);
        if (v.kind == JVal::Bool)
            return v.b;
        uint64_t x;
        fatal_if(!cacheflex::jvalToU64(v, x),
                 "%s: field '%s' is not a boolean", where(), k);
        return x != 0;
    };
    auto hexBytes = [&](const char *k) {
        std::vector<uint8_t> b;
        const JVal &v = kv.at(k);
        fatal_if(v.kind != JVal::Str || !cacheflex::hexToLeBytes(v.s, b),
                 "%s: field '%s' must be a hex string", where(), k);
        return b;
    };

    Op op;
    op.lineNo = lineNo;
    fatal_if(!has("op") || kv["op"].kind != JVal::Str,
             "%s: missing 'op'", where());
    std::string opName = kv["op"].s;
    if (opName == "SPM_DEALLOC" || opName == "SPM_DEALLOCATE") {
        bool preserve = has("preserve") && boolean("preserve");
        op.type = preserve ? OpType::SpmDeallocPreserve
                           : OpType::SpmDeallocDiscard;
    } else {
        fatal_if(!cacheflex::parseOpType(opName, op.type),
                 "%s: unknown op '%s'", where(), opName);
    }

    const unsigned vlenb = l2->vlenb();
    switch (op.type) {
      case OpType::CacheRd:
      case OpType::CacheWr:
        op.addr = u64("addr");
        op.size = has("size") ? (unsigned)u64("size") : 8;
        fatal_if(op.size == 0 || op.size > cfp::L2_LINE_BYTES ||
                 (op.addr % cfp::L2_LINE_BYTES) + op.size >
                 cfp::L2_LINE_BYTES,
                 "%s: CACHE access must lie within one 64 B line", where());
        if (op.type == OpType::CacheWr) {
            fatal_if(!expandData(hexBytes("wdata"), op.size, op.wdata),
                     "%s: wdata does not fit %u bytes", where(), op.size);
            if (has("wstrb"))
                op.wstrb = u64("wstrb");
        }
        break;
      case OpType::SpmLd:
      case OpType::SpmSt:
        op.spmOff = u64("spm_off");
        if (op.type == OpType::SpmSt)
            fatal_if(!expandData(hexBytes("wdata"), vlenb, op.wdata),
                     "%s: wdata longer than vlenb %u", where(), vlenb);
        break;
      case OpType::SpmCp:
      case OpType::SpmWb:
        op.spmOff = u64("spm_off");
        op.memAddr = u64(op.type == OpType::SpmCp ? "src_addr" : "dst_addr");
        op.bytes = has("bytes") ? (unsigned)u64("bytes") : 64;
        fatal_if(op.bytes != cfp::BRIDGE_BYTES,
                 "%s: bridge transfers are exactly %llu bytes", where(),
                 (unsigned long long)cfp::BRIDGE_BYTES);
        break;
      case OpType::SpmAlloc:
      case OpType::SpmDeallocDiscard:
      case OpType::SpmDeallocPreserve:
        op.wayMask = u64("way_mask");
        break;
      case OpType::SpmConfig:
        if ((op.hasBacking = has("backing_base"))) op.backing =
            u64("backing_base");
        if ((op.hasBase = has("base"))) op.base = u64("base");
        if ((op.hasBound = has("bound"))) op.bound = u64("bound");
        if ((op.hasOwner = has("owner"))) op.owner = u64("owner");
        if ((op.hasEnable = has("enable"))) op.enable = boolean("enable");
        break;
      case OpType::Mark:
        op.label = has("label") ? kv["label"].s : "";
        break;
      default:
        break;
    }

    if (has("dep"))
        op.dep = boolean("dep");
    if (has("expect_err")) {
        const JVal &v = kv["expect_err"];
        op.hasExpectErr = true;
        bool found = false;
        if (v.kind == JVal::Str) {
            for (const auto &f : faultNames) {
                if (v.s == f.name) {
                    op.expectErr = f.code;
                    found = true;
                }
            }
        }
        if (!found) {
            uint64_t code;
            fatal_if(!cacheflex::jvalToU64(v, code),
                     "%s: bad expect_err", where());
            op.expectErr = (int)code;
        }
    }
    if (has("expect_rdata")) {
        op.hasExpectRdata = true;
        op.expectRdata = hexBytes("expect_rdata");
    }
    ++opCount[(int)op.type];
    ops.push_back(std::move(op));
}

void
CacheFlexTraceDriver::startup()
{
    scheduleIssue(clockEdge());
}

void
CacheFlexTraceDriver::scheduleIssue(Tick when)
{
    when = std::max(when, curTick());
    if (!issueEvent.scheduled())
        schedule(issueEvent, when);
    else if (issueEvent.when() > when)
        reschedule(issueEvent, when);
}

void
CacheFlexTraceDriver::issue()
{
    while (nextOp < ops.size()) {
        const Op &op = ops[nextOp];
        const bool barrier = cacheflex::isBarrierOp(op.type);
        if (barrierInFlight || outstanding >= window)
            return;                         // woken by l2OpDone
        if ((op.dep || barrier) && outstanding > 0)
            return;                         // woken by l2OpDone

        if (op.type == OpType::Mark) {
            // Phase marker: all older ops have completed at this point.
            marks.emplace_back(op.label, (uint64_t)curCycle());
            rob.push_back(RobEntry{true, curTick(), {}});
            ++nextOp;
            continue;
        }

        auto st = l2->tryIssue(op, nextOp, this);
        if (st == CacheFlexL2::IssueStatus::Busy) {
            scheduleIssue(l2->nextAcceptTick());
            return;
        }
        if (st == CacheFlexL2::IssueStatus::Stalled) {
            waitingRetry = true;            // woken by l2Retry
            return;
        }
        DPRINTF(CacheFlexDriver, "issued #%llu %s\n",
                (unsigned long long)nextOp, cacheflex::opTypeName(op.type));
        rob.push_back(RobEntry{false, curTick(), {}});
        ++outstanding;
        barrierInFlight = barrier;
        ++nextOp;
        // At most one op per cycle: continue at the next accept slot.
        if (nextOp < ops.size())
            scheduleIssue(std::max(l2->nextAcceptTick(),
                                   clockEdge(Cycles(1))));
        return;
    }
    // All issued: retire any trailing markers and finish if drained.
    while (!rob.empty() && rob.front().done) {
        retire(robBase, rob.front().res, rob.front().issueTick);
        rob.pop_front();
        ++robBase;
    }
    if (rob.empty())
        finish();
}

void
CacheFlexTraceDriver::l2OpDone(uint64_t token, OpResult &&r)
{
    panic_if(token < robBase || token - robBase >= rob.size(),
             "completion for unknown op %llu", (unsigned long long)token);
    RobEntry &e = rob[token - robBase];
    panic_if(e.done, "op %llu completed twice", (unsigned long long)token);
    e.done = true;
    e.res = std::move(r);
    --outstanding;
    if (cacheflex::isBarrierOp(ops[token].type))
        barrierInFlight = false;

    const auto t = (int)ops[token].type;
    const uint64_t cyc = (curTick() - e.issueTick) / clockPeriod();
    lat[t].n++;
    lat[t].sum += cyc;
    lat[t].max = std::max(lat[t].max, cyc);

    while (!rob.empty() && rob.front().done) {
        retire(robBase, rob.front().res, rob.front().issueTick);
        rob.pop_front();
        ++robBase;
    }
    if (nextOp >= ops.size() && rob.empty()) {
        finish();
        return;
    }
    if (!waitingRetry)
        scheduleIssue(clockEdge());
}

void
CacheFlexTraceDriver::l2Retry()
{
    waitingRetry = false;
    scheduleIssue(clockEdge());
}

void
CacheFlexTraceDriver::retire(uint64_t idx, const OpResult &r, Tick)
{
    const Op &op = ops[idx];
    if (op.type == OpType::Mark)
        return;
    ++opsRetired;

    auto logMismatch = [&](const std::string &what) {
        if (mismatchLog.size() < 32) {
            mismatchLog.push_back("line " + std::to_string(op.lineNo) + " " +
                                  cacheflex::opTypeName(op.type) + ": " +
                                  what);
        }
    };

    if (r.err)
        ++faultsTotal;
    const int expected = op.hasExpectErr ? op.expectErr : cfp::FAULT_NONE;
    if (r.err != expected) {
        ++errorsUnexpected;
        logMismatch(std::string("err ") + faultName(r.err) + " expected " +
                    faultName(expected));
    } else if (r.err) {
        ++errorsExpected;
    }

    const bool isLoad = op.type == OpType::CacheRd ||
        op.type == OpType::SpmLd;
    if (isLoad && r.err == 0) {
        sha.update(r.rdata.data(), r.rdata.size());
        loadBytesHashed += r.rdata.size();
        if (op.hasExpectRdata) {
            ++rdataChecked;
            std::vector<uint8_t> exp;
            if (!expandData(op.expectRdata, r.rdata.size(), exp) ||
                exp != r.rdata) {
                ++rdataMismatches;
                logMismatch("rdata " + cacheflex::leBytesToHex(r.rdata) +
                            " expected " +
                            cacheflex::leBytesToHex(op.expectRdata));
            }
        }
    } else if (op.hasExpectRdata) {
        ++rdataChecked;
        ++rdataMismatches;
        logMismatch("expect_rdata on an op that returned no data");
    }
}

void
CacheFlexTraceDriver::finish()
{
    if (finished)
        return;
    finished = true;
    const uint64_t cycles = curCycle();
    const uint64_t mismatches = errorsUnexpected + rdataMismatches;
    const uint64_t reads = l2->counterValue("cache_reads");
    const uint64_t writes = l2->counterValue("cache_writes");
    const uint64_t misses = l2->counterValue("cache_misses");
    const double missRate = (reads + writes) ?
        (double)misses / (double)(reads + writes) : 0.0;

    std::ostringstream o;
    o << "{\n";
    o << "  \"engine\": \"gem5\",\n";
    o << "  \"vlen_bits\": " << l2->vlenBits() << ",\n";
    o << "  \"vlenb\": " << l2->vlenb() << ",\n";
    o << "  \"mode\": \"" << cacheflex::jsonEscape(mode) << "\",\n";
    o << "  \"mem_mode\": \"" << cacheflex::jsonEscape(memMode) << "\",\n";
    o << "  \"trace\": \"" << cacheflex::jsonEscape(tracePath) << "\",\n";
    o << "  \"ops_total\": " << ops.size() - opCount[(int)OpType::Mark]
      << ",\n";
    o << "  \"ops_executed\": " << opsRetired << ",\n";
    o << "  \"cycles\": " << cycles << ",\n";
    o << "  \"sim_ticks\": " << curTick() << ",\n";
    o << "  \"clock_period_ticks\": " << clockPeriod() << ",\n";
    o << "  \"data_checksum_sha256\": \"" << sha.hexDigest() << "\",\n";
    o << "  \"load_bytes_hashed\": " << loadBytesHashed << ",\n";
    o << "  \"dram_read_bytes\": " << l2->counterValue("mem_read_bytes")
      << ",\n";
    o << "  \"dram_write_bytes\": " << l2->counterValue("mem_write_bytes")
      << ",\n";
    o << "  \"l2_miss_rate\": " << missRate << ",\n";
    o << "  \"counters\": {";
    bool first = true;
    for (const char *n : cfp::COUNTER_NAMES) {
        o << (first ? "\n" : ",\n") << "    \"" << n << "\": "
          << l2->counterValue(n);
        first = false;
    }
    o << "\n  },\n";
    o << "  \"extra_stats\": {";
    first = true;
    for (const char *n : {"spm_bytes_transferred", "mem_read_bytes",
                          "mem_write_bytes", "mem_reads", "mem_writes",
                          "faults", "mshr_coalesced", "stall_events",
                          "spm_cp_l2_hits", "spm_wb_l2_hits"}) {
        o << (first ? "\n" : ",\n") << "    \"" << n << "\": "
          << l2->counterValue(n);
        first = false;
    }
    o << "\n  },\n";
    o << "  \"op_latency_cycles\": {";
    first = true;
    for (int t = 0; t < (int)OpType::NumOpTypes; ++t) {
        if (!lat[t].n)
            continue;
        o << (first ? "\n" : ",\n") << "    \""
          << cacheflex::opTypeName((OpType)t) << "\": {\"count\": "
          << lat[t].n << ", \"avg\": " << (double)lat[t].sum / lat[t].n
          << ", \"max\": " << lat[t].max << "}";
        first = false;
    }
    o << "\n  },\n";
    o << "  \"marks\": [";
    for (size_t i = 0; i < marks.size(); ++i) {
        o << (i ? ", " : "") << "{\"label\": \""
          << cacheflex::jsonEscape(marks[i].first) << "\", \"cycle\": "
          << marks[i].second << "}";
    }
    o << "],\n";
    o << "  \"faults_total\": " << faultsTotal << ",\n";
    o << "  \"errors_expected\": " << errorsExpected << ",\n";
    o << "  \"errors_unexpected\": " << errorsUnexpected << ",\n";
    o << "  \"rdata_checked\": " << rdataChecked << ",\n";
    o << "  \"rdata_mismatches\": " << rdataMismatches << ",\n";
    o << "  \"expect_mismatches\": " << mismatches << ",\n";
    o << "  \"mismatch_log\": [";
    for (size_t i = 0; i < mismatchLog.size(); ++i) {
        o << (i ? ", " : "") << "\"" << cacheflex::jsonEscape(mismatchLog[i])
          << "\"";
    }
    o << "],\n";
    o << "  \"pass\": " << (mismatches == 0 ? "true" : "false") << "\n";
    o << "}\n";

    std::ofstream out(receiptPath);
    fatal_if(!out, "cannot write receipt %s", receiptPath);
    out << o.str();
    out.close();

    inform("CacheFlexTraceDriver: done, %llu ops, %llu cycles, "
           "%llu mismatches", (unsigned long long)opsRetired,
           (unsigned long long)cycles, (unsigned long long)mismatches);
    exitSimulationLoopClassic("cacheflex trace complete", 0);
}

} // namespace gem5
