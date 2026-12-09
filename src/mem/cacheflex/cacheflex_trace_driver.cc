#include "mem/cacheflex/cacheflex_trace_driver.hh"

#include <fstream>
#include <iomanip>
#include <sstream>

#include "base/logging.hh"
#include "base/trace.hh"
#include "debug/CacheFlex.hh"
#include "sim/sim_exit.hh"

namespace gem5
{

using namespace cacheflex;

namespace
{

std::string
jsonEscape(const std::string &s)
{
    std::string o;
    for (char c : s) {
        switch (c) {
          case '"': o += "\\\""; break;
          case '\\': o += "\\\\"; break;
          case '\n': o += "\\n"; break;
          case '\t': o += "\\t"; break;
          default:
            if ((unsigned char)c < 0x20) {
                char b[8];
                snprintf(b, sizeof(b), "\\u%04x", c);
                o += b;
            } else {
                o += c;
            }
        }
    }
    return o;
}

} // anonymous namespace

CacheFlexTraceDriver::CacheFlexTraceDriver(const Params &p)
    : ClockedObject(p), l2(p.l2),
      issueEvent([this] { processIssue(); }, name() + ".issue"),
      watchdogEvent([this] { checkWatchdog(); }, name() + ".watchdog")
{
    fatal_if(!l2, "CacheFlexTraceDriver needs an l2");
    fatal_if(p.max_outstanding == 0, "max_outstanding must be >= 1");
}

void
CacheFlexTraceDriver::init()
{
    ClockedObject::init();
    parseTrace();
    l2->setCallbacks(
        [this](uint64_t seq, Result &&r) { opDone(seq, std::move(r)); },
        [this] { scheduleIssue(); });
}

void
CacheFlexTraceDriver::startup()
{
    ClockedObject::startup();
    schedule(issueEvent, clockEdge());
    schedule(watchdogEvent, clockEdge(params().watchdog_cycles));
}

// ------------------------------------------------------------- parsing

void
CacheFlexTraceDriver::parseTrace()
{
    std::ifstream f(params().trace_file);
    fatal_if(!f, "cannot open trace %s", params().trace_file);
    std::string line;
    unsigned lineNo = 0;
    std::vector<size_t> open;
    while (std::getline(f, line)) {
        lineNo++;
        size_t a = line.find_first_not_of(" \t\r");
        if (a == std::string::npos || line[a] == '#')
            continue;
        JObj o;
        std::string err;
        fatal_if(!parseFlatJson(line.substr(a), o, err),
                 "%s:%u: JSON error: %s", params().trace_file, lineNo, err);
        auto it = o.find("op");
        fatal_if(it == o.end() || it->second.kind != JVal::Str,
                 "%s:%u: missing \"op\"", params().trace_file, lineNo);
        if (it->second.str == "META")
            continue;   // free-form metadata, ignored by the driver
        Cmd c = parseLine(o, lineNo);
        if (c.kind == Kind::LoopBegin) {
            open.push_back(prog.size());
        } else if (c.kind == Kind::LoopEnd) {
            fatal_if(open.empty(), "%s:%u: LOOP_END without LOOP_BEGIN",
                     params().trace_file, lineNo);
            c.match = open.back();
            prog[open.back()].match = prog.size();
            open.pop_back();
        }
        prog.push_back(std::move(c));
    }
    fatal_if(!open.empty(), "%s: unterminated LOOP_BEGIN",
             params().trace_file);
    inform("CacheFlexTraceDriver: %llu trace commands from %s",
           (unsigned long long)prog.size(),
           params().trace_file);
}

CacheFlexTraceDriver::Cmd
CacheFlexTraceDriver::parseLine(const JObj &o, unsigned lineNo)
{
    const std::string &file = params().trace_file;
    Cmd c;
    c.lineNo = lineNo;
    const std::string opn = o.at("op").str;

    auto has = [&](const char *k) {
        auto it = o.find(k);
        return it != o.end() && it->second.kind != JVal::Null;
    };
    auto num = [&](const char *k) {
        uint64_t v = 0;
        fatal_if(!jvalToU64(o.at(k), v), "%s:%u: bad number for '%s'", file,
                 lineNo, k);
        return v;
    };
    auto need = [&](const char *k) {
        fatal_if(!has(k), "%s:%u: %s needs '%s'", file, lineNo, opn, k);
        return num(k);
    };
    auto hex = [&](const char *k) {
        std::vector<uint8_t> b;
        fatal_if(o.at(k).kind != JVal::Str || !hexToBytesLE(o.at(k).str, b),
                 "%s:%u: bad hex for '%s'", file, lineNo, k);
        return b;
    };
    auto replicate = [&](std::vector<uint8_t> b, unsigned n) {
        fatal_if(b.empty() || b.size() > n,
                 "%s:%u: wdata of %zu bytes does not fit %u bytes", file,
                 lineNo, b.size(), n);
        std::vector<uint8_t> out(n);
        for (unsigned i = 0; i < n; i++)
            out[i] = b[i % b.size()];
        return out;
    };

    if (opn == "LOOP_BEGIN") {
        c.kind = Kind::LoopBegin;
        c.count = need("count");
        if (has("stride")) c.stride = num("stride");
        if (has("spm_stride")) c.spmStride = num("spm_stride");
        return c;
    }
    if (opn == "LOOP_END") {
        c.kind = Kind::LoopEnd;
        return c;
    }

    Op &op = c.op;
    op.type = opFromName(opn);
    fatal_if(op.type == OpType::NumOps, "%s:%u: unknown op '%s'", file,
             lineNo, opn);
    if (has("repeat")) c.repeat = num("repeat");
    if (has("stride")) c.stride = num("stride");
    if (has("spm_stride")) c.spmStride = num("spm_stride");
    if (has("dep")) c.dep = o.at("dep").kind == JVal::Bool && o.at("dep").b;
    for (int d = 0; d < Cmd::MAX_LDEPTH; d++) {
        std::string ks = "lstride" + std::to_string(d);
        std::string kp = "lspm" + std::to_string(d);
        if (has(ks.c_str())) {
            c.hasLStride[d] = true;
            c.lstride[d] = num(ks.c_str());
        }
        if (has(kp.c_str())) {
            c.hasLSpm[d] = true;
            c.lspm[d] = num(kp.c_str());
        }
    }

    switch (op.type) {
      case OpType::CacheRd:
      case OpType::CacheWr: {
        op.addr = need("addr");
        std::vector<uint8_t> wd;
        if (op.type == OpType::CacheWr) {
            fatal_if(!has("wdata"), "%s:%u: CACHE_WR needs wdata", file,
                     lineNo);
            wd = hex("wdata");
        }
        op.size = has("size") ? num("size")
                              : (wd.empty() ? 8 : (unsigned)wd.size());
        fatal_if(op.size == 0 || op.size > CacheFlexL2::LINE,
                 "%s:%u: bad size %u", file, lineNo, op.size);
        if (op.type == OpType::CacheWr) {
            op.wdata = replicate(wd, op.size);
            op.wmask.assign(op.size, 1);
            if (has("wstrb")) {
                uint64_t s = 0;
                std::vector<uint8_t> sb = hex("wstrb");
                for (size_t i = 0; i < sb.size() && i < 8; i++)
                    s |= (uint64_t)sb[i] << (8 * i);
                for (unsigned i = 0; i < op.size; i++)
                    op.wmask[i] = (i < 64) ? ((s >> i) & 1) : 1;
            }
        }
        break;
      }
      case OpType::SpmConfig:
        if (has("backing_base")) {
            op.hasBacking = true; op.backing = num("backing_base");
        }
        if (has("base")) { op.hasBase = true; op.base = num("base"); }
        if (has("bound")) { op.hasBound = true; op.bound = num("bound"); }
        if (has("owner_id")) {
            op.hasOwner = true; op.owner = num("owner_id");
        }
        if (has("enable")) {
            op.hasEnable = true;
            const JVal &v = o.at("enable");
            op.enable = v.kind == JVal::Bool ? v.b : num("enable") != 0;
        }
        break;
      case OpType::SpmAlloc:
      case OpType::SpmDeallocDiscard:
      case OpType::SpmDeallocPreserve:
        op.wayMask = need("way_mask");
        break;
      case OpType::SpmLd:
        op.spmOff = need("spm_off");
        break;
      case OpType::SpmSt:
        op.spmOff = need("spm_off");
        fatal_if(!has("wdata"), "%s:%u: SPM_ST needs wdata", file, lineNo);
        op.wdata = replicate(hex("wdata"), l2->spanBytes());
        break;
      case OpType::SpmCp:
        op.addr = need("src_addr");
        op.spmOff = need("spm_off");
        op.bytes = has("bytes") ? num("bytes") : cf_params::BRIDGE_BYTES;
        break;
      case OpType::SpmWb:
        op.addr = need("dst_addr");
        op.spmOff = need("spm_off");
        op.bytes = has("bytes") ? num("bytes") : cf_params::BRIDGE_BYTES;
        break;
      default:
        break;
    }

    if (has("expect_err")) {
        const JVal &v = o.at("expect_err");
        fatal_if(v.kind != JVal::Str, "%s:%u: expect_err must be a string "
                 "or null", file, lineNo);
        c.expErr = errFromName(v.str);
        fatal_if(c.expErr < 0, "%s:%u: unknown fault '%s'", file, lineNo,
                 v.str);
    }
    if (has("expect_rdata")) {
        c.hasExpRdata = true;
        c.expRdata = hex("expect_rdata");
    }
    if (has("expect_rd")) {
        c.hasExpRd = true;
        c.expRd = num("expect_rd");
    }
    return c;
}

// --------------------------------------------------------- interpreter

bool
CacheFlexTraceDriver::fetch(Op &op, const Cmd *&cmd)
{
    while (pc < prog.size()) {
        const Cmd &c = prog[pc];
        if (c.kind == Kind::LoopBegin) {
            if (c.count == 0) {
                pc = c.match + 1;
            } else {
                loops.push_back({pc, 0, c.count});
                pc++;
            }
            continue;
        }
        if (c.kind == Kind::LoopEnd) {
            LoopFrame &f = loops.back();
            if (++f.iter < f.count) {
                pc = f.begin + 1;
            } else {
                loops.pop_back();
                pc++;
            }
            continue;
        }
        if (c.repeat == 0) {
            pc++;
            continue;
        }
        op = c.op;
        uint64_t addOff = rep * c.stride, addSpm = rep * c.spmStride;
        for (size_t i = 0; i < loops.size(); i++) {
            const LoopFrame &f = loops[i];
            const size_t d = loops.size() - 1 - i;
            const bool ovS = d < (size_t)Cmd::MAX_LDEPTH && c.hasLStride[d];
            const bool ovP = d < (size_t)Cmd::MAX_LDEPTH && c.hasLSpm[d];
            addOff += f.iter * (ovS ? c.lstride[d] : prog[f.begin].stride);
            addSpm += f.iter * (ovP ? c.lspm[d] : prog[f.begin].spmStride);
        }
        if (op.type == OpType::CacheRd || op.type == OpType::CacheWr ||
            op.type == OpType::SpmCp || op.type == OpType::SpmWb)
            op.addr += addOff;
        if (op.type == OpType::SpmLd || op.type == OpType::SpmSt ||
            op.type == OpType::SpmCp || op.type == OpType::SpmWb)
            op.spmOff += addSpm;
        if (op.type == OpType::CacheRd || op.type == OpType::CacheWr) {
            fatal_if(op.addr % CacheFlexL2::LINE + op.size >
                     CacheFlexL2::LINE,
                     "%s:%u: access %#x+%u crosses a 64 B line",
                     params().trace_file, c.lineNo, op.addr, op.size);
        }
        cmd = &c;
        if (++rep >= c.repeat) {
            rep = 0;
            pc++;
        }
        return true;
    }
    return false;
}

void
CacheFlexTraceDriver::scheduleIssue()
{
    if (!issueEvent.scheduled() && !finished)
        schedule(issueEvent, clockEdge(Cycles(1)));
}

void
CacheFlexTraceDriver::processIssue()
{
    if (finished)
        return;
    if (!haveHead) {
        if (fetch(head, headCmd)) {
            head.seq = nextSeq++;
            haveHead = true;
        } else {
            traceDone = true;
        }
    }
    if (!haveHead) {
        if (outstanding == 0 && !idleRequested) {
            idleRequested = true;
            l2->notifyWhenIdle([this] { finish("ok"); });
        }
        return;
    }
    if (headCmd->dep && outstanding > 0)
        return;     // opDone() reschedules
    if (outstanding >= params().max_outstanding)
        return;
    if (!l2->tryIssue(head))
        return;     // the L2's retry callback reschedules
    inflightCmd[head.seq] = headCmd;
    outstanding++;
    opsIssued++;
    haveHead = false;
    scheduleIssue();
}

void
CacheFlexTraceDriver::expectFail(const Cmd &c, uint64_t seq,
                                 const std::string &msg)
{
    expectFailures++;
    if (failureDetails.size() < 50) {
        std::ostringstream s;
        s << "line " << c.lineNo << " seq " << seq << " "
          << opName(c.op.type) << ": " << msg;
        failureDetails.push_back(s.str());
        warn("CacheFlex expect failure: %s", s.str());
    }
}

void
CacheFlexTraceDriver::opDone(uint64_t seq, Result &&res)
{
    auto it = inflightCmd.find(seq);
    panic_if(it == inflightCmd.end(), "completion for unknown seq");
    const Cmd &c = *it->second;
    inflightCmd.erase(it);
    outstanding--;
    opsDone++;

    if (res.err)
        opErrors++;
    if (res.err != c.expErr) {
        expectFail(c, seq, std::string("err=") +
                   (res.err ? errName(res.err) : "null") + " expected " +
                   (c.expErr ? errName(c.expErr) : "null"));
    } else if (c.hasExpRdata && !res.err && res.rdata != c.expRdata) {
        expectFail(c, seq, "rdata=" + bytesToHexLE(res.rdata) +
                   " expected " + bytesToHexLE(c.expRdata));
    }
    if (c.hasExpRd && res.hasRd && res.rd != c.expRd && res.err == c.expErr)
        expectFail(c, seq, "rd=" + std::to_string(res.rd) + " expected " +
                   std::to_string(c.expRd));

    // Hash returned read data in program order.
    pendingData[seq] = std::move(res.rdata);
    while (!pendingData.empty() && pendingData.begin()->first == nextHashSeq) {
        auto &d = pendingData.begin()->second;
        sha.update(d.data(), d.size());
        bytesHashed += d.size();
        pendingData.erase(pendingData.begin());
        nextHashSeq++;
    }
    scheduleIssue();
}

void
CacheFlexTraceDriver::checkWatchdog()
{
    if (finished)
        return;
    if (opsDone == lastWatchdogDone) {
        warn("CacheFlexTraceDriver watchdog: no progress for %llu cycles",
             (unsigned long long)params().watchdog_cycles);
        finish("watchdog");
        return;
    }
    lastWatchdogDone = opsDone;
    schedule(watchdogEvent, clockEdge(params().watchdog_cycles));
}

void
CacheFlexTraceDriver::finish(const std::string &status)
{
    if (finished)
        return;
    finished = true;
    finishTick = curTick();
    if (watchdogEvent.scheduled())
        deschedule(watchdogEvent);
    writeReceipt(status);
    if (status == "ok")
        exitSimulationLoopClassic("cacheflex_trace_done", 0);
    else
        exitSimulationLoopClassic("cacheflex_" + status, 1);
}

void
CacheFlexTraceDriver::writeReceipt(const std::string &status)
{
    std::ofstream f(params().receipt_file);
    fatal_if(!f, "cannot write receipt %s", params().receipt_file);
    const auto ctrs = l2->counterValues();
    const auto extra = l2->extraValues();
    uint64_t rdBytes = 0, wrBytes = 0;
    for (auto &[n, v] : extra) {
        if (n == "mem_read_bytes") rdBytes = v;
        if (n == "mem_write_bytes") wrBytes = v;
    }
    uint64_t hits = 0, misses = 0;
    for (auto &[n, v] : ctrs) {
        if (n == "cache_hits") hits = v;
        if (n == "cache_misses") misses = v;
    }
    const std::string trace = params().trace_name.empty()
        ? params().trace_file : params().trace_name;
    std::string digest = sha.hexdigest();

    f << "{\n";
    f << "  \"engine\": \"gem5\",\n";
    f << "  \"vlen_bits\": " << l2->vlenBits() << ",\n";
    f << "  \"mode\": \"" << jsonEscape(params().mode) << "\",\n";
    f << "  \"trace\": \"" << jsonEscape(trace) << "\",\n";
    f << "  \"trace_file\": \"" << jsonEscape(params().trace_file) << "\",\n";
    f << "  \"mem_mode\": \"" << jsonEscape(params().mem_mode) << "\",\n";
    f << "  \"status\": \"" << status << "\",\n";
    f << "  \"ops_executed\": " << opsDone << ",\n";
    f << "  \"ops_issued\": " << opsIssued << ",\n";
    f << "  \"op_errors\": " << opErrors << ",\n";
    f << "  \"cycles\": " << (finishTick / l2->clockPeriod()) << ",\n";
    f << "  \"sim_ticks\": " << finishTick << ",\n";
    f << "  \"clock_period_ticks\": " << l2->clockPeriod() << ",\n";
    f << "  \"data_checksum_sha256\": \"" << digest << "\",\n";
    f << "  \"data_bytes_hashed\": " << bytesHashed << ",\n";
    f << "  \"dram_read_bytes\": " << rdBytes << ",\n";
    f << "  \"dram_write_bytes\": " << wrBytes << ",\n";
    f << "  \"l2_miss_rate\": ";
    if (hits + misses)
        f << std::setprecision(6) << (double)misses / (hits + misses);
    else
        f << "null";
    f << ",\n  \"counters\": {";
    for (size_t i = 0; i < ctrs.size(); i++)
        f << (i ? ", " : "") << "\"" << ctrs[i].first << "\": "
          << ctrs[i].second;
    f << "},\n  \"extra_stats\": {";
    for (size_t i = 0; i < extra.size(); i++)
        f << (i ? ", " : "") << "\"" << extra[i].first << "\": "
          << extra[i].second;
    f << "},\n  \"expect_failures\": " << expectFailures << ",\n";
    f << "  \"expect_failure_details\": [";
    for (size_t i = 0; i < failureDetails.size(); i++)
        f << (i ? ", " : "") << "\"" << jsonEscape(failureDetails[i]) << "\"";
    f << "],\n";
    f << "  \"addr_map\": \"mem_addr = trace_addr - " << std::hex
      << "0x" << l2->physBase() << std::dec << " (memory size "
      << l2->memSize() << " B)\"\n";
    f << "}\n";
    f.close();
    inform("CacheFlexTraceDriver: %s, %llu ops, %llu expect failures, "
           "receipt %s", status, (unsigned long long)opsDone,
           (unsigned long long)expectFailures, params().receipt_file);
}

} // namespace gem5
