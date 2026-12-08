#include "mem/cacheflex/cacheflex_trace_driver.hh"

#include <fstream>
#include <initializer_list>
#include <map>
#include <set>
#include <sstream>

#include "base/logging.hh"
#include "base/trace.hh"
#include "mem/cacheflex/cf_params_inc.hh"
#include "debug/CacheFlex.hh"
#include "mem/cacheflex/cf_json.hh"
#include "sim/sim_exit.hh"

namespace gem5
{

namespace cf = cf_params;
using cacheflex::JsonObject;
using cacheflex::JsonValue;
using cacheflex::OpKind;

namespace
{

constexpr const char *kExitCause = "cacheflex trace complete";

constexpr cf::FaultSubcode kAllSubcodes[] = {
    cf::FaultSubcode::BadBitmap, cf::FaultSubcode::OutOfBounds,
    cf::FaultSubcode::Misaligned, cf::FaultSubcode::BackingInvalid,
    cf::FaultSubcode::NotEnabled,
};

std::string
faultName(uint8_t subcode)
{
    if (subcode == 0)
        return "NONE";
    return cf::faultSubcodeName(static_cast<cf::FaultSubcode>(subcode));
}

/** Little-endian byte vector -> "0x..." (most significant digit first). */
std::string
hexLE(const std::vector<uint8_t> &bytes)
{
    static const char *hex = "0123456789abcdef";
    std::string s = "0x";
    for (size_t i = bytes.size(); i-- > 0;) {
        s += hex[bytes[i] >> 4];
        s += hex[bytes[i] & 0xF];
    }
    if (bytes.empty())
        s += "0";
    return s;
}

int
hexDigit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/** Strict per-line field accessor; every error is fatal with line info. */
class LineFields
{
  public:
    LineFields(const std::string &path, unsigned lineNo, const char *op,
               std::map<std::string, JsonValue> fields)
        : path(path), lineNo(lineNo), op(op), fields(std::move(fields))
    {}

    [[noreturn]] void
    error(const std::string &msg) const
    {
        fatal("trace error: %s:%u: %s: %s", path, lineNo, op, msg);
    }

    void
    allowOnly(std::initializer_list<const char *> required,
              std::initializer_list<const char *> optional) const
    {
        std::set<std::string> ok;
        for (const char *k : required) {
            ok.insert(k);
            if (!fields.count(k))
                error(std::string("missing required key '") + k + "'");
        }
        for (const char *k : optional)
            ok.insert(k);
        for (const auto &kv : fields) {
            if (!ok.count(kv.first))
                error("unknown key '" + kv.first + "'");
        }
    }

    bool has(const char *k) const { return fields.count(k) != 0; }

    const JsonValue &
    get(const char *k) const
    {
        auto it = fields.find(k);
        if (it == fields.end())
            error(std::string("missing key '") + k + "'");
        return it->second;
    }

    /** Integer: JSON number or decimal/hex string, must fit 64 bits. */
    uint64_t
    u64(const char *k) const
    {
        const JsonValue &v = get(k);
        std::string t;
        bool hex = false;
        if (v.kind == JsonValue::Kind::Number) {
            t = v.text;
        } else if (v.kind == JsonValue::Kind::String) {
            t = v.text;
            if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
                hex = true;
                t = t.substr(2);
            }
        } else {
            error(std::string("key '") + k + "' must be an integer");
        }
        if (t.empty())
            error(std::string("key '") + k + "': empty integer");
        uint64_t val = 0;
        for (char c : t) {
            if (hex) {
                const int d = hexDigit(c);
                if (d < 0)
                    error(std::string("key '") + k + "': bad hex integer '" +
                          v.text + "'");
                if (val >> 60)
                    error(std::string("key '") + k +
                          "': value does not fit in 64 bits");
                val = (val << 4) | static_cast<uint64_t>(d);
            } else {
                if (c < '0' || c > '9')
                    error(std::string("key '") + k + "': bad integer '" +
                          v.text + "'");
                const uint64_t d = static_cast<uint64_t>(c - '0');
                if (val > (~uint64_t{0} - d) / 10)
                    error(std::string("key '") + k +
                          "': value does not fit in 64 bits");
                val = val * 10 + d;
            }
        }
        return val;
    }

    /**
     * Wide little-endian value of `nbits` bits, returned as nbytes bytes
     * (nbits <= 8 * nbytes). Hex strings may be arbitrarily wide; if
     * `hexStringOnly` is false, any u64() form is also accepted.
     */
    std::vector<uint8_t>
    wide(const char *k, unsigned nbytes, unsigned nbits,
         bool hexStringOnly) const
    {
        std::vector<uint8_t> out(nbytes, 0);
        const JsonValue &v = get(k);
        const bool isHexStr = v.kind == JsonValue::Kind::String &&
                              v.text.size() > 2 && v.text[0] == '0' &&
                              (v.text[1] == 'x' || v.text[1] == 'X');
        if (!isHexStr) {
            if (hexStringOnly)
                error(std::string("key '") + k +
                      "' must be a hex string \"0x...\"");
            const uint64_t x = u64(k);
            if (nbits < 64 && (x >> nbits) != 0)
                error(std::string("key '") + k + "' is wider than " +
                      std::to_string(nbits) + " bits");
            for (unsigned i = 0; i < nbytes && i < 8; ++i)
                out[i] = static_cast<uint8_t>(x >> (8 * i));
            return out;
        }
        const std::string digits = v.text.substr(2);
        unsigned bit = 0;
        for (size_t i = digits.size(); i-- > 0; bit += 4) {
            const int d = hexDigit(digits[i]);
            if (d < 0)
                error(std::string("key '") + k + "': bad hex value '" +
                      v.text + "'");
            for (unsigned b = 0; b < 4; ++b) {
                if (!((d >> b) & 1))
                    continue;
                if (bit + b >= nbits)
                    error(std::string("key '") + k + "' is wider than " +
                          std::to_string(nbits) + " bits");
                out[(bit + b) / 8] |=
                    static_cast<uint8_t>(1u << ((bit + b) % 8));
            }
        }
        return out;
    }

    std::string
    str(const char *k) const
    {
        const JsonValue &v = get(k);
        if (v.kind != JsonValue::Kind::String)
            error(std::string("key '") + k + "' must be a string");
        return v.text;
    }

  private:
    const std::string &path;
    unsigned lineNo;
    const char *op;
    std::map<std::string, JsonValue> fields;
};

bool
fitsField(uint64_t v, const cf::BitField &f)
{
    return f.width >= 64 || (v >> f.width) == 0;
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
      issueLatency(p.issue_latency),
      issueEvent([this] { issueNext(); }, name() + ".issueEvent"),
      delayDoneEvent([this] { opDone(cacheflex::OpResult{}); },
                     name() + ".delayDoneEvent")
{
    fatal_if(!l2, "%s: l2 parameter not set", name());
    fatal_if(mode != "BL" && mode != "CF", "%s: mode must be BL or CF",
             name());
    fatal_if((mode == "CF") != l2->spmEnabled(),
             "%s: mode %s inconsistent with l2.spm_enabled", name(), mode);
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
    fatal_if(!in, "trace error: cannot open trace '%s'", tracePath);
    std::string line;
    unsigned lineNo = 0;
    while (std::getline(in, line)) {
        ++lineNo;
        size_t i = 0;
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t' ||
                                   line[i] == '\r'))
            ++i;
        if (i == line.size() || line[i] == '#')
            continue;
        parseLine(line, lineNo);
    }
    fatal_if(in.bad(), "trace error: read error on '%s'", tracePath);
    inform("CacheFlex: loaded %u ops from %s", ops.size(), tracePath);
}

void
CacheFlexTraceDriver::parseLine(const std::string &line, unsigned lineNo)
{
    JsonObject obj;
    std::string err;
    if (!cacheflex::parseJsonObject(line, obj, err))
        fatal("trace error: %s:%u: invalid JSON: %s", tracePath, lineNo, err);

    std::map<std::string, JsonValue> fields;
    for (auto &kv : obj) {
        if (!kv.first.empty() && kv.first[0] == '_')
            continue;
        if (fields.count(kv.first))
            fatal("trace error: %s:%u: duplicate key '%s'", tracePath,
                  lineNo, kv.first);
        fields.emplace(kv.first, kv.second);
    }
    auto opIt = fields.find("op");
    if (opIt == fields.end() || opIt->second.kind != JsonValue::Kind::String)
        fatal("trace error: %s:%u: missing string key 'op'", tracePath,
              lineNo);
    const std::string opName = opIt->second.text;
    fields.erase(opIt);
    LineFields f(tracePath, lineNo, opName.c_str(), std::move(fields));

    TraceOp t;
    t.lineNo = lineNo;
    cacheflex::OpRequest &r = t.req;
    const unsigned vlenb = l2->vlenb();
    const bool spmOp = opName.rfind("SPM_", 0) == 0;
    if (spmOp && mode != "CF")
        f.error("SPM ops are not allowed in BL mode");

    auto parseExpectFault = [&]() {
        if (f.has("expect_err")) {
            const std::string e = f.str("expect_err");
            bool found = e == "NONE";
            t.expectErr = 0;
            for (cf::FaultSubcode s : kAllSubcodes) {
                if (e == cf::faultSubcodeName(s)) {
                    t.expectErr = static_cast<uint8_t>(s);
                    found = true;
                }
            }
            if (!found)
                f.error("bad expect_err '" + e + "'");
        }
        if (f.has("expect_tval"))
            t.expectTval = f.u64("expect_tval");
    };
    auto checkBridgeAddr = [&](const char *key) {
        if (f.has("bytes") && f.u64("bytes") != cf::kBridgeBytes)
            f.error("'bytes' must be " + std::to_string(cf::kBridgeBytes));
        const uint64_t a = f.u64(key);
        if (!l2->inMemory(a, cf::kBridgeBytes))
            f.error(std::string(key) + " range lies outside physical memory");
        return a;
    };

    if (opName == "CACHE_RD" || opName == "CACHE_WR") {
        const bool wr = opName == "CACHE_WR";
        if (wr)
            f.allowOnly({"addr", "wdata"}, {"size", "wstrb"});
        else
            f.allowOnly({"addr"}, {"size", "expect_rdata"});
        r.kind = wr ? OpKind::CacheWr : OpKind::CacheRd;
        r.addr = f.u64("addr");
        const uint64_t size = f.has("size") ? f.u64("size") : 8;
        if (size == 0 || (size & (size - 1)) != 0 || size > cf::kL2LineBytes)
            f.error("bad size " + std::to_string(size));
        r.size = static_cast<unsigned>(size);
        if (r.addr % size != 0)
            f.error("addr not aligned to size");
        if (!l2->inMemory(r.addr, size))
            f.error("addr outside physical memory");
        if (wr) {
            r.wdata = f.wide("wdata", r.size, 8 * r.size, true);
            if (f.has("wstrb")) {
                const std::vector<uint8_t> m =
                    f.wide("wstrb", (r.size + 7) / 8, r.size, false);
                r.wen.resize(r.size);
                for (unsigned i = 0; i < r.size; ++i)
                    r.wen[i] = (m[i / 8] >> (i % 8)) & 1;
            } else {
                r.wen.assign(r.size, 1);
            }
        } else if (f.has("expect_rdata")) {
            t.expectRdata = f.wide("expect_rdata", r.size, 8 * r.size, true);
        }
    } else if (opName == "SPM_CONFIG") {
        f.allowOnly({}, {"backing_base", "base", "bound", "owner_id",
                         "enable", "way_map"});
        r.kind = OpKind::SpmConfig;
        if (f.has("backing_base"))
            r.backingBase = f.u64("backing_base");
        if (f.has("base"))
            r.base = f.u64("base");
        if (f.has("bound"))
            r.bound = f.u64("bound");
        if (f.has("owner_id")) {
            r.ownerId = f.u64("owner_id");
            if (!fitsField(*r.ownerId, cf::kSpmCtlOwnerId))
                f.error("owner_id does not fit spm_ctl.OWNER_ID");
        }
        // enable defaults to 1 when absent.
        r.enable = f.has("enable") ? f.u64("enable") : 1;
        if (!fitsField(*r.enable, cf::kSpmCtlEnable))
            f.error("enable must be 0 or 1");
        if (f.has("way_map")) {
            r.wayMap = f.u64("way_map");
            if (!fitsField(*r.wayMap, cf::kSpmCtlWayMap))
                f.error("way_map does not fit spm_ctl.WAY_MAP");
        }
    } else if (opName == "SPM_ALLOC" || opName == "SPM_DEALLOC_PRESERVE" ||
               opName == "SPM_DEALLOC_DISCARD") {
        f.allowOnly({"way_mask"}, {"expect_err", "expect_tval"});
        r.kind = opName == "SPM_ALLOC" ? OpKind::SpmAlloc
               : opName == "SPM_DEALLOC_PRESERVE"
                   ? OpKind::SpmDeallocPreserve
                   : OpKind::SpmDeallocDiscard;
        r.wayMask = f.u64("way_mask");
        if (r.kind != OpKind::SpmAlloc &&
            (r.wayMask & cf::kDeallocPreserve) != 0)
            f.error("way_mask bit 8 is the preserve flag; the op name "
                    "selects preserve/discard");
        parseExpectFault();
    } else if (opName == "SPM_LD") {
        f.allowOnly({"spm_off"}, {"expect_rdata", "expect_err",
                                  "expect_tval"});
        r.kind = OpKind::SpmLd;
        r.spmOff = f.u64("spm_off");
        if (f.has("expect_rdata"))
            t.expectRdata = f.wide("expect_rdata", vlenb, 8 * vlenb, true);
        parseExpectFault();
    } else if (opName == "SPM_ST") {
        f.allowOnly({"spm_off", "wdata"}, {"wstrb", "expect_err",
                                           "expect_tval"});
        r.kind = OpKind::SpmSt;
        r.spmOff = f.u64("spm_off");
        r.wdata = f.wide("wdata", vlenb, 8 * vlenb, true);
        if (f.has("wstrb")) {
            const std::vector<uint8_t> m =
                f.wide("wstrb", (vlenb + 7) / 8, vlenb, false);
            r.wen.resize(vlenb);
            for (unsigned i = 0; i < vlenb; ++i)
                r.wen[i] = (m[i / 8] >> (i % 8)) & 1;
        } else {
            r.wen.assign(vlenb, 1);
        }
        parseExpectFault();
    } else if (opName == "SPM_CP") {
        f.allowOnly({"src_addr", "spm_off"}, {"bytes", "expect_err",
                                              "expect_tval"});
        r.kind = OpKind::SpmCp;
        r.spmOff = f.u64("spm_off");
        r.addr = checkBridgeAddr("src_addr");
        parseExpectFault();
    } else if (opName == "SPM_WB") {
        f.allowOnly({"spm_off", "dst_addr"}, {"bytes", "expect_err",
                                              "expect_tval"});
        r.kind = OpKind::SpmWb;
        r.spmOff = f.u64("spm_off");
        r.addr = checkBridgeAddr("dst_addr");
        parseExpectFault();
    } else if (opName == "DELAY") {
        f.allowOnly({"cycles"}, {});
        t.isDelay = true;
        t.delayCycles = f.u64("cycles");
    } else {
        f.error("unknown op");
    }
    ops.push_back(std::move(t));
}

void
CacheFlexTraceDriver::startup()
{
    ClockedObject::startup();
    scheduleNextIssue();
}

void
CacheFlexTraceDriver::scheduleNextIssue()
{
    schedule(issueEvent, clockEdge(issueLatency));
}

void
CacheFlexTraceDriver::issueNext()
{
    if (nextOp == ops.size()) {
        allOpsDone();
        return;
    }
    const TraceOp &t = ops[nextOp];
    DPRINTF(CacheFlex, "issue line %u\n", t.lineNo);
    if (t.isDelay) {
        schedule(delayDoneEvent, l2->clockEdge(Cycles(t.delayCycles)));
        return;
    }
    l2->issue(t.req, [this](const cacheflex::OpResult &res) { opDone(res); });
}

void
CacheFlexTraceDriver::opDone(const cacheflex::OpResult &res)
{
    const TraceOp &t = ops[nextOp];
    ++opsExecuted;
    if (res.fault)
        ++faults;

    if (!t.isDelay) {
        const uint8_t got = res.fault ? res.subcode : 0;
        if (got != t.expectErr) {
            ++checkFailures;
            warn("check failure: %s:%u: expected %s, got %s (tval %#x)",
                 tracePath, t.lineNo, faultName(t.expectErr),
                 faultName(got), res.tval);
        }
        if (res.fault && t.expectTval && *t.expectTval != res.tval) {
            ++checkFailures;
            warn("check failure: %s:%u: expected tval %#x, got %#x",
                 tracePath, t.lineNo, *t.expectTval, res.tval);
        }
        if (!res.fault && t.expectRdata && *t.expectRdata != res.rdata) {
            ++checkFailures;
            warn("check failure: %s:%u: expected rdata %s, got %s",
                 tracePath, t.lineNo, hexLE(*t.expectRdata),
                 hexLE(res.rdata));
        }
        const bool isRead = t.req.kind == OpKind::CacheRd ||
                            t.req.kind == OpKind::SpmLd;
        if (isRead && !res.fault)
            sha.update(res.rdata.data(), res.rdata.size());
    }

    ++nextOp;
    scheduleNextIssue();
}

void
CacheFlexTraceDriver::allOpsDone()
{
    // Wait for every posted write to be acknowledged before finishing.
    l2->notifyDrained([this] { finish(); });
}

void
CacheFlexTraceDriver::finish()
{
    const bool pass = checkFailures == 0;
    writeReceipt(curTick(), pass);
    inform("CacheFlex: %llu ops, %llu faults, %llu check failures -> %s",
           opsExecuted, faults, checkFailures, pass ? "PASS" : "FAIL");
    exitSimulationLoopClassic(kExitCause, pass ? 0 : 1);
}

void
CacheFlexTraceDriver::writeReceipt(Tick simTicks, bool pass)
{
    const Tick period = l2->clockPeriod();
    std::ostringstream o;
    o << "{\n";
    o << "  \"engine\": \"gem5-CacheFlexL2\",\n";
    o << "  \"vlen_bits\": " << l2->vlenBits() << ",\n";
    o << "  \"vlenb\": " << l2->vlenb() << ",\n";
    o << "  \"mode\": \"" << cacheflex::jsonEscape(mode) << "\",\n";
    o << "  \"mem_mode\": \"" << cacheflex::jsonEscape(memMode) << "\",\n";
    o << "  \"trace\": \"" << cacheflex::jsonEscape(tracePath) << "\",\n";
    o << "  \"ops_executed\": " << opsExecuted << ",\n";
    o << "  \"faults\": " << faults << ",\n";
    o << "  \"check_failures\": " << checkFailures << ",\n";
    o << "  \"pass\": " << (pass ? "true" : "false") << ",\n";
    o << "  \"cycles\": " << simTicks / period << ",\n";
    o << "  \"sim_ticks\": " << simTicks << ",\n";
    o << "  \"clock_period_ticks\": " << period << ",\n";
    o << "  \"data_checksum_sha256\": \"" << sha.hexDigest() << "\",\n";
    o << "  \"dram_read_bytes\": " << l2->memReadBytes() << ",\n";
    o << "  \"dram_write_bytes\": " << l2->memWriteBytes() << ",\n";
    o << "  \"spm_bytes_transferred\": " << l2->spmBytesTransferred()
      << ",\n";
    o << "  \"final_way_map\": " << l2->wayMap() << ",\n";
    o << "  \"counters\": {";
    const auto ctrs = l2->counters();
    for (size_t i = 0; i < ctrs.size(); ++i) {
        o << (i ? ", " : "") << "\"" << ctrs[i].first
          << "\": " << ctrs[i].second;
    }
    o << "}\n}\n";

    std::ofstream out(receiptPath, std::ios::trunc);
    fatal_if(!out, "%s: cannot write receipt '%s'", name(), receiptPath);
    out << o.str();
    out.close();
    fatal_if(!out, "%s: error writing receipt '%s'", name(), receiptPath);
}

} // namespace gem5
