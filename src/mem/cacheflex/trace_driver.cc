#include "mem/cacheflex/trace_driver.hh"

#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "base/logging.hh"
#include "cf_params.h"
#include "sim/sim_exit.hh"
#include "sim/system.hh"

namespace gem5
{

// ------------------------------------------------------------------------------------------ SHA-256
namespace
{
const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
} // anonymous namespace

Sha256::Sha256()
{
    const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    for (int i = 0; i < 8; i++) h[i] = init[i];
}

void
Sha256::block(const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
               (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void
Sha256::update(const uint8_t *d, size_t n)
{
    total += n;
    while (n--) {
        buf[blen++] = *d++;
        if (blen == 64) { block(buf); blen = 0; }
    }
}

std::string
Sha256::hexdigest()
{
    uint64_t bits = total * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t z = 0;
    while (blen != 56) update(&z, 1);
    uint8_t len[8];
    for (int i = 0; i < 8; i++) len[i] = (bits >> (56 - 8 * i)) & 0xff;
    update(len, 8);
    char out[65];
    for (int i = 0; i < 8; i++) std::snprintf(out + 8 * i, 9, "%08x", h[i]);
    return std::string(out, 64);
}

// ------------------------------------------------------------------------------- tiny JSON reader
namespace
{
/** Parse one flat JSON object {"k": "str" | number | true/false | null, ...}. */
bool
parseFlatJson(const std::string &s, std::map<std::string, std::string> &out, std::string &err)
{
    size_t i = 0;
    auto ws = [&] { while (i < s.size() && std::isspace((unsigned char)s[i])) i++; };
    auto str = [&](std::string &r) -> bool {
        if (s[i] != '"') return false;
        i++;
        while (i < s.size() && s[i] != '"') {
            if (s[i] == '\\' && i + 1 < s.size()) i++;
            r.push_back(s[i++]);
        }
        if (i >= s.size()) return false;
        i++;
        return true;
    };
    ws();
    if (i >= s.size() || s[i] != '{') { err = "expected '{'"; return false; }
    i++;
    ws();
    if (s[i] == '}') return true;
    while (true) {
        ws();
        std::string k, v;
        if (!str(k)) { err = "bad key"; return false; }
        ws();
        if (s[i] != ':') { err = "expected ':'"; return false; }
        i++;
        ws();
        if (s[i] == '"') {
            if (!str(v)) { err = "bad string"; return false; }
        } else {
            while (i < s.size() && s[i] != ',' && s[i] != '}' && !std::isspace((unsigned char)s[i]))
                v.push_back(s[i++]);
        }
        out[k] = v;
        ws();
        if (s[i] == ',') { i++; continue; }
        if (s[i] == '}') return true;
        err = "expected ',' or '}'";
        return false;
    }
}

uint64_t
num(const std::string &v)
{
    if (v == "true") return 1;
    if (v == "false" || v == "null" || v.empty()) return 0;
    return std::stoull(v, nullptr, 0);
}

int
errCode(const std::string &v)
{
    static const char *names[] = {"NONE", "ILLEGAL_BITMAP", "OUT_OF_BOUNDS", "MISALIGNED",
                                  "BACKING_INVALID", "NOT_ENABLED", "BAD_SELECTOR"};
    for (int i = 0; i < 7; i++)
        if (v == names[i]) return i;
    if (v == "true") return -1;                    // any fault
    return (int)num(v);
}
} // anonymous namespace

// ------------------------------------------------------------------------------------- driver
CacheFlexTraceDriver::CacheFlexTraceDriver(const CacheFlexTraceDriverParams &p)
    : ClockedObject(p),
      port(name() + ".port", *this),
      requestorId(p.system->getRequestorId(this)),
      l2(p.l2), tracePath(p.trace), receiptPath(p.receipt), traceName(p.trace_name),
      mode(p.mode), memModeName(p.mem_mode_name), vlenBits(p.vlen_bits),
      issueGap(p.issue_gap),
      issueEvent([this]{ issue(); }, name() + ".issue")
{
    fatal_if(mode != "BL" && mode != "CF", "CacheFlexTraceDriver: mode must be BL or CF");
}

Port &
CacheFlexTraceDriver::getPort(const std::string &if_name, PortID idx)
{
    if (if_name == "port")
        return port;
    return ClockedObject::getPort(if_name, idx);
}

void
CacheFlexTraceDriver::parseTrace()
{
    std::ifstream f(tracePath);
    fatal_if(!f, "CacheFlexTraceDriver: cannot open trace %s", tracePath);
    std::string line;
    unsigned ln = 0;
    while (std::getline(f, line)) {
        ln++;
        bool blank = true;
        for (char c : line) if (!std::isspace((unsigned char)c)) blank = false;
        if (blank || line[0] == '#')
            continue;
        std::map<std::string, std::string> kv;
        std::string err;
        fatal_if(!parseFlatJson(line, kv, err), "trace %s:%d: %s", tracePath, ln, err);
        Entry e;
        e.line = ln;
        e.op = std::make_shared<CacheFlexOpExt>();
        CacheFlexOpExt &o = *e.op;
        o.op = cfOpFromString(kv["op"]);
        fatal_if(o.op == CfOp::INVALID, "trace %s:%d: unknown op '%s'", tracePath, ln, kv["op"]);
        auto has = [&](const char *k) { return kv.count(k) != 0; };
        if (has("addr")) o.addr = num(kv["addr"]);
        if (has("src_addr")) o.addr = num(kv["src_addr"]);
        if (has("dst_addr")) o.addr = num(kv["dst_addr"]);
        if (has("spm_off")) o.spmOff = num(kv["spm_off"]);
        if (has("bytes")) o.bytes = num(kv["bytes"]);
        if (has("way_mask")) o.wayMask = num(kv["way_mask"]);
        if (has("wdata")) o.wdata = num(kv["wdata"]);
        if (has("wstrb")) o.wstrb = num(kv["wstrb"]);
        if (has("base")) { o.hasBase = true; o.base = num(kv["base"]); }
        if (has("bound")) { o.hasBound = true; o.bound = num(kv["bound"]); }
        if (has("backing_base")) { o.hasBacking = true; o.backing = num(kv["backing_base"]); }
        if (has("owner")) { o.hasOwner = true; o.owner = num(kv["owner"]); }
        if (has("enable")) { o.hasEnable = true; o.enable = num(kv["enable"]); }
        if (has("expect_err")) { e.hasExpectErr = true; e.expectErr = errCode(kv["expect_err"]); }
        if (has("expect_rdata")) { e.hasExpectRdata = true; e.expectRdata = num(kv["expect_rdata"]); }
        entries.push_back(e);
    }
}

void
CacheFlexTraceDriver::startup()
{
    parseTrace();
    startTick = curTick();
    schedule(issueEvent, clockEdge(Cycles(1)));
}

void
CacheFlexTraceDriver::mismatch(const std::string &m)
{
    mismatches++;
    if (mismatchMsgs.size() < 20)
        mismatchMsgs.push_back(m);
    warn("CacheFlexTraceDriver: %s", m);
}

void
CacheFlexTraceDriver::issue()
{
    if (next >= entries.size()) {
        finish();
        return;
    }
    Entry &e = entries[next];
    if (mode == "BL" && cfOpIsSpm(e.op->op))
        mismatch(csprintf("line %d: SPM operation in a BL (cache-only) trace", e.line));
    Addr a = cfOpIsSpm(e.op->op) ? (Addr)(cf_params::SPM_APERTURE_BASE + e.op->spmOff) : e.op->addr;
    RequestPtr req = std::make_shared<Request>(a & ~(Addr)7, 8, 0, requestorId);
    PacketPtr pkt = new Packet(req, e.op->op == CfOp::CACHE_WR ? MemCmd::WriteReq : MemCmd::ReadReq);
    pkt->allocate();
    // each packet carries its own copy of the op (results are written into it)
    pkt->setExtension(std::make_shared<CacheFlexOpExt>(*e.op));
    if (!port.sendTimingReq(pkt))
        blocked = pkt;
}

void
CacheFlexTraceDriver::retry()
{
    if (blocked && port.sendTimingReq(blocked))
        blocked = nullptr;
}

bool
CacheFlexTraceDriver::recvResp(PacketPtr pkt)
{
    auto res = pkt->getExtension<CacheFlexOpExt>();
    Entry &e = entries[next];
    if (res->err) faults++;
    if (e.hasExpectErr) {
        bool ok = e.expectErr == -1 ? res->err != 0 : res->err == e.expectErr;
        if (!ok)
            mismatch(csprintf("line %d: expected err %s got %s", e.line,
                              e.expectErr == -1 ? "ANY" : cfErrName(e.expectErr), cfErrName(res->err)));
    } else if (res->err) {
        mismatch(csprintf("line %d: unexpected fault %s", e.line, cfErrName(res->err)));
    }
    if (!res->rdata.empty()) {
        sha.update(res->rdata.data(), res->rdata.size());
        readBytes += res->rdata.size();
    }
    if (e.hasExpectRdata) {
        uint64_t got = 0;
        for (size_t b = 0; b < std::min<size_t>(8, res->rdata.size()); b++)
            got |= (uint64_t)res->rdata[b] << (8 * b);
        if (res->rdata.size() < 8 || got != e.expectRdata)
            mismatch(csprintf("line %d: expected rdata %#x got %#x", e.line, e.expectRdata, got));
    }
    delete pkt;
    next++;
    schedule(issueEvent, clockEdge(issueGap));
    return true;
}

void
CacheFlexTraceDriver::finish()
{
    const auto &c = l2->counters();
    Tick ticks = curTick() - startTick;
    uint64_t cycles = ticks / clockPeriod();
    std::ostringstream o;
    o << "{\n";
    o << "  \"engine\": \"gem5-CacheFlexL2\",\n";
    o << "  \"vlen_bits\": " << vlenBits << ",\n";
    o << "  \"mode\": \"" << mode << "\",\n";
    o << "  \"mem_mode\": \"" << memModeName << "\",\n";
    o << "  \"trace\": \"" << traceName << "\",\n";
    o << "  \"trace_path\": \"" << tracePath << "\",\n";
    o << "  \"ops_executed\": " << entries.size() << ",\n";
    o << "  \"cycles\": " << cycles << ",\n";
    o << "  \"sim_ticks\": " << ticks << ",\n";
    o << "  \"clock_period_ticks\": " << clockPeriod() << ",\n";
    o << "  \"data_checksum_sha256\": \"" << sha.hexdigest() << "\",\n";
    o << "  \"read_data_bytes\": " << readBytes << ",\n";
    o << "  \"dram_read_bytes\": " << c.mem_read_bytes << ",\n";
    o << "  \"dram_write_bytes\": " << c.mem_write_bytes << ",\n";
    o << "  \"faults\": " << faults << ",\n";
    o << "  \"mismatches\": " << mismatches << ",\n";
    o << "  \"mismatch_messages\": [";
    for (size_t i = 0; i < mismatchMsgs.size(); i++)
        o << (i ? ", " : "") << "\"" << mismatchMsgs[i] << "\"";
    o << "],\n";
    o << "  \"pass\": " << (mismatches == 0 ? "true" : "false") << ",\n";
    o << "  \"counters\": {\n";
    o << "    \"cache_reads\": " << c.cache_reads << ",\n";
    o << "    \"cache_writes\": " << c.cache_writes << ",\n";
    o << "    \"cache_hits\": " << c.cache_hits << ",\n";
    o << "    \"cache_misses\": " << c.cache_misses << ",\n";
    o << "    \"cache_dirty_evictions\": " << c.cache_dirty_evictions << ",\n";
    o << "    \"spm_loads\": " << c.spm_loads << ",\n";
    o << "    \"spm_stores\": " << c.spm_stores << ",\n";
    o << "    \"spm_cp_ops\": " << c.spm_cp_ops << ",\n";
    o << "    \"spm_wb_ops\": " << c.spm_wb_ops << ",\n";
    o << "    \"conv_clean\": " << c.conv_clean << ",\n";
    o << "    \"conv_dirty\": " << c.conv_dirty << ",\n";
    o << "    \"dealloc_spills\": " << c.dealloc_spills << "\n";
    o << "  },\n";
    o << "  \"extra\": {\n";
    o << "    \"spm_bytes_transferred\": " << c.spm_bytes_transferred << ",\n";
    o << "    \"mem_read_bytes\": " << c.mem_read_bytes << ",\n";
    o << "    \"mem_write_bytes\": " << c.mem_write_bytes << "\n";
    o << "  }\n";
    o << "}\n";
    if (!receiptPath.empty()) {
        std::ofstream f(receiptPath);
        fatal_if(!f, "cannot write receipt %s", receiptPath);
        f << o.str();
    }
    exitSimLoop(mismatches ? "cacheflex trace done (mismatches)" : "cacheflex trace done",
                mismatches ? 1 : 0);
}

} // namespace gem5
