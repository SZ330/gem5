#include "mem/cacheflex/cacheflex_trace_driver.hh"

#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>

#include "base/logging.hh"
#include "sim/sim_exit.hh"

namespace gem5
{

namespace
{

std::vector<uint8_t>
hexBytesLE(const std::string &s)
{
    // "0x..." with N hex digits -> ceil(N/2) bytes, little-endian (lowest byte = last two digits)
    std::string h = s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0 ? s.substr(2) : s;
    if (h.size() % 2) h = "0" + h;
    std::vector<uint8_t> v(h.size() / 2);
    for (size_t i = 0; i < v.size(); i++)
        v[i] = static_cast<uint8_t>(std::stoul(h.substr(h.size() - 2 * (i + 1), 2), nullptr, 16));
    return v;
}

uint64_t num(const std::string &s) { return std::stoull(s, nullptr, 0); }

int
errCode(const std::string &s)
{
    static const std::map<std::string, int> m = {
        {"none", CF_OK}, {"ILLEGAL_BITMAP", CF_ERR_ILLEGAL_BITMAP}, {"MISALIGNED", CF_ERR_MISALIGNED},
        {"OUT_OF_BOUNDS", CF_ERR_OUT_OF_BOUNDS}, {"BACKING_INVALID", CF_ERR_BACKING_INVALID},
        {"NOT_ENABLED", CF_ERR_NOT_ENABLED}};
    auto it = m.find(s);
    fatal_if(it == m.end(), "CacheFlexTraceDriver: unknown error name %s", s);
    return it->second;
}

const char *
errName(int e)
{
    switch (e) {
      case CF_OK: return "none";
      case CF_ERR_ILLEGAL_BITMAP: return "ILLEGAL_BITMAP";
      case CF_ERR_MISALIGNED: return "MISALIGNED";
      case CF_ERR_OUT_OF_BOUNDS: return "OUT_OF_BOUNDS";
      case CF_ERR_BACKING_INVALID: return "BACKING_INVALID";
      case CF_ERR_NOT_ENABLED: return "NOT_ENABLED";
      default: return "?";
    }
}

} // anonymous namespace

CacheFlexTraceDriver::CacheFlexTraceDriver(const CacheFlexTraceDriverParams &p)
    : ClockedObject(p), l2(p.l2), opFile(p.op_file), outFile(p.out_file), traceName(p.trace_name),
      mode(p.mode)
{
    load();
}

void
CacheFlexTraceDriver::load()
{
    static const std::map<std::string, CfOpKind> kinds = {
        {"CACHE_RD", CfOpKind::CacheRd}, {"CACHE_WR", CfOpKind::CacheWr}, {"SPM_CONFIG", CfOpKind::SpmConfig},
        {"SPM_ALLOC", CfOpKind::SpmAlloc}, {"SPM_DEALLOC_DISCARD", CfOpKind::SpmDeallocDiscard},
        {"SPM_DEALLOC_PRESERVE", CfOpKind::SpmDeallocPreserve}, {"SPM_LD", CfOpKind::SpmLd},
        {"SPM_ST", CfOpKind::SpmSt}, {"SPM_CP", CfOpKind::SpmCp}, {"SPM_WB", CfOpKind::SpmWb}};
    std::ifstream in(opFile);
    fatal_if(!in, "CacheFlexTraceDriver: cannot open %s", opFile);
    std::string ln;
    unsigned lineNo = 0;
    while (std::getline(in, ln)) {
        lineNo++;
        std::istringstream ss(ln);
        std::string tok;
        std::map<std::string, std::string> kv;
        while (ss >> tok) {
            auto eq = tok.find('=');
            if (eq != std::string::npos) kv[tok.substr(0, eq)] = tok.substr(eq + 1);
        }
        if (!kv.count("op")) continue;
        auto k = kinds.find(kv["op"]);
        fatal_if(k == kinds.end(), "CacheFlexTraceDriver: unknown op %s (line %u)", kv["op"], lineNo);
        Entry e;
        e.opName = kv["op"];
        e.line = kv.count("line") ? num(kv["line"]) : lineNo;
        CfOp &o = e.op;
        o.kind = k->second;
        if (kv.count("addr")) o.addr = num(kv["addr"]);
        if (kv.count("src_addr")) o.addr = num(kv["src_addr"]);
        if (kv.count("dst_addr")) o.addr = num(kv["dst_addr"]);
        if (kv.count("spm_off")) o.spmOff = num(kv["spm_off"]);
        if (kv.count("wdata")) o.wdata = hexBytesLE(kv["wdata"]);
        o.bytes = kv.count("bytes") ? num(kv["bytes"]) : kv.count("size") ? num(kv["size"])
                : (o.kind == CfOpKind::CacheWr && !o.wdata.empty()) ? o.wdata.size() : 8;
        if (kv.count("way_mask")) o.wayMask = num(kv["way_mask"]);
        if (kv.count("base")) { o.setBase = true; o.base = num(kv["base"]); }
        if (kv.count("bound")) { o.setBound = true; o.bound = num(kv["bound"]); }
        if (kv.count("backing_base")) { o.setBacking = true; o.backing = num(kv["backing_base"]); }
        if (kv.count("owner_id")) { o.setOwner = true; o.owner = num(kv["owner_id"]); }
        if (o.kind == CfOpKind::SpmConfig) { o.setEnable = true; o.enable = !kv.count("enable") || kv["enable"] != "0"; }
        if (kv.count("repeat")) e.repeat = num(kv["repeat"]);
        if (kv.count("stride")) e.stride = std::stoll(kv["stride"], nullptr, 0);
        if (kv.count("spm_stride")) e.spmStride = std::stoll(kv["spm_stride"], nullptr, 0);
        if (kv.count("expect_err")) { e.hasExpectErr = true; e.expectErr = errCode(kv["expect_err"]); }
        if (kv.count("expect_rdata")) e.expectRdata = hexBytesLE(kv["expect_rdata"]);
        entries.push_back(std::move(e));
    }
}

void
CacheFlexTraceDriver::startup()
{
    shaInit();
    startTick = curTick();
    schedule(new EventFunctionWrapper([this] { issueNext(); }, name() + ".start", true), clockEdge(Cycles(1)));
}

void
CacheFlexTraceDriver::issueNext()
{
    while (idx < entries.size() && rep >= entries[idx].repeat) { idx++; rep = 0; }
    if (idx >= entries.size()) {
        l2->notifyWhenDrained([this] { finishRun(); });
        return;
    }
    Entry &e = entries[idx];
    CfOp op = e.op;
    op.addr += e.stride * int64_t(rep);
    op.spmOff += e.spmStride * int64_t(rep);
    l2->submit(op, [this](const CfResult &r) { onDone(r); });
}

void
CacheFlexTraceDriver::onDone(const CfResult &r)
{
    Entry &e = entries[idx];
    opsExecuted++;
    if (r.err) faultsSeen++;
    int want = e.hasExpectErr ? e.expectErr : CF_OK;
    char msg[256];
    if (r.err != want && failures.size() < 50) {
        std::snprintf(msg, sizeof msg, "line %u %s rep %u: error %s expected %s", e.line, e.opName.c_str(), rep,
                      errName(r.err), errName(want));
        failures.push_back(msg);
    }
    bool isRead = e.op.kind == CfOpKind::CacheRd || e.op.kind == CfOpKind::SpmLd;
    if (isRead && r.err == CF_OK) {
        shaUpdate(r.rdata.data(), r.rdata.size());
        if (!e.expectRdata.empty()) {
            bool ok = true;
            // expect_rdata gives the leading bytes of the returned data (little-endian hex)
            if (e.expectRdata.size() > r.rdata.size()) ok = false;
            for (size_t i = 0; ok && i < e.expectRdata.size(); i++)
                if (r.rdata[i] != e.expectRdata[i]) ok = false;
            if (!ok && failures.size() < 50) {
                std::string got;
                for (size_t i = std::min<size_t>(r.rdata.size(), 8); i-- > 0;) {
                    char b[3]; std::snprintf(b, 3, "%02x", r.rdata[i]); got += b;
                }
                std::snprintf(msg, sizeof msg, "line %u %s rep %u: rdata 0x%s mismatch", e.line, e.opName.c_str(),
                              rep, got.c_str());
                failures.push_back(msg);
            }
        }
    }
    rep++;
    issueNext();
}

void
CacheFlexTraceDriver::finishRun()
{
    const Tick ticks = curTick() - startTick;
    std::ofstream o(outFile);
    fatal_if(!o, "CacheFlexTraceDriver: cannot write %s", outFile);
    o << "{\n  \"engine\": \"gem5\",\n  \"vlen_bits\": " << l2->vlenBits() << ",\n  \"mode\": \"" << mode
      << "\",\n  \"trace\": \"" << traceName << "\",\n  \"ops_executed\": " << opsExecuted
      << ",\n  \"faults\": " << faultsSeen << ",\n  \"cycles\": " << ticks / l2->clockPeriod()
      << ",\n  \"sim_ticks\": " << ticks << ",\n  \"data_checksum_sha256\": \"" << shaFinal()
      << "\",\n  \"dram_read_bytes\": " << l2->memReadBytes() << ",\n  \"dram_write_bytes\": "
      << l2->memWriteBytes() << ",\n  \"counters\": {";
    auto c = l2->counters();
    for (size_t i = 0; i < c.size(); i++)
        o << (i ? ", " : "") << "\"" << c[i].first << "\": " << c[i].second;
    o << "},\n  \"expect_failures\": [";
    for (size_t i = 0; i < failures.size(); i++) o << (i ? ", " : "") << "\"" << failures[i] << "\"";
    o << "]\n}\n";
    o.close();
    for (auto &f : failures) warn("CacheFlex expectation failed: %s", f);
    exitSimLoop(failures.empty() ? "cacheflex trace done" : "cacheflex trace done with failures",
                failures.empty() ? 0 : 1);
}

// ------------------------------------------------------------------ SHA-256 (FIPS 180-4)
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

void
CacheFlexTraceDriver::shaInit()
{
    static const uint32_t h0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    for (int i = 0; i < 8; i++) sha.h[i] = h0[i];
    sha.len = 0;
    sha.n = 0;
}

void
CacheFlexTraceDriver::shaBlock(const uint8_t *b)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = (b[4 * i] << 24) | (b[4 * i + 1] << 16) | (b[4 * i + 2] << 8) | b[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = sha.h[0], bb = sha.h[1], c = sha.h[2], d = sha.h[3], e = sha.h[4], f = sha.h[5], g = sha.h[6],
             h = sha.h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    sha.h[0] += a; sha.h[1] += bb; sha.h[2] += c; sha.h[3] += d;
    sha.h[4] += e; sha.h[5] += f; sha.h[6] += g; sha.h[7] += h;
}

void
CacheFlexTraceDriver::shaUpdate(const uint8_t *d, size_t n)
{
    sha.len += n;
    while (n--) {
        sha.buf[sha.n++] = *d++;
        if (sha.n == 64) { shaBlock(sha.buf); sha.n = 0; }
    }
}

std::string
CacheFlexTraceDriver::shaFinal()
{
    uint64_t bits = sha.len * 8;
    uint8_t pad = 0x80;
    shaUpdate(&pad, 1);
    uint8_t z = 0;
    while (sha.n != 56) shaUpdate(&z, 1);
    uint8_t L[8];
    for (int i = 0; i < 8; i++) L[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
    shaUpdate(L, 8);
    char out[65];
    for (int i = 0; i < 8; i++) std::snprintf(out + 8 * i, 9, "%08x", sha.h[i]);
    return std::string(out, 64);
}

} // namespace gem5
