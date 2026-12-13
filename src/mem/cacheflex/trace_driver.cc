// SPDX-License-Identifier: BSD-3-Clause
// (copyright holder to be filled in by the contributor; see gem5 AGENTS.md)
/*
 * CacheFlexTraceDriver -- see trace_driver.hh.
 */

#include "mem/cacheflex/trace_driver.hh"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>

#include "base/logging.hh"
#include "base/trace.hh"
#include "mem/cacheflex/cf_params.h"
#include "debug/CacheFlex.hh"
#include "sim/sim_exit.hh"

namespace gem5
{

using namespace cacheflex_params;

// ------------------------------------------------------------- SHA-256

namespace
{
const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
} // anonymous namespace

CacheFlexTraceDriver::Sha256::Sha256()
{
    const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::memcpy(h, init, sizeof(h));
}

void
CacheFlexTraceDriver::Sha256::block(const uint8_t *b)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)b[4 * i] << 24 | (uint32_t)b[4 * i + 1] << 16 |
               (uint32_t)b[4 * i + 2] << 8 | b[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5],
             g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t mj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void
CacheFlexTraceDriver::Sha256::update(const uint8_t *d, size_t n)
{
    totalLen += n;
    while (n) {
        size_t take = std::min(n, (size_t)64 - bufLen);
        std::memcpy(buf + bufLen, d, take);
        bufLen += take;
        d += take;
        n -= take;
        if (bufLen == 64) {
            block(buf);
            bufLen = 0;
        }
    }
}

std::string
CacheFlexTraceDriver::Sha256::hexdigest()
{
    uint64_t bits = totalLen * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero = 0;
    while (bufLen != 56)
        update(&zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++)
        lenb[i] = (uint8_t)(bits >> (56 - 8 * i));
    update(lenb, 8);
    std::ostringstream os;
    for (int i = 0; i < 8; i++)
        os << std::hex << std::setw(8) << std::setfill('0') << h[i];
    return os.str();
}

// --------------------------------------------------------------- driver

CacheFlexTraceDriver::CacheFlexTraceDriver(
        const CacheFlexTraceDriverParams &p)
    : ClockedObject(p),
      l2(p.l2),
      traceBin(p.trace_bin),
      receiptPath(p.receipt),
      traceName(p.trace_name),
      mode(p.mode),
      metaJson(p.meta_json),
      issueLatency(p.issue_latency),
      faultCounts(kNumErrCodes, 0),
      issueEvent([this] { issueNext(); }, name() + ".issueEvent")
{
    std::ifstream f(traceBin, std::ios::binary);
    fatal_if(!f, "CacheFlexTraceDriver: cannot open %s", traceBin);
    image.assign(std::istreambuf_iterator<char>(f),
                 std::istreambuf_iterator<char>());
    fatal_if(image.size() < 16 || std::memcmp(image.data(), "CFTRACE1", 8),
             "CacheFlexTraceDriver: %s is not a CFTRACE1 file", traceBin);
    std::memcpy(&numRecords, image.data() + 8, 8);
    pos = 16;
}

void
CacheFlexTraceDriver::startup()
{
    startTick = curTick();
    schedule(issueEvent, clockEdge(Cycles(0)));
}

uint64_t
CacheFlexTraceDriver::cyclesNow() const
{
    return (curTick() - startTick) / clockPeriod();
}

bool
CacheFlexTraceDriver::nextRecord(Rec &r)
{
    if (recIndex >= numRecords)
        return false;
    const size_t hdr = 56;
    fatal_if(pos + hdr > image.size(), "truncated trace record %d", recIndex);
    const uint8_t *p = image.data() + pos;
    r.op = p[0];
    r.expectErr = p[1];
    r.flags = p[2];
    r.cfgMask = p[3];
    std::memcpy(&r.wstrb, p + 4, 4);
    std::memcpy(&r.addr, p + 8, 8);
    std::memcpy(&r.spmOff, p + 16, 8);
    std::memcpy(&r.aux, p + 24, 8);
    std::memcpy(&r.wdata, p + 32, 8);
    std::memcpy(&r.expectRdata, p + 40, 8);
    std::memcpy(&r.blobLen, p + 48, 4);
    fatal_if(pos + hdr + r.blobLen > image.size(), "truncated trace blob");
    r.blob = p + hdr;
    pos += hdr + r.blobLen;
    recIndex++;
    fatal_if(r.op >= kNumTraceOps, "bad trace op %d", r.op);
    fatal_if(r.expectErr >= kNumErrCodes, "bad expect_err %d", r.expectErr);
    return true;
}

static std::vector<uint8_t>
makeData(uint64_t scalar, const uint8_t *blob, uint32_t blobLen,
         bool useBlob, size_t n)
{
    std::vector<uint8_t> d(n);
    if (useBlob) {
        fatal_if(blobLen != n, "wdata_bytes length %d != access size %d",
                 blobLen, n);
        std::memcpy(d.data(), blob, n);
    } else {
        // 64-bit scalar broadcast to every 8-byte element (little endian);
        // accesses narrower than 8 B take the low bytes.
        for (size_t i = 0; i < n; i++)
            d[i] = (uint8_t)(scalar >> (8 * (i % 8)));
    }
    return d;
}

void
CacheFlexTraceDriver::issueNext()
{
    if (finished)
        return;
    while (true) {
        if (!nextRecord(cur)) {
            // End of trace: drain posted writes so the run time includes
            // them, then write the receipt.
            CacheFlexL2::OpReq b;
            b.op = OP_BARRIER;
            l2->issue(b, [this](const CacheFlexL2::OpResp &) { finish(); });
            return;
        }
        if (cur.op == OP_MARK) {
            std::string label((const char *)cur.blob, cur.blobLen);
            marks.push_back({label, cyclesNow(), opsExecuted});
            continue;
        }
        break;
    }
    if (cur.op == OP_COMPUTE) {
        opsExecuted++;
        schedule(issueEvent, clockEdge(Cycles(cur.aux)));
        return;
    }
    CacheFlexL2::OpReq r;
    r.op = cur.op;
    r.addr = cur.addr;
    r.spmOff = cur.spmOff;
    r.wstrb = cur.wstrb;
    bool useBlob = cur.flags & 4;
    switch (cur.op) {
      case OP_CACHE_RD:
        r.bytes = cur.aux ? cur.aux : 8;
        break;
      case OP_CACHE_WR:
        r.bytes = cur.aux ? cur.aux : 8;
        r.wdata = makeData(cur.wdata, cur.blob, cur.blobLen, useBlob,
                           r.bytes);
        break;
      case OP_SPM_ST:
        r.wdata = makeData(cur.wdata, cur.blob, cur.blobLen, useBlob,
                           l2->vlenBits() / 8);
        break;
      case OP_SPM_CP:
      case OP_SPM_WB:
        r.bytes = cur.aux;
        break;
      case OP_SPM_ALLOC:
      case OP_SPM_DEALLOC_DISCARD:
      case OP_SPM_DEALLOC_PRESERVE:
        r.wayMask = cur.aux;
        break;
      case OP_SPM_CONFIG:
        r.setOwner = cur.cfgMask & 1;
        r.owner = cur.wdata;
        r.setBase = cur.cfgMask & 2;
        r.base = cur.spmOff;
        r.setBound = cur.cfgMask & 4;
        r.bound = cur.aux;
        r.setBacking = cur.cfgMask & 8;
        r.setEnable = cur.cfgMask & 16;
        r.enable = cur.cfgMask & 32;
        r.backing = cur.addr;
        break;
      default:
        break;
    }
    l2->issue(r, [this](const CacheFlexL2::OpResp &resp) { onDone(resp); });
}

void
CacheFlexTraceDriver::onDone(const CacheFlexL2::OpResp &resp)
{
    opsExecuted++;
    uint64_t idx = recIndex - 1;
    if (cur.flags & 2)
        errorsChecked++;
    faultCounts[resp.err]++;
    if (resp.err != cur.expectErr) {
        mismatches++;
        if (mismatchDetails.size() < 50) {
            std::ostringstream os;
            os << "record " << idx << " op " << kTraceOpNames[cur.op]
               << ": err " << kErrNames[resp.err] << " expected "
               << kErrNames[cur.expectErr];
            mismatchDetails.push_back(os.str());
        }
        warn("CacheFlexTraceDriver: record %d (%s) err %s expected %s",
             idx, kTraceOpNames[cur.op], kErrNames[resp.err],
             kErrNames[cur.expectErr]);
    }
    if (resp.err == ERR_OK && !resp.rdata.empty()) {
        sha.update(resp.rdata.data(), resp.rdata.size());
        readBytesHashed += resp.rdata.size();
        if (cur.flags & 1) {
            uint64_t got = 0;
            size_t n = std::min<size_t>(8, resp.rdata.size());
            for (size_t i = 0; i < n; i++)
                got |= (uint64_t)resp.rdata[i] << (8 * i);
            uint64_t want = cur.expectRdata;
            if (n < 8)
                want &= (1ull << (8 * n)) - 1;
            if (got != want) {
                mismatches++;
                if (mismatchDetails.size() < 50) {
                    std::ostringstream os;
                    os << "record " << idx << " op " << kTraceOpNames[cur.op]
                       << ": rdata 0x" << std::hex << got << " expected 0x"
                       << want;
                    mismatchDetails.push_back(os.str());
                }
                warn("CacheFlexTraceDriver: record %d rdata %#x expected %#x",
                     idx, got, want);
            }
        }
    } else if (cur.flags & 1 && resp.err != ERR_OK) {
        // expect_rdata on an op that faulted: counted via err mismatch.
    }
    schedule(issueEvent, clockEdge(issueLatency));
}

void
CacheFlexTraceDriver::finish()
{
    finished = true;
    writeReceipt();
    exitSimulationLoopClassic("cacheflex trace complete", 0);
}

static std::string
jsonEscape(const std::string &s)
{
    std::string o;
    for (char c : s) {
        if (c == '"' || c == '\\') {
            o += '\\';
            o += c;
        } else if ((unsigned char)c < 0x20) {
            char b[8];
            std::snprintf(b, sizeof(b), "\\u%04x", c);
            o += b;
        } else {
            o += c;
        }
    }
    return o;
}

void
CacheFlexTraceDriver::writeReceipt()
{
    std::ostringstream o;
    uint64_t cycles = cyclesNow();
    std::string digest = sha.hexdigest();
    bool pass = mismatches == 0 && recIndex == numRecords;
    o << "{\n";
    o << "  \"engine\": \"gem5\",\n";
    o << "  \"vlen_bits\": " << l2->vlenBits() << ",\n";
    o << "  \"mode\": \"" << jsonEscape(mode) << "\",\n";
    o << "  \"trace\": \"" << jsonEscape(traceName) << "\",\n";
    o << "  \"ops_executed\": " << opsExecuted << ",\n";
    o << "  \"trace_records\": " << numRecords << ",\n";
    o << "  \"cycles\": " << cycles << ",\n";
    o << "  \"sim_ticks\": " << curTick() << ",\n";
    o << "  \"clock_period_ticks\": " << clockPeriod() << ",\n";
    o << "  \"data_checksum_sha256\": \"" << digest << "\",\n";
    o << "  \"read_bytes_hashed\": " << readBytesHashed << ",\n";
    o << "  \"dram_read_bytes\": " << l2->memReadBytes() << ",\n";
    o << "  \"dram_write_bytes\": " << l2->memWriteBytes() << ",\n";
    o << "  \"counters\": {";
    for (int i = 0; i < kNumCounters; i++) {
        o << (i ? ", " : "") << "\"" << kCounterNames[i] << "\": "
          << (uint64_t)l2->counterValue(kCounterNames[i]);
    }
    o << "},\n";
    const char *extra[] = {"spm_bytes_transferred", "mem_read_bytes",
                           "mem_write_bytes", "mem_reads", "mem_writes",
                           "spm_alloc_ops", "spm_dealloc_ops", "spm_faults",
                           "ops"};
    o << "  \"extra_counters\": {";
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
        o << (i ? ", " : "") << "\"" << extra[i] << "\": "
          << (uint64_t)l2->counterValue(extra[i]);
    }
    o << "},\n";
    o << "  \"faults_observed\": {";
    for (int i = 1; i < kNumErrCodes; i++) {
        o << (i > 1 ? ", " : "") << "\"" << kErrNames[i] << "\": "
          << faultCounts[i];
    }
    o << "},\n";
    o << "  \"errors_checked\": " << errorsChecked << ",\n";
    o << "  \"mismatches\": " << mismatches << ",\n";
    o << "  \"mismatch_details\": [";
    for (size_t i = 0; i < mismatchDetails.size(); i++) {
        o << (i ? ", " : "") << "\"" << jsonEscape(mismatchDetails[i])
          << "\"";
    }
    o << "],\n";
    o << "  \"marks\": [";
    for (size_t i = 0; i < marks.size(); i++) {
        o << (i ? ", " : "") << "{\"label\": \"" << jsonEscape(marks[i].label)
          << "\", \"cycle\": " << marks[i].cycle << ", \"op_index\": "
          << marks[i].opIndex << "}";
    }
    o << "],\n";
    o << "  \"meta\": " << (metaJson.empty() ? "{}" : metaJson) << ",\n";
    o << "  \"status\": \"" << (pass ? "PASS" : "FAIL") << "\"\n";
    o << "}\n";
    std::ofstream f(receiptPath);
    fatal_if(!f, "CacheFlexTraceDriver: cannot write %s", receiptPath);
    f << o.str();
    inform("CacheFlexTraceDriver: %d ops, %d cycles, %d mismatches -> %s",
           opsExecuted, cycles, mismatches, pass ? "PASS" : "FAIL");
}

} // namespace gem5
