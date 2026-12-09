/*
 * CacheFlex gem5 model: shared helpers (op names, flat JSON reader, hex
 * helpers, SHA-256).
 */

#include "mem/cacheflex/cf_util.hh"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace gem5
{
namespace cacheflex
{

namespace
{

struct OpName
{
    OpType t;
    const char *name;
};

const OpName opNames[] = {
    {OpType::CacheRd, "CACHE_RD"},
    {OpType::CacheWr, "CACHE_WR"},
    {OpType::SpmConfig, "SPM_CONFIG"},
    {OpType::SpmAlloc, "SPM_ALLOC"},
    {OpType::SpmDeallocDiscard, "SPM_DEALLOC_DISCARD"},
    {OpType::SpmDeallocPreserve, "SPM_DEALLOC_PRESERVE"},
    {OpType::SpmLd, "SPM_LD"},
    {OpType::SpmSt, "SPM_ST"},
    {OpType::SpmCp, "SPM_CP"},
    {OpType::SpmWb, "SPM_WB"},
    {OpType::Mark, "MARK"},
};

} // anonymous namespace

const char *
opTypeName(OpType t)
{
    for (const auto &n : opNames)
        if (n.t == t)
            return n.name;
    return "UNKNOWN";
}

bool
parseOpType(const std::string &s, OpType &t)
{
    for (const auto &n : opNames) {
        if (s == n.name) {
            t = n.t;
            return true;
        }
    }
    // Accepted aliases.
    if (s == "SPM_ALLOCATE") { t = OpType::SpmAlloc; return true; }
    return false;
}

/* ---------------------------------------------------------------------- */
/* Flat JSON                                                               */
/* ---------------------------------------------------------------------- */

namespace
{

struct Cursor
{
    const std::string &s;
    size_t i = 0;
    explicit Cursor(const std::string &str) : s(str) {}
    void ws() { while (i < s.size() && std::isspace((unsigned char)s[i])) ++i; }
    bool eof() const { return i >= s.size(); }
    char peek() const { return i < s.size() ? s[i] : '\0'; }
};

bool
parseString(Cursor &c, std::string &out)
{
    if (c.peek() != '"')
        return false;
    ++c.i;
    out.clear();
    while (!c.eof()) {
        char ch = c.s[c.i++];
        if (ch == '"')
            return true;
        if (ch == '\\') {
            if (c.eof())
                return false;
            char e = c.s[c.i++];
            switch (e) {
              case '"': out += '"'; break;
              case '\\': out += '\\'; break;
              case '/': out += '/'; break;
              case 'b': out += '\b'; break;
              case 'f': out += '\f'; break;
              case 'n': out += '\n'; break;
              case 'r': out += '\r'; break;
              case 't': out += '\t'; break;
              case 'u':
                // Keep \uXXXX escapes verbatim (only ASCII is meaningful here)
                if (c.i + 4 > c.s.size())
                    return false;
                out += "\\u" + c.s.substr(c.i, 4);
                c.i += 4;
                break;
              default: return false;
            }
        } else {
            out += ch;
        }
    }
    return false;
}

/** Skip a nested array/object (strings inside are honoured). */
bool
skipNested(Cursor &c)
{
    int depth = 0;
    while (!c.eof()) {
        char ch = c.peek();
        if (ch == '"') {
            std::string dummy;
            if (!parseString(c, dummy))
                return false;
            continue;
        }
        ++c.i;
        if (ch == '[' || ch == '{')
            ++depth;
        else if (ch == ']' || ch == '}') {
            if (--depth == 0)
                return true;
        }
    }
    return false;
}

} // anonymous namespace

bool
parseFlatJson(const std::string &line, std::map<std::string, JVal> &out,
              std::string &err)
{
    out.clear();
    Cursor c(line);
    c.ws();
    if (c.peek() != '{') {
        err = "expected '{'";
        return false;
    }
    ++c.i;
    c.ws();
    if (c.peek() == '}')
        return true;
    while (true) {
        c.ws();
        std::string key;
        if (!parseString(c, key)) {
            err = "expected key string";
            return false;
        }
        c.ws();
        if (c.peek() != ':') {
            err = "expected ':' after key " + key;
            return false;
        }
        ++c.i;
        c.ws();
        JVal v;
        char ch = c.peek();
        if (ch == '"') {
            v.kind = JVal::Str;
            if (!parseString(c, v.s)) {
                err = "bad string value for " + key;
                return false;
            }
        } else if (ch == '{' || ch == '[') {
            v.kind = JVal::Other;
            if (!skipNested(c)) {
                err = "unterminated nested value for " + key;
                return false;
            }
        } else if (line.compare(c.i, 4, "true") == 0) {
            v.kind = JVal::Bool; v.b = true; c.i += 4;
        } else if (line.compare(c.i, 5, "false") == 0) {
            v.kind = JVal::Bool; v.b = false; c.i += 5;
        } else if (line.compare(c.i, 4, "null") == 0) {
            v.kind = JVal::Null; c.i += 4;
        } else if (ch == '-' || std::isdigit((unsigned char)ch)) {
            v.kind = JVal::Num;
            size_t st = c.i;
            while (!c.eof() && (std::isalnum((unsigned char)c.peek()) ||
                                c.peek() == '.' || c.peek() == '-' ||
                                c.peek() == '+'))
                ++c.i;
            v.s = line.substr(st, c.i - st);
        } else {
            err = "unexpected value for " + key;
            return false;
        }
        out[key] = v;
        c.ws();
        if (c.peek() == ',') {
            ++c.i;
            continue;
        }
        if (c.peek() == '}') {
            ++c.i;
            c.ws();
            if (!c.eof()) {
                err = "trailing characters after object";
                return false;
            }
            return true;
        }
        err = "expected ',' or '}'";
        return false;
    }
}

bool
jvalToU64(const JVal &v, uint64_t &out)
{
    if (v.kind != JVal::Num && v.kind != JVal::Str)
        return false;
    const std::string &s = v.s;
    if (s.empty())
        return false;
    if (v.kind == JVal::Num &&
        s.find_first_of(".eE") != std::string::npos) {
        double d = std::strtod(s.c_str(), nullptr);
        if (d < 0)
            return false;
        out = (uint64_t)d;
        return true;
    }
    if (s[0] == '-')
        return false;
    char *end = nullptr;
    errno = 0;
    unsigned long long val;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        val = std::strtoull(s.c_str() + 2, &end, 16);
    else
        val = std::strtoull(s.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0')
        return false;
    out = val;
    return true;
}

bool
hexToLeBytes(const std::string &hex_in, std::vector<uint8_t> &out)
{
    std::string hex = hex_in;
    if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
        hex = hex.substr(2);
    std::string clean;
    for (char ch : hex) {
        if (ch == '_')
            continue;
        if (!std::isxdigit((unsigned char)ch))
            return false;
        clean += ch;
    }
    if (clean.empty())
        return false;
    if (clean.size() % 2)
        clean = "0" + clean;
    out.clear();
    // Most significant byte first in the string -> reverse into LE order.
    for (size_t i = clean.size(); i >= 2; i -= 2) {
        out.push_back((uint8_t)std::strtoul(
            clean.substr(i - 2, 2).c_str(), nullptr, 16));
    }
    return true;
}

std::vector<uint8_t>
tileBytes(const std::vector<uint8_t> &src, size_t n)
{
    std::vector<uint8_t> out(n);
    for (size_t i = 0; i < n; ++i)
        out[i] = src[i % src.size()];
    return out;
}

std::string
leBytesToHex(const std::vector<uint8_t> &b)
{
    std::string s = "0x";
    char tmp[3];
    for (size_t i = b.size(); i > 0; --i) {
        std::snprintf(tmp, sizeof(tmp), "%02x", b[i - 1]);
        s += tmp;
    }
    return s;
}

std::string
jsonEscape(const std::string &s)
{
    std::string o;
    for (char ch : s) {
        switch (ch) {
          case '"': o += "\\\""; break;
          case '\\': o += "\\\\"; break;
          case '\n': o += "\\n"; break;
          case '\t': o += "\\t"; break;
          default:
            if ((unsigned char)ch < 0x20) {
                char tmp[8];
                std::snprintf(tmp, sizeof(tmp), "\\u%04x", ch);
                o += tmp;
            } else {
                o += ch;
            }
        }
    }
    return o;
}

/* ---------------------------------------------------------------------- */
/* SHA-256 (FIPS 180-4)                                                    */
/* ---------------------------------------------------------------------- */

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

Sha256::Sha256()
    : h{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f,
        0x9b05688c, 0x1f83d9ab, 0x5be0cd19}
{
}

void
Sha256::block(const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
            (uint32_t)p[4 * i + 2] << 8 | (uint32_t)p[4 * i + 3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^
            (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^
            (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void
Sha256::update(const uint8_t *data, size_t len)
{
    totalLen += len;
    while (len > 0) {
        size_t n = std::min(len, (size_t)64 - bufLen);
        std::memcpy(buf + bufLen, data, n);
        bufLen += n;
        data += n;
        len -= n;
        if (bufLen == 64) {
            block(buf);
            bufLen = 0;
        }
    }
}

std::string
Sha256::hexDigest()
{
    if (finalized)
        return digest;
    uint64_t bits = totalLen * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero = 0;
    while (bufLen != 56)
        update(&zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; ++i)
        lenb[i] = (uint8_t)(bits >> (56 - 8 * i));
    update(lenb, 8);
    char tmp[9];
    for (uint32_t v : h) {
        std::snprintf(tmp, sizeof(tmp), "%08x", v);
        digest += tmp;
    }
    finalized = true;
    return digest;
}

} // namespace cacheflex
} // namespace gem5
