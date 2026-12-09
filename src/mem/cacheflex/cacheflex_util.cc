#include "mem/cacheflex/cacheflex_util.hh"

#include <cctype>
#include <cstring>

namespace gem5
{
namespace cacheflex
{

static_assert(sizeof(cf_params::TRACE_OPS) / sizeof(cf_params::TRACE_OPS[0])
              == static_cast<size_t>(OpType::NumOps),
              "OpType must match the registry's gem5.trace_ops list");

OpType
opFromName(const std::string &name)
{
    for (size_t i = 0; i < static_cast<size_t>(OpType::NumOps); i++)
        if (name == cf_params::TRACE_OPS[i])
            return static_cast<OpType>(i);
    return OpType::NumOps;
}

const char *
opName(OpType op)
{
    return op < OpType::NumOps ? cf_params::TRACE_OPS[static_cast<int>(op)]
                               : "?";
}

const char *
errName(int code)
{
    switch (code) {
      case 0: return "";
      case cf_params::FAULT_ILLEGAL_BITMAP: return "ILLEGAL_BITMAP";
      case cf_params::FAULT_MISALIGNED: return "MISALIGNED";
      case cf_params::FAULT_OUT_OF_BOUNDS: return "OUT_OF_BOUNDS";
      case cf_params::FAULT_BACKING_INVALID: return "BACKING_INVALID";
      case cf_params::FAULT_NOT_ENABLED: return "NOT_ENABLED";
      default: return "UNKNOWN";
    }
}

int
errFromName(const std::string &name)
{
    const int codes[] = {cf_params::FAULT_ILLEGAL_BITMAP,
                         cf_params::FAULT_MISALIGNED,
                         cf_params::FAULT_OUT_OF_BOUNDS,
                         cf_params::FAULT_BACKING_INVALID,
                         cf_params::FAULT_NOT_ENABLED};
    for (int c : codes)
        if (name == errName(c))
            return c;
    return -1;
}

// ---------------------------------------------------------------- JSON
namespace
{

struct Cursor
{
    const std::string &s;
    size_t i = 0;
    void ws() { while (i < s.size() && isspace((unsigned char)s[i])) i++; }
    bool eat(char c) { ws(); if (i < s.size() && s[i] == c) { i++; return true; } return false; }
};

bool
parseString(Cursor &c, std::string &out, std::string &err)
{
    if (!c.eat('"')) { err = "expected string"; return false; }
    out.clear();
    while (c.i < c.s.size()) {
        char ch = c.s[c.i++];
        if (ch == '"')
            return true;
        if (ch == '\\') {
            if (c.i >= c.s.size()) break;
            char e = c.s[c.i++];
            switch (e) {
              case 'n': out += '\n'; break;
              case 't': out += '\t'; break;
              case 'r': out += '\r'; break;
              case 'b': out += '\b'; break;
              case 'f': out += '\f'; break;
              case 'u':
                // keep it simple: only ASCII escapes are supported
                if (c.i + 4 > c.s.size()) { err = "bad \\u"; return false; }
                out += (char)std::stoi(c.s.substr(c.i, 4), nullptr, 16);
                c.i += 4;
                break;
              default: out += e;
            }
        } else {
            out += ch;
        }
    }
    err = "unterminated string";
    return false;
}

} // anonymous namespace

bool
parseFlatJson(const std::string &line, JObj &out, std::string &err)
{
    Cursor c{line};
    out.clear();
    if (!c.eat('{')) { err = "expected '{'"; return false; }
    if (c.eat('}'))
        return true;
    while (true) {
        std::string key;
        c.ws();
        if (!parseString(c, key, err)) return false;
        if (!c.eat(':')) { err = "expected ':'"; return false; }
        c.ws();
        JVal v;
        if (c.i >= line.size()) { err = "truncated"; return false; }
        char ch = line[c.i];
        if (ch == '"') {
            v.kind = JVal::Str;
            if (!parseString(c, v.str, err)) return false;
        } else if (line.compare(c.i, 4, "null") == 0) {
            v.kind = JVal::Null; c.i += 4;
        } else if (line.compare(c.i, 4, "true") == 0) {
            v.kind = JVal::Bool; v.b = true; c.i += 4;
        } else if (line.compare(c.i, 5, "false") == 0) {
            v.kind = JVal::Bool; v.b = false; c.i += 5;
        } else if (ch == '-' || isdigit((unsigned char)ch)) {
            v.kind = JVal::Num;
            if (ch == '-') { v.neg = true; c.i++; }
            size_t st = c.i;
            while (c.i < line.size() && isdigit((unsigned char)line[c.i]))
                c.i++;
            if (c.i == st) { err = "bad number"; return false; }
            if (c.i < line.size() && (line[c.i] == '.' || line[c.i] == 'e'
                                      || line[c.i] == 'E')) {
                err = "only integer numbers are supported";
                return false;
            }
            v.num = std::stoull(line.substr(st, c.i - st));
        } else if (ch == '{' || ch == '[') {
            err = "nested objects/arrays are not supported (key " + key + ")";
            return false;
        } else {
            err = "unexpected character";
            return false;
        }
        out[key] = v;
        if (c.eat(','))
            continue;
        if (c.eat('}'))
            break;
        err = "expected ',' or '}'";
        return false;
    }
    c.ws();
    if (c.i != line.size()) { err = "trailing characters"; return false; }
    return true;
}

bool
hexToBytesLE(const std::string &hex, std::vector<uint8_t> &out)
{
    std::string h = hex;
    if (h.size() >= 2 && h[0] == '0' && (h[1] == 'x' || h[1] == 'X'))
        h = h.substr(2);
    if (h.empty())
        return false;
    for (char ch : h)
        if (!isxdigit((unsigned char)ch))
            return false;
    if (h.size() % 2)
        h = "0" + h;
    size_t n = h.size() / 2;
    out.assign(n, 0);
    for (size_t i = 0; i < n; i++) {
        // byte i (LSB first) comes from the end of the string
        std::string pair = h.substr(h.size() - 2 * (i + 1), 2);
        out[i] = (uint8_t)std::stoul(pair, nullptr, 16);
    }
    return true;
}

std::string
bytesToHexLE(const std::vector<uint8_t> &bytes)
{
    static const char *dig = "0123456789abcdef";
    std::string s = "0x";
    for (size_t i = bytes.size(); i-- > 0;) {
        s += dig[bytes[i] >> 4];
        s += dig[bytes[i] & 0xf];
    }
    return s;
}

bool
jvalToU64(const JVal &v, uint64_t &out)
{
    if (v.kind == JVal::Num) {
        if (v.neg) return false;
        out = v.num;
        return true;
    }
    if (v.kind == JVal::Str) {
        try {
            size_t pos = 0;
            out = std::stoull(v.str, &pos, 0);
            return pos == v.str.size();
        } catch (...) {
            return false;
        }
    }
    return false;
}

// -------------------------------------------------------------- SHA-256
namespace
{
const uint32_t K[64] = {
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
{
    const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                              0xa54ff53a, 0x510e527f, 0x9b05688c,
                              0x1f83d9ab, 0x5be0cd19};
    memcpy(h, init, sizeof(h));
}

void
Sha256::block(const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
               (uint32_t)p[4 * i + 2] << 8 | (uint32_t)p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5],
             g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void
Sha256::update(const uint8_t *data, size_t len)
{
    total += len;
    while (len) {
        size_t n = std::min(len, (size_t)64 - bufLen);
        memcpy(buf + bufLen, data, n);
        bufLen += n; data += n; len -= n;
        if (bufLen == 64) {
            block(buf);
            bufLen = 0;
        }
    }
}

std::string
Sha256::hexdigest()
{
    uint64_t bits = total * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero = 0;
    while (bufLen != 56)
        update(&zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++)
        lenb[i] = (uint8_t)(bits >> (56 - 8 * i));
    update(lenb, 8);
    static const char *dig = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 8; i++)
        for (int j = 28; j >= 0; j -= 4)
            s += dig[(h[i] >> j) & 0xf];
    return s;
}

} // namespace cacheflex
} // namespace gem5
