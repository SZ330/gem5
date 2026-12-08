#include "mem/cacheflex/cf_json.hh"

#include <cstdint>
#include <cstdio>

namespace gem5
{
namespace cacheflex
{

namespace
{

class Parser
{
  public:
    Parser(const std::string &s) : s(s) {}

    bool
    parseTop(JsonObject &out, std::string &err)
    {
        skipWs();
        if (!expect('{'))
            return fail(err, "expected '{'");
        skipWs();
        if (peek() == '}') {
            ++pos;
        } else {
            while (true) {
                skipWs();
                std::string key;
                if (peek() != '"' || !parseString(key))
                    return fail(err, "expected string key");
                skipWs();
                if (!expect(':'))
                    return fail(err, "expected ':'");
                skipWs();
                JsonValue v;
                if (!parseValue(v, 0))
                    return fail(err, "bad value for key '" + key + "'");
                out.emplace_back(std::move(key), std::move(v));
                skipWs();
                if (peek() == ',') {
                    ++pos;
                    continue;
                }
                if (peek() == '}') {
                    ++pos;
                    break;
                }
                return fail(err, "expected ',' or '}'");
            }
        }
        skipWs();
        if (pos != s.size())
            return fail(err, "trailing characters after object");
        return true;
    }

  private:
    const std::string &s;
    size_t pos = 0;
    std::string why;

    char peek() const { return pos < s.size() ? s[pos] : '\0'; }

    bool
    expect(char c)
    {
        if (peek() != c)
            return false;
        ++pos;
        return true;
    }

    void
    skipWs()
    {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' ||
                                  s[pos] == '\r' || s[pos] == '\n'))
            ++pos;
    }

    bool
    fail(std::string &err, const std::string &msg)
    {
        err = msg + " at column " + std::to_string(pos + 1);
        if (!why.empty())
            err += " (" + why + ")";
        return false;
    }

    static int
    hexVal(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    bool
    parseHex4(uint32_t &cp)
    {
        if (pos + 4 > s.size())
            return false;
        cp = 0;
        for (int i = 0; i < 4; ++i) {
            int h = hexVal(s[pos++]);
            if (h < 0)
                return false;
            cp = (cp << 4) | static_cast<uint32_t>(h);
        }
        return true;
    }

    static void
    appendUtf8(std::string &out, uint32_t cp)
    {
        if (cp < 0x80) {
            out += static_cast<char>(cp);
        } else if (cp < 0x800) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }

    bool
    parseString(std::string &out)
    {
        if (!expect('"'))
            return false;
        while (pos < s.size()) {
            char c = s[pos++];
            if (c == '"')
                return true;
            if (static_cast<unsigned char>(c) < 0x20) {
                why = "control character in string";
                return false;
            }
            if (c != '\\') {
                out += c;
                continue;
            }
            if (pos >= s.size())
                return false;
            char e = s[pos++];
            switch (e) {
              case '"': out += '"'; break;
              case '\\': out += '\\'; break;
              case '/': out += '/'; break;
              case 'b': out += '\b'; break;
              case 'f': out += '\f'; break;
              case 'n': out += '\n'; break;
              case 'r': out += '\r'; break;
              case 't': out += '\t'; break;
              case 'u': {
                uint32_t cp;
                if (!parseHex4(cp))
                    return false;
                if (cp >= 0xD800 && cp < 0xDC00) {
                    uint32_t lo;
                    if (!expect('\\') || !expect('u') || !parseHex4(lo) ||
                        lo < 0xDC00 || lo >= 0xE000) {
                        why = "bad surrogate pair";
                        return false;
                    }
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                } else if (cp >= 0xDC00 && cp < 0xE000) {
                    why = "lone low surrogate";
                    return false;
                }
                appendUtf8(out, cp);
                break;
              }
              default:
                why = "bad escape";
                return false;
            }
        }
        why = "unterminated string";
        return false;
    }

    bool
    parseNumber(std::string &out)
    {
        size_t start = pos;
        if (peek() == '-')
            ++pos;
        if (peek() == '0') {
            ++pos;
        } else if (peek() >= '1' && peek() <= '9') {
            while (peek() >= '0' && peek() <= '9')
                ++pos;
        } else {
            return false;
        }
        if (peek() == '.') {
            ++pos;
            if (!(peek() >= '0' && peek() <= '9'))
                return false;
            while (peek() >= '0' && peek() <= '9')
                ++pos;
        }
        if (peek() == 'e' || peek() == 'E') {
            ++pos;
            if (peek() == '+' || peek() == '-')
                ++pos;
            if (!(peek() >= '0' && peek() <= '9'))
                return false;
            while (peek() >= '0' && peek() <= '9')
                ++pos;
        }
        out = s.substr(start, pos - start);
        return true;
    }

    bool
    parseLiteral(const char *lit)
    {
        size_t n = 0;
        while (lit[n])
            ++n;
        if (s.compare(pos, n, lit) != 0)
            return false;
        pos += n;
        return true;
    }

    bool
    parseValue(JsonValue &v, int depth)
    {
        if (depth > 64) {
            why = "nesting too deep";
            return false;
        }
        char c = peek();
        if (c == '"') {
            v.kind = JsonValue::Kind::String;
            return parseString(v.text);
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            v.kind = JsonValue::Kind::Number;
            return parseNumber(v.text);
        }
        if (c == 't' || c == 'f') {
            v.kind = JsonValue::Kind::Bool;
            v.text = (c == 't') ? "true" : "false";
            return parseLiteral(c == 't' ? "true" : "false");
        }
        if (c == 'n') {
            v.kind = JsonValue::Kind::Null;
            return parseLiteral("null");
        }
        if (c == '[' || c == '{') {
            v.kind = JsonValue::Kind::Composite;
            const char close = (c == '[') ? ']' : '}';
            ++pos;
            skipWs();
            if (peek() == close) {
                ++pos;
                return true;
            }
            while (true) {
                skipWs();
                if (c == '{') {
                    std::string k;
                    if (peek() != '"' || !parseString(k))
                        return false;
                    skipWs();
                    if (!expect(':'))
                        return false;
                    skipWs();
                }
                JsonValue inner;
                if (!parseValue(inner, depth + 1))
                    return false;
                skipWs();
                if (peek() == ',') {
                    ++pos;
                    continue;
                }
                return expect(close);
            }
        }
        return false;
    }
};

} // anonymous namespace

bool
parseJsonObject(const std::string &line, JsonObject &out, std::string &err)
{
    out.clear();
    Parser p(line);
    return p.parseTop(out, err);
}

std::string
jsonEscape(const std::string &s)
{
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
          case '"': out += "\\\""; break;
          case '\\': out += "\\\\"; break;
          case '\n': out += "\\n"; break;
          case '\r': out += "\\r"; break;
          case '\t': out += "\\t"; break;
          default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out += static_cast<char>(c);
            }
        }
    }
    return out;
}

} // namespace cacheflex
} // namespace gem5
