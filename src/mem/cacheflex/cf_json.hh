/*
 * Minimal strict parser for one flat JSON object per line (CacheFlex trace
 * format, gem5_model/TRACE_SCHEMA.md section 1).
 */

#ifndef __MEM_CACHEFLEX_CF_JSON_HH__
#define __MEM_CACHEFLEX_CF_JSON_HH__

#include <string>
#include <utility>
#include <vector>

namespace gem5
{
namespace cacheflex
{

struct JsonValue
{
    enum class Kind { String, Number, Bool, Null, Composite };
    Kind kind = Kind::Null;
    /** Unescaped content for String, raw token for Number/Bool. */
    std::string text;
};

using JsonObject = std::vector<std::pair<std::string, JsonValue>>;

/**
 * Parse `line` as exactly one JSON object (surrounding whitespace allowed).
 * Nested objects/arrays are accepted syntactically and reported as
 * Kind::Composite. Returns false and sets `err` on any syntax error.
 */
bool parseJsonObject(const std::string &line, JsonObject &out,
                     std::string &err);

/** Escape `s` as the contents of a JSON string literal (no quotes). */
std::string jsonEscape(const std::string &s);

} // namespace cacheflex
} // namespace gem5

#endif // __MEM_CACHEFLEX_CF_JSON_HH__
