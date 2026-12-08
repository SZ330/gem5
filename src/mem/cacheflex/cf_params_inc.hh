/*
 * Single include point for the generated gem5_model/generated/cf_params.h
 * (include path added by this directory's SConscript; .cc files only).
 *
 * GCC 14 emits -Waddress for the generated self-check static_asserts that
 * compare constexpr lookup results (decodeInsn/profileForVlen) with nullptr;
 * the generated file must not be edited, so the warning is scoped here.
 */

#ifndef __MEM_CACHEFLEX_CF_PARAMS_INC_HH__
#define __MEM_CACHEFLEX_CF_PARAMS_INC_HH__

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Waddress"
#endif

#include "cf_params.h"

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

#endif // __MEM_CACHEFLEX_CF_PARAMS_INC_HH__
