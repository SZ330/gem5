# CacheFlex L2/SPM gem5 model. Behavioral contract: gem5_model/TRACE_SCHEMA.md.

from m5.objects.ClockedObject import ClockedObject
from m5.params import *
from m5.proxy import *


class CacheFlexL2(ClockedObject):
    type = "CacheFlexL2"
    cxx_header = "mem/cacheflex/cacheflex_l2.hh"
    cxx_class = "gem5::CacheFlexL2"

    mem_side = RequestPort(
        "Port to backing memory (fills, writebacks, spills)"
    )

    system = Param.System(Parent.any, "System this L2 belongs to")

    vlen_bits = Param.Unsigned(512, "Vector length in bits (256/512/1024)")
    spm_enabled = Param.Bool(
        True, "CacheFlex SPM support (False = BL baseline, no SPM ops)"
    )
    mem_range = Param.AddrRange("Physical memory range behind mem_side")

    hit_latency = Param.Cycles(14, "Tag/data lookup latency of cache ops")
    spm_latency = Param.Cycles(8, "Latency of SPM data and bridge ops")
    ctrl_latency = Param.Cycles(
        1, "Latency of SPM control ops (config/alloc/dealloc)"
    )


class CacheFlexTraceDriver(ClockedObject):
    type = "CacheFlexTraceDriver"
    cxx_header = "mem/cacheflex/cacheflex_trace_driver.hh"
    cxx_class = "gem5::CacheFlexTraceDriver"

    l2 = Param.CacheFlexL2("CacheFlex L2 the trace ops are issued to")
    trace = Param.String("JSONL trace path (TRACE_SCHEMA.md section 1)")
    receipt = Param.String("Output receipt JSON path")
    mode = Param.String("CF", "BL (baseline, no SPM ops) or CF")
    mem_mode = Param.String("simple", "Memory mode label for the receipt")
    issue_latency = Param.Cycles(1, "Cycles between op completion and issue")
