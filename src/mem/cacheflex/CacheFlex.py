# SPDX-License-Identifier: BSD-3-Clause
# CacheFlex gem5 SimObjects (see cacheflex_l2.hh / trace_driver.hh).
from m5.objects.ClockedObject import ClockedObject
from m5.params import *
from m5.proxy import *


class CacheFlexL2(ClockedObject):
    type = "CacheFlexL2"
    cxx_header = "mem/cacheflex/cacheflex_l2.hh"
    cxx_class = "gem5::CacheFlexL2"

    mem_side = RequestPort("Memory-side port (fills, writebacks, spills)")
    system = Param.System(Parent.any, "System (for the requestor id)")

    vlen_bits = Param.Unsigned(512, "RVV VLEN in bits (256, 512 or 1024)")
    mem_base = Param.Addr(
        0x80000000,
        "Trace-space base of DRAM; memory address = trace address - mem_base",
    )
    mem_size = Param.Addr(0x10000000, "Size of the modelled memory range")

    # Model timing parameters (L2 clock cycles).  These are model choices
    # documented in results/summary_gem5.md, not measured values.
    tag_latency = Param.Cycles(4, "Tag lookup before a miss is sent")
    hit_latency = Param.Cycles(12, "Normal cache hit latency")
    # SPM direct access skips the tag stage: hit_latency - tag_latency.
    spm_latency = Param.Cycles(8, "SPM direct-access latency (no tag match)")
    fill_latency = Param.Cycles(4, "Fill response to data-return latency")
    ctrl_latency = Param.Cycles(2, "SPM_CONFIG/ALLOC/DEALLOC control cost")
    sweep_cycles_per_set = Param.Unsigned(
        1, "Deallocation sweep cost per set per returned way"
    )
    beat_bytes = Param.Unsigned(64, "Data-array bytes per cycle")
    wb_entries = Param.Unsigned(16, "Posted write-buffer entries")
    bridge_entries = Param.Unsigned(
        16, "Outstanding asynchronous SPM_CP bridge reads"
    )


class CacheFlexTraceDriver(ClockedObject):
    type = "CacheFlexTraceDriver"
    cxx_header = "mem/cacheflex/trace_driver.hh"
    cxx_class = "gem5::CacheFlexTraceDriver"

    l2 = Param.CacheFlexL2("CacheFlex L2 to drive")
    trace_bin = Param.String("Pre-parsed binary trace (from run_gem5.py)")
    receipt = Param.String("Output JSON receipt path")
    trace_name = Param.String("", "Original trace path (for the receipt)")
    mode = Param.String("CF", "BL or CF (receipt label)")
    meta_json = Param.String("{}", "Trace metadata JSON copied to receipt")
    issue_latency = Param.Cycles(1, "Cycles between op completion and issue")
