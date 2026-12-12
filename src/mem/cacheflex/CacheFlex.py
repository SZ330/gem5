# SPDX-License-Identifier: BSD-3-Clause
# CacheFlex gem5 model SimObjects (see specs/GEM5_MODEL_SPEC.md §2).

from m5.objects.ClockedObject import ClockedObject
from m5.params import *
from m5.proxy import *


class CacheFlexL2(ClockedObject):
    """512 KiB / 8-way / 1024-set / 64 B-line L2 with way-granular SPM
    (geometry from the generated cf_params.h)."""

    type = "CacheFlexL2"
    cxx_header = "mem/cacheflex/cacheflex_l2.hh"
    cxx_class = "gem5::CacheFlexL2"

    mem_side = RequestPort("Backing memory (SimpleMemory or MemCtrl)")
    system = Param.System(Parent.any, "System (for the requestor id)")

    vlen_bits = Param.Unsigned(512, "Vector length: 256, 512 or 1024")

    tag_latency = Param.Cycles(4, "Tag lookup before a miss is sent")
    hit_latency = Param.Cycles(12, "Tag + data array cache hit latency")
    spm_latency = Param.Cycles(
        6, "SPM data-array access latency (no tag match / coherence)"
    )
    fill_latency = Param.Cycles(2, "Fill response to data return")
    serialize_latency = Param.Cycles(
        4, "SPM_CONFIG / SPM_ALLOC / ILLEGAL dealloc completion latency"
    )
    issue_cycles = Param.Unsigned(1, "Pipeline cycles per 64 B slot touched")
    mshrs = Param.Unsigned(16, "Outstanding memory reads")
    write_buffers = Param.Unsigned(16, "Outstanding posted memory writes")

    mem_base = Param.Addr(0x80000000, "Backing memory base address")
    mem_size = Param.MemorySize("256MiB", "Backing memory size")


class CacheFlexTraceDriver(ClockedObject):
    """Replays a JSONL CacheFlex trace and writes the JSON receipt."""

    type = "CacheFlexTraceDriver"
    cxx_header = "mem/cacheflex/trace_driver.hh"
    cxx_class = "gem5::CacheFlexTraceDriver"

    l2 = Param.CacheFlexL2("CacheFlexL2 to drive")
    trace_file = Param.String("JSONL trace")
    receipt_file = Param.String("", "JSON receipt output path")
    mode = Param.String("CF", "BL (cache-only baseline) or CF")
    mem_mode = Param.String("simple", "simple or ddr4 (recorded in receipt)")
    workload = Param.String("", "Workload id (recorded in receipt)")
    max_inflight = Param.Unsigned(
        16, "Ops in flight (models the core's memory-level parallelism)"
    )
