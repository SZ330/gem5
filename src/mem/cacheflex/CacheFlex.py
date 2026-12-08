# CacheFlex L2/SPM performance model SimObjects.
from m5.objects.ClockedObject import ClockedObject
from m5.params import *
from m5.proxy import *


class CacheFlexL2(ClockedObject):
    type = "CacheFlexL2"
    cxx_header = "mem/cacheflex/cacheflex_l2.hh"
    cxx_class = "gem5::CacheFlexL2"

    cpu_side = ResponsePort("Port receiving CacheFlex operations (trace driver)")
    mem_side = RequestPort("Port to the backing memory (SimpleMemory or MemCtrl)")
    system = Param.System(Parent.any, "System (for the requestor id)")

    vlen_bits = Param.Unsigned(512, "Vector length (256, 512 or 1024)")
    tag_latency = Param.Cycles(12, "Tag lookup latency of a normal cache access")
    data_latency = Param.Cycles(4, "Data array access latency")
    spm_latency = Param.Cycles(4, "Dedicated SPM port latency (no tag match)")
    response_latency = Param.Cycles(2, "Latency to return a response")
    sweep_sets_per_cycle = Param.Unsigned(
        8, "Sets examined per cycle by the deallocation sweep"
    )
    dram_base = Param.Addr(0x80000000, "Base of the backing DRAM range")
    dram_size = Param.MemorySize("256MiB", "Size of the backing DRAM range")


class CacheFlexTraceDriver(ClockedObject):
    type = "CacheFlexTraceDriver"
    cxx_header = "mem/cacheflex/trace_driver.hh"
    cxx_class = "gem5::CacheFlexTraceDriver"

    port = RequestPort("Port to the CacheFlexL2 cpu_side")
    system = Param.System(Parent.any, "System (for the requestor id)")
    l2 = Param.CacheFlexL2("The CacheFlex L2 (counters for the receipt)")
    trace = Param.String("JSONL trace to replay")
    receipt = Param.String("", "Path of the JSON receipt to write")
    trace_name = Param.String("", "Trace name recorded in the receipt")
    mode = Param.String("CF", "BL (cache only) or CF (CacheFlex)")
    mem_mode_name = Param.String("ddr4", "simple or ddr4 (recorded in receipt)")
    vlen_bits = Param.Unsigned(512, "Vector length (recorded in receipt)")
    issue_gap = Param.Cycles(1, "Cycles between a response and the next op")
