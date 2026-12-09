from m5.objects.ClockedObject import ClockedObject
from m5.params import *
from m5.proxy import *


class CacheFlexL2(ClockedObject):
    """512 KiB / 8-way / 1024-set / 64 B CacheFlex L2 + scratchpad (geometry from cf_params.h)."""

    type = "CacheFlexL2"
    cxx_header = "mem/cacheflex/cacheflex_l2.hh"
    cxx_class = "gem5::CacheFlexL2"

    mem_side = RequestPort("Memory-side port (SimpleMemory or MemCtrl)")
    system = Param.System(Parent.any, "System (requestor id)")
    vlen_bits = Param.Unsigned(512, "Vector length: 256, 512 or 1024")
    tag_latency = Param.Cycles(6, "Tag/directory access (every op except direct SPM_LD/SPM_ST)")
    data_latency = Param.Cycles(8, "Data array access of a normal cache hit/fill")
    spm_latency = Param.Cycles(8, "Direct SPM access (no tag match); +1 per extra 64 B slot")
    conv_latency = Param.Cycles(6, "Extra cycles per lazily converted slot")
    mem_base = Param.Addr(0x80000000, "Trace/RTL physical address of memory offset 0")
    mem_size = Param.MemorySize("256MiB", "Backing memory size")


class CacheFlexTraceDriver(ClockedObject):
    """Replays a CacheFlex op file on a CacheFlexL2 and writes the JSON receipt."""

    type = "CacheFlexTraceDriver"
    cxx_header = "mem/cacheflex/cacheflex_trace_driver.hh"
    cxx_class = "gem5::CacheFlexTraceDriver"

    l2 = Param.CacheFlexL2("The CacheFlex L2 to drive")
    op_file = Param.String("Op file written by gem5_model/run_gem5.py")
    out_file = Param.String("JSON receipt path")
    trace_name = Param.String("", "Trace name for the receipt")
    mode = Param.String("CF", "BL or CF")
