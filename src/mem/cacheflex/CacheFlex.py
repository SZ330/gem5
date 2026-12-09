# CacheFlex L2/SPM performance model SimObjects.
#
# CacheFlexL2: 512 KiB / 8-way / 1024-set / 64 B-line L2 whose ways can be
# repurposed as a software-managed scratchpad (SPM).  Geometry is fixed by the
# frozen registry (gem5_model/generated/cf_params.h); only timing knobs and the
# vector width are parameters here.
#
# CacheFlexTraceDriver: replays a JSONL op trace against a CacheFlexL2 in
# timing mode, checks expectations, hashes returned data and writes a JSON
# receipt before exiting the simulation loop.

from m5.objects.ClockedObject import ClockedObject
from m5.params import *
from m5.proxy import *


class CacheFlexL2(ClockedObject):
    type = "CacheFlexL2"
    cxx_header = "mem/cacheflex/cacheflex_l2.hh"
    cxx_class = "gem5::CacheFlexL2"

    mem_side = RequestPort("Port to backing memory (SimpleMemory / MemCtrl)")
    system = Param.System(Parent.any, "System (for the requestor id)")

    vlen_bits = Param.Unsigned(512, "Vector length in bits (256/512/1024)")

    # ---- timing (all in L2 clock cycles) ----
    tag_latency = Param.Cycles(6, "Tag lookup latency")
    data_latency = Param.Cycles(8, "Data array access latency")
    spm_latency = Param.Cycles(
        8, "SPM data-array access latency (no tag match)"
    )
    fill_latency = Param.Cycles(
        2, "Fill-to-response latency (critical data forward)"
    )
    conv_latency = Param.Cycles(
        1, "Extra cycles per lazily converted slot (state/tag write)"
    )
    fault_latency = Param.Cycles(1, "Latency of a faulting op")
    mgmt_latency = Param.Cycles(
        2, "Latency of SPM_CONFIG / SPM_ALLOC (after drain)"
    )
    sweep_slots_per_cycle = Param.Unsigned(
        1, "Slots checked per cycle by the dealloc sweep"
    )
    port_bytes_per_cycle = Param.Unsigned(
        64, "Data-array port bandwidth (bytes per cycle)"
    )
    mshrs = Param.Unsigned(16, "Outstanding memory reads (fills + SPM_CP)")
    write_buffers = Param.Unsigned(16, "Outstanding memory writes")


class CacheFlexTraceDriver(ClockedObject):
    type = "CacheFlexTraceDriver"
    cxx_header = "mem/cacheflex/trace_driver.hh"
    cxx_class = "gem5::CacheFlexTraceDriver"

    l2 = Param.CacheFlexL2("CacheFlex L2 under test")
    trace = Param.String("JSONL trace file")
    receipt = Param.String("Output JSON receipt path")
    mode = Param.String("CF", "BL or CF (recorded in the receipt)")
    mem_mode = Param.String("", "Memory mode label (recorded in receipt)")
    window = Param.Unsigned(
        32, "Max outstanding (issued, not completed) ops"
    )
