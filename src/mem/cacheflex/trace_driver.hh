/*
 * CacheFlexTraceDriver: replays a JSONL CacheFlex trace against CacheFlexL2 in timing mode, checks
 * optional expect_err / expect_rdata, hashes all returned read data (SHA-256) and writes a JSON receipt.
 */
#ifndef __MEM_CACHEFLEX_TRACE_DRIVER_HH__
#define __MEM_CACHEFLEX_TRACE_DRIVER_HH__

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "mem/cacheflex/cacheflex_l2.hh"
#include "mem/cacheflex/cacheflex_op.hh"
#include "mem/port.hh"
#include "params/CacheFlexTraceDriver.hh"
#include "sim/clocked_object.hh"

namespace gem5
{

class Sha256
{
  public:
    Sha256();
    void update(const uint8_t *d, size_t n);
    std::string hexdigest();
  private:
    void block(const uint8_t *p);
    uint32_t h[8];
    uint8_t buf[64];
    size_t blen = 0;
    uint64_t total = 0;
};

class CacheFlexTraceDriver : public ClockedObject
{
  private:
    class DriverPort : public RequestPort
    {
        CacheFlexTraceDriver &owner;
      public:
        DriverPort(const std::string &name, CacheFlexTraceDriver &o)
            : RequestPort(name), owner(o) {}
        bool recvTimingResp(PacketPtr pkt) override { return owner.recvResp(pkt); }
        void recvReqRetry() override { owner.retry(); }
    };

    struct Entry
    {
        std::shared_ptr<CacheFlexOpExt> op;
        bool hasExpectErr = false;
        int expectErr = 0;
        bool hasExpectRdata = false;
        uint64_t expectRdata = 0;
        unsigned line = 0;
    };

    DriverPort port;
    RequestorID requestorId;
    CacheFlexL2 *l2;
    std::string tracePath, receiptPath, traceName, mode, memModeName;
    unsigned vlenBits;
    Cycles issueGap;

    std::vector<Entry> entries;
    size_t next = 0;
    PacketPtr blocked = nullptr;
    Tick startTick = 0;
    uint64_t faults = 0, mismatches = 0;
    std::vector<std::string> mismatchMsgs;
    Sha256 sha;
    uint64_t readBytes = 0;

    EventFunctionWrapper issueEvent;

    void parseTrace();
    void issue();
    void retry();
    bool recvResp(PacketPtr pkt);
    void finish();
    void mismatch(const std::string &m);

  public:
    CacheFlexTraceDriver(const CacheFlexTraceDriverParams &p);
    Port &getPort(const std::string &if_name, PortID idx = InvalidPortID) override;
    void startup() override;
};

} // namespace gem5

#endif // __MEM_CACHEFLEX_TRACE_DRIVER_HH__
