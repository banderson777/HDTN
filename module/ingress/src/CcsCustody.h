// Licensed under Apache-2.0. Local HDTN extension, CCSDS 734.6-O-1 §§3–4.
#pragma once
#include "codec/BundleViewV7.h"
#include <condition_variable>
#include <functional>
#include <mutex>
#include <thread>
#include <sqlite3.h>

/// Single trusted route. Ingress serializes durable decisions. A separate
/// worker feeds retained bytes back through HDTN routing without re-admission.
class CcsCustody {
public:
    using Bytes = padded_vector_uint8_t;
    using Send = std::function<void(Bytes&)>;
    /// Validate the peer binding and recover pending offers before enabling ingress.
    CcsCustody(uint64_t local, uint64_t maxBytes, Send send);
    /// Stop retry work before the ingress sockets are destroyed.
    ~CcsCustody();
    /// Reject a priority integer, malformed CTEB or duplicate type 13
    /// before forwarding or changing any hop fields in a CCSDS process.
    static bool ValidateTransit(const BundleViewV7& bv);
    /// Start after routing and the ingress ACK reader have been initialized.
    void Start();
    /// Drain callbacks without holding the SQLite mutex.
    void Stop();
    /// Consume a checked administrative bundle or admit a rendered data bundle.
    bool Process(BundleViewV7& bv, bool admin);
private:
    /// Select due work, charge residence time and retry outside the lock.
    void Run();
    /// Apply verified signal ranges atomically. Refusals never release data.
    void Release(BundleViewV7& bv);
    /// Commit the replacement CTEB and protected wire before building a CCS.
    Bytes Admit(BundleViewV7& bv);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db;
    const uint64_t local, upstream, downstream, limit, retry, capacity;
    Send send;
    std::mutex mutex;
    std::condition_variable wake;
    bool stopping = false;
    std::thread worker;
};
