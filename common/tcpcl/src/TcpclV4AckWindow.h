// SPDX-License-Identifier: Apache-2.0
#ifndef HDTN_TCPCLV4_ACK_WINDOW_H
#define HDTN_TCPCLV4_ACK_WINDOW_H

#include <cstdint>

namespace hdtn {
namespace tcpclv4 {

// A peer advertises what it can receive. It cannot dictate how much
// acknowledgement state this endpoint provisionally allocates.
constexpr uint64_t MaxPendingSegments = 65536;

inline uint64_t segments(uint64_t bytes, uint64_t segment) noexcept {
    return (bytes && segment) ? 1 + (bytes - 1) / segment : 0;
}

inline uint64_t ackWindow(uint64_t perTransfer, uint64_t transfers) noexcept {
    if (!transfers || !perTransfer) return 0;
    return (perTransfer > MaxPendingSegments / transfers)
        ? MaxPendingSegments : perTransfer * transfers;
}

inline bool canQueue(uint64_t bytes, uint64_t segment, uint64_t transfer,
                     uint64_t pending, uint64_t limit) noexcept {
    return bytes && segment && bytes <= transfer && pending < limit
        && segments(bytes, segment) <= limit - pending;
}
}
}
#endif
