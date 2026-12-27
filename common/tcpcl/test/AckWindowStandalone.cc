// SPDX-License-Identifier: Apache-2.0
#include "../src/TcpclV4AckWindow.h"
#include <cassert>

int main() {
    using namespace hdtn::tcpclv4;
    assert(segments(4096, 4096) == 1);
    assert(segments(4097, 4096) == 2);
    assert(segments(UINT64_MAX, 1) == UINT64_MAX);
    assert(segments(100, 0) == 0);
    assert(ackWindow(segments(UINT64_MAX, 4096), 20) == MaxPendingSegments);
    assert(ackWindow(UINT64_MAX, UINT64_MAX) == MaxPendingSegments);
    assert(ackWindow(16, 20) == 320);
    assert(ackWindow(16, 0) == 0);
    assert(canQueue(4097, 4096, UINT64_MAX, 18, 20));
    assert(!canQueue(4097, 4096, UINT64_MAX, 19, 20));
    assert(!canQueue(4097, 4096, 4096, 0, 20));
    assert(!canQueue(1, 0, 4096, 0, 20));
    assert(!canQueue(1, 1, 0, 0, 20));
    assert(!canQueue(1, 1, 1, 21, 20));
}
