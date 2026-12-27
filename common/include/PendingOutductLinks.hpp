// SPDX-License-Identifier: Apache-2.0
#ifndef HDTN_PENDING_OUTDUCT_LINKS_HPP
#define HDTN_PENDING_OUTDUCT_LINKS_HPP

#include <cstddef>
#include <cstdint>
#include <map>

namespace hdtn {
// The router and egress publish on separate sockets. Each receiving worker
// owns its own startup state. A contact can close before capabilities arrive.
class PendingOutductLinks {
public:
    explicit PendingOutductLinks(std::size_t configuredCount) : m_limit(configuredCount) {}

    // Bound memory by the local configuration, never by a message's index.
    bool Record(std::uint64_t index, bool up) {
        if (index >= m_limit) {
            return false;
        }
        m_latest[index] = up;
        return true;
    }

    // The capability vector is indexed by the transmitted ordinal. Check
    // the entire snapshot before publishing even its first element.
    template <typename List>
    static bool Ordered(const List& capabilities) {
        std::uint64_t expected = 0;
        for (const auto& capability : capabilities) {
            if (capability.outductArrayIndex != expected++) {
                return false;
            }
        }
        return true;
    }

    // The installed set can be smaller than the configured set. Never replay
    // an unknown index, even if it was valid against the initial bound.
    template <typename Apply>
    std::size_t Replay(std::size_t installedCount, Apply apply) {
        std::size_t rejected = 0;
        for (const auto& change : m_latest) {
            if (change.first < installedCount) {
                apply(change.first, change.second);
            }
            else {
                ++rejected;
            }
        }
        m_latest.clear();
        return rejected;
    }

private:
    const std::size_t m_limit;
    std::map<std::uint64_t, bool> m_latest;
};
} // namespace hdtn
#endif
