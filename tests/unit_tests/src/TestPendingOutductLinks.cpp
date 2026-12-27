// SPDX-License-Identifier: Apache-2.0
#include <boost/test/unit_test.hpp>
#include "../../../common/include/PendingOutductLinks.hpp"
#include <vector>

BOOST_AUTO_TEST_CASE(StartupLinksKeepLatestStatePerOutduct)
{
    hdtn::PendingOutductLinks events(3);
    BOOST_REQUIRE(events.Record(0, true));
    BOOST_REQUIRE(events.Record(1, false));
    BOOST_REQUIRE(events.Record(0, false));
    BOOST_REQUIRE(events.Record(1, true));
    for (unsigned i = 0; i < 4096; ++i) {
        BOOST_REQUIRE(events.Record(1, true));
    }
    unsigned changes = 0;
    bool states[] = {true, false, false};
    const auto apply = [&](uint64_t index, bool up) {
        BOOST_REQUIRE_LT(index, 2U);
        states[index] = up;
        ++changes;
    };
    BOOST_CHECK_EQUAL(events.Replay(3, apply), 0U);
    BOOST_CHECK(!states[0]);
    BOOST_CHECK(states[1]);
    BOOST_CHECK(!states[2]);
    BOOST_CHECK_EQUAL(changes, 2U);
    BOOST_CHECK_EQUAL(events.Replay(3, apply), 0U);
    BOOST_CHECK_EQUAL(changes, 2U);
}

BOOST_AUTO_TEST_CASE(StartupLinksRequireConfiguredAndInstalledIndex)
{
    hdtn::PendingOutductLinks empty(0);
    BOOST_CHECK(!empty.Record(0, true));
    hdtn::PendingOutductLinks events(3);
    BOOST_CHECK(!events.Record(UINT64_MAX, false));
    BOOST_CHECK(!events.Record(3, true));
    BOOST_REQUIRE(events.Record(2, true));
    BOOST_REQUIRE(events.Record(0, true));
    unsigned changes = 0;
    const auto apply = [&](uint64_t index, bool up) {
        BOOST_CHECK_EQUAL(index, 0U);
        BOOST_CHECK(up);
        ++changes;
    };
    BOOST_CHECK_EQUAL(events.Replay(1, apply), 1U);
    BOOST_CHECK_EQUAL(events.Replay(3, apply), 0U);
    BOOST_CHECK_EQUAL(changes, 1U);
}

BOOST_AUTO_TEST_CASE(StartupLinksCheckWholeSnapshot)
{
    struct Capability { uint64_t outductArrayIndex; };
    std::vector<Capability> snapshot = {{0}, {1}, {2}};
    BOOST_CHECK(hdtn::PendingOutductLinks::Ordered(snapshot));
    snapshot[2].outductArrayIndex = 1;
    BOOST_CHECK(!hdtn::PendingOutductLinks::Ordered(snapshot));
    snapshot[2].outductArrayIndex = UINT64_MAX;
    BOOST_CHECK(!hdtn::PendingOutductLinks::Ordered(snapshot));
    snapshot[0].outductArrayIndex = 1;
    snapshot[1].outductArrayIndex = 0;
    snapshot[2].outductArrayIndex = 2;
    BOOST_CHECK(!hdtn::PendingOutductLinks::Ordered(snapshot));
}
