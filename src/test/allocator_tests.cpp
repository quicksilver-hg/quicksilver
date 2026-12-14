// Copyright (c) 2012-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/system.h>
#include <support/allocators/secure.h>
#include <support/lockedpool.h>

#include <limits>
#include <cstddef>
#include <cstdint>
#include <new>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(allocator_tests)

BOOST_AUTO_TEST_CASE(arena_tests)
{
    const size_t synth_size = 1024*1024;
    std::vector<std::byte> backing(synth_size);
    Arena b(backing.data(), synth_size, 16);
    void *chunk = b.alloc(1000);
    BOOST_CHECK(chunk != nullptr);
    BOOST_CHECK(b.stats().used == 1008); // Aligned to 16
    BOOST_CHECK(b.stats().total == synth_size); // Nothing has disappeared?
    b.free(chunk);
    BOOST_CHECK(b.stats().used == 0);
    BOOST_CHECK(b.stats().free == synth_size);
    try { // Test exception on double-free
        b.free(chunk);
        BOOST_CHECK(0);
    } catch(std::runtime_error &)
    {
    }

    void *a0 = b.alloc(128);
    void *a1 = b.alloc(256);
    void *a2 = b.alloc(512);
    BOOST_CHECK(b.stats().used == 896);
    BOOST_CHECK(b.stats().total == synth_size);
    b.free(a0);
    BOOST_CHECK(b.stats().used == 768);
    b.free(a1);
    BOOST_CHECK(b.stats().used == 512);
    void *a3 = b.alloc(128);
    BOOST_CHECK(b.stats().used == 640);
    b.free(a2);
    BOOST_CHECK(b.stats().used == 128);
    b.free(a3);
    BOOST_CHECK(b.stats().used == 0);
    BOOST_CHECK_EQUAL(b.stats().chunks_used, 0U);
    BOOST_CHECK(b.stats().total == synth_size);
    BOOST_CHECK(b.stats().free == synth_size);
    BOOST_CHECK_EQUAL(b.stats().chunks_free, 1U);

    std::vector<void*> addr;
    BOOST_CHECK(b.alloc(0) == nullptr); // allocating 0 always returns nullptr
    // Sweeping allocate all memory
    addr.reserve(2048);
    for (int x=0; x<1024; ++x)
        addr.push_back(b.alloc(1024));
    BOOST_CHECK(b.stats().free == 0);
    BOOST_CHECK(b.alloc(1024) == nullptr); // memory is full, this must return nullptr
    BOOST_CHECK(b.alloc(0) == nullptr);
    for (int x=0; x<1024; ++x)
        b.free(addr[x]);
    addr.clear();
    BOOST_CHECK(b.stats().total == synth_size);
    BOOST_CHECK(b.stats().free == synth_size);

    // Now in the other direction...
    for (int x=0; x<1024; ++x)
        addr.push_back(b.alloc(1024));
    for (int x=0; x<1024; ++x)
        b.free(addr[1023-x]);
    addr.clear();

    // Now allocate in smaller unequal chunks, then deallocate haphazardly
    // Not all the chunks will succeed allocating, but freeing nullptr is
    // allowed so that is no problem.
    for (int x=0; x<2048; ++x)
        addr.push_back(b.alloc(x+1));
    for (int x=0; x<2048; ++x)
        b.free(addr[((x*23)%2048)^242]);
    addr.clear();

    // Go entirely wild: free and alloc interleaved,
    // generate targets and sizes using pseudo-randomness.
    for (int x=0; x<2048; ++x)
        addr.push_back(nullptr);
    uint32_t s = 0x12345678;
    for (int x=0; x<5000; ++x) {
        int idx = s & (addr.size()-1);
        if (s & 0x80000000) {
            b.free(addr[idx]);
            addr[idx] = nullptr;
        } else if(!addr[idx]) {
            addr[idx] = b.alloc((s >> 16) & 2047);
        }
        bool lsb = s & 1;
        s >>= 1;
        if (lsb)
            s ^= 0xf00f00f0; // LFSR period 0xf7ffffe0
    }
    for (void *ptr: addr)
        b.free(ptr);
    addr.clear();

    BOOST_CHECK(b.stats().total == synth_size);
    BOOST_CHECK(b.stats().free == synth_size);
}

/** Mock LockedPageAllocator for testing */
class TestLockedPageAllocator: public LockedPageAllocator
{
public:
    TestLockedPageAllocator(int count_in, int lockedcount_in)
        : count(count_in), lockedcount(lockedcount_in), backing(count_in * LockedPool::ARENA_SIZE) {}
    void* AllocateLocked(size_t len, bool *lockingSuccess) override
    {
        *lockingSuccess = false;
        if (count > 0) {
            --count;

            if (lockedcount > 0) {
                --lockedcount;
                *lockingSuccess = true;
            }

            return backing.data() + count * LockedPool::ARENA_SIZE;
        }
        return nullptr;
    }
    void FreeLocked(void* addr, size_t len) override
    {
    }
    size_t GetLimit() override
    {
        return std::numeric_limits<size_t>::max();
    }
private:
    int count;
    int lockedcount;
    std::vector<std::byte> backing;
};

BOOST_AUTO_TEST_CASE(lockedpool_tests_mock)
{
    // Test over three virtual arenas, of which one will succeed being locked
    std::unique_ptr<LockedPageAllocator> x = std::make_unique<TestLockedPageAllocator>(3, 1);
    LockedPool pool(std::move(x));
    BOOST_CHECK(pool.stats().total == 0);
    BOOST_CHECK(pool.stats().locked == 0);

    // Ensure unreasonable requests are refused without allocating anything
    void *invalid_toosmall = pool.alloc(0);
    BOOST_CHECK(invalid_toosmall == nullptr);
    BOOST_CHECK(pool.stats().used == 0);
    BOOST_CHECK(pool.stats().free == 0);
    void *invalid_toobig = pool.alloc(LockedPool::ARENA_SIZE+1);
    BOOST_CHECK(invalid_toobig == nullptr);
    BOOST_CHECK(pool.stats().used == 0);
    BOOST_CHECK(pool.stats().free == 0);

    void *a0 = pool.alloc(LockedPool::ARENA_SIZE / 2);
    BOOST_REQUIRE(a0);
    BOOST_CHECK(pool.stats().locked == LockedPool::ARENA_SIZE);
    void *a1 = pool.alloc(LockedPool::ARENA_SIZE / 2);
    BOOST_CHECK(a1);
    void *a2 = pool.alloc(LockedPool::ARENA_SIZE / 2);
    BOOST_CHECK(a2);
    void *a3 = pool.alloc(LockedPool::ARENA_SIZE / 2);
    BOOST_CHECK(a3);
    void *a4 = pool.alloc(LockedPool::ARENA_SIZE / 2);
    BOOST_CHECK(a4);
    void *a5 = pool.alloc(LockedPool::ARENA_SIZE / 2);
    BOOST_CHECK(a5);
    // We've passed a count of three arenas, so this allocation should fail
    void *a6 = pool.alloc(16);
    BOOST_CHECK(!a6);

    pool.free(a0);
    pool.free(a2);
    pool.free(a4);
    pool.free(a1);
    pool.free(a3);
    pool.free(a5);
    BOOST_CHECK(pool.stats().total == 3*LockedPool::ARENA_SIZE);
    BOOST_CHECK(pool.stats().locked == LockedPool::ARENA_SIZE);
    BOOST_CHECK(pool.stats().used == 0);
}

// F-622: an arena the OS would not lock is kept, and the pool's notifier is told
// about the first one, once. The notifier runs without the pool's mutex held, so
// it may read the pool's stats (this would deadlock otherwise).
BOOST_AUTO_TEST_CASE(lockedpool_locking_failure_notifies_once)
{
    // Three arenas: the first is locked, the second and third are not.
    LockedPool pool(std::make_unique<TestLockedPageAllocator>(3, 1));
    int calls{0};
    size_t locked_at_notice{0};
    pool.SetLockingFailedNotifier([&] {
        ++calls;
        locked_at_notice = pool.stats().locked;
    });
    BOOST_CHECK(!pool.LockingFailed());

    void* a0 = pool.alloc(LockedPool::ARENA_SIZE);
    BOOST_REQUIRE(a0);
    BOOST_CHECK_EQUAL(calls, 0);
    BOOST_CHECK(!pool.LockingFailed());

    void* a1 = pool.alloc(LockedPool::ARENA_SIZE);
    BOOST_REQUIRE(a1);
    BOOST_CHECK_EQUAL(calls, 1);
    BOOST_CHECK(pool.LockingFailed());
    BOOST_CHECK_EQUAL(locked_at_notice, LockedPool::ARENA_SIZE);

    void* a2 = pool.alloc(LockedPool::ARENA_SIZE);
    BOOST_REQUIRE(a2);
    BOOST_CHECK_EQUAL(calls, 1);

    // A notifier installed after the failure is told at once, and only once.
    int late{0};
    pool.SetLockingFailedNotifier([&late] { ++late; });
    BOOST_CHECK_EQUAL(late, 1);
    pool.free(a0);
    pool.free(a1);
    pool.free(a2);
    BOOST_CHECK_EQUAL(late, 1);
    BOOST_CHECK_EQUAL(calls, 1);

    // Removing the notifier is allowed and tells no one.
    pool.SetLockingFailedNotifier(nullptr);
    BOOST_CHECK(pool.LockingFailed());
}

// S0081-C-01: freeing the null pointer has no effect, as the header promises.
BOOST_AUTO_TEST_CASE(lockedpool_free_null_is_a_no_op)
{
    LockedPool pool(std::make_unique<TestLockedPageAllocator>(1, 1));
    BOOST_CHECK_NO_THROW(pool.free(nullptr));
    void* a0 = pool.alloc(16);
    BOOST_REQUIRE(a0);
    BOOST_CHECK_NO_THROW(pool.free(nullptr));
    BOOST_CHECK_EQUAL(pool.stats().used, 16U);
    pool.free(a0);
    BOOST_CHECK_EQUAL(pool.stats().used, 0U);
}

// S0082-B-01: a count whose byte size does not fit in size_t is refused, as
// std::allocator refuses it, instead of wrapping to a small allocation.
BOOST_AUTO_TEST_CASE(secure_allocator_refuses_overflowing_count)
{
    secure_allocator<uint64_t> alloc;
    const size_t wraps_to_eight{std::numeric_limits<size_t>::max() / sizeof(uint64_t) + 2};
    BOOST_CHECK_THROW(alloc.allocate(wraps_to_eight), std::bad_array_new_length);
}

// S0082-B-06: a secure_unique_ptr runs its object's destructor before freeing it.
BOOST_AUTO_TEST_CASE(secure_unique_ptr_runs_the_destructor)
{
    static int destroyed{0};
    struct Counted {
        int value;
        explicit Counted(int v) : value{v} {}
        ~Counted() { ++destroyed; }
    };
    destroyed = 0;
    {
        auto p{make_secure_unique<Counted>(7)};
        BOOST_CHECK_EQUAL(p->value, 7);
    }
    BOOST_CHECK_EQUAL(destroyed, 1);
}

// These tests used the live LockedPoolManager object, this is also used
// by other tests so the conditions are somewhat less controllable and thus the
// tests are somewhat more error-prone.
BOOST_AUTO_TEST_CASE(lockedpool_tests_live)
{
    LockedPoolManager &pool = LockedPoolManager::Instance();
    LockedPool::Stats initial = pool.stats();

    void *a0 = pool.alloc(16);
    BOOST_CHECK(a0);
    // Test reading and writing the allocated memory
    *((uint32_t*)a0) = 0x1234;
    BOOST_CHECK(*((uint32_t*)a0) == 0x1234);

    pool.free(a0);
    try { // Test exception on double-free
        pool.free(a0);
        BOOST_CHECK(0);
    } catch(std::runtime_error &)
    {
    }
    // If more than one new arena was allocated for the above tests, something is wrong
    BOOST_CHECK(pool.stats().total <= (initial.total + LockedPool::ARENA_SIZE));
    // Usage must be back to where it started
    BOOST_CHECK(pool.stats().used == initial.used);
}

#ifdef WIN32
// F-730: a stock Windows working-set minimum (about 200 KiB) is below what one
// arena needs, so VirtualLock failed for every arena until the allocator grew
// the working set on demand. A full-arena allocation from the live pool must
// end up locked, as must every arena the pool holds.
BOOST_AUTO_TEST_CASE(lockedpool_live_locks_on_windows)
{
    LockedPoolManager &pool = LockedPoolManager::Instance();

    void *a0 = pool.alloc(LockedPool::ARENA_SIZE);
    BOOST_REQUIRE(a0);
    BOOST_CHECK(!pool.LockingFailed());
    LockedPool::Stats stats = pool.stats();
    BOOST_CHECK(stats.locked > 0);
    BOOST_CHECK_EQUAL(stats.locked, stats.total);
    pool.free(a0);
}
#endif

BOOST_AUTO_TEST_SUITE_END()
