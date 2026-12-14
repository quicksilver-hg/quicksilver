// Copyright (c) 2016-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <support/lockedpool.h>
#include <support/cleanse.h>

#ifdef WIN32
#include <windows.h>
#else
#include <sys/mman.h> // for mmap
#include <sys/resource.h> // for getrlimit
#include <limits.h> // for PAGESIZE
#include <unistd.h> // for sysconf
#endif

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

LockedPoolManager* LockedPoolManager::_instance = nullptr;

/*******************************************************************************/
// Utilities
//
/** Align up to power of 2 */
static inline size_t align_up(size_t x, size_t align)
{
    return (x + align - 1) & ~(align - 1);
}

/*******************************************************************************/
// Implementation: Arena

Arena::Arena(void *base_in, size_t size_in, size_t alignment_in):
    base(base_in), end(static_cast<char*>(base_in) + size_in), alignment(alignment_in)
{
    // Start with one free chunk that covers the entire arena
    auto it = size_to_free_chunk.emplace(size_in, base);
    chunks_free.emplace(base, it);
    chunks_free_end.emplace(static_cast<char*>(base) + size_in, it);
}

Arena::~Arena() = default;

void* Arena::alloc(size_t size)
{
    // Round to next multiple of alignment
    size = align_up(size, alignment);

    // Don't handle zero-sized chunks
    if (size == 0)
        return nullptr;

    // Pick a large enough free-chunk. Returns an iterator pointing to the first element that is not less than key.
    // This allocation strategy is best-fit. According to "Dynamic Storage Allocation: A Survey and Critical Review",
    // Wilson et. al. 1995, https://www.scs.stanford.edu/14wi-cs140/sched/readings/wilson.pdf, best-fit and first-fit
    // policies seem to work well in practice.
    auto size_ptr_it = size_to_free_chunk.lower_bound(size);
    if (size_ptr_it == size_to_free_chunk.end())
        return nullptr;

    // Create the used-chunk, taking its space from the end of the free-chunk
    const size_t size_remaining = size_ptr_it->first - size;
    char* const free_chunk = static_cast<char*>(size_ptr_it->second);
    auto allocated = chunks_used.emplace(free_chunk + size_remaining, size).first;
    chunks_free_end.erase(free_chunk + size_ptr_it->first);
    if (size_ptr_it->first == size) {
        // whole chunk is used up
        chunks_free.erase(size_ptr_it->second);
    } else {
        // still some memory left in the chunk
        auto it_remaining = size_to_free_chunk.emplace(size_remaining, size_ptr_it->second);
        chunks_free[size_ptr_it->second] = it_remaining;
        chunks_free_end.emplace(free_chunk + size_remaining, it_remaining);
    }
    size_to_free_chunk.erase(size_ptr_it);

    return allocated->first;
}

void Arena::free(void *ptr)
{
    // Freeing the nullptr pointer is OK.
    if (ptr == nullptr) {
        return;
    }

    // Remove chunk from used map
    auto i = chunks_used.find(ptr);
    if (i == chunks_used.end()) {
        throw std::runtime_error("Arena: invalid or double free");
    }
    auto freed = std::make_pair(static_cast<char*>(i->first), i->second);
    chunks_used.erase(i);

    // coalesce freed with previous chunk
    auto prev = chunks_free_end.find(freed.first);
    if (prev != chunks_free_end.end()) {
        freed.first -= prev->second->first;
        freed.second += prev->second->first;
        size_to_free_chunk.erase(prev->second);
        chunks_free_end.erase(prev);
    }

    // coalesce freed with chunk after freed
    auto next = chunks_free.find(freed.first + freed.second);
    if (next != chunks_free.end()) {
        freed.second += next->second->first;
        size_to_free_chunk.erase(next->second);
        chunks_free.erase(next);
    }

    // Add/set space with coalesced free chunk
    auto it = size_to_free_chunk.emplace(freed.second, freed.first);
    chunks_free[freed.first] = it;
    chunks_free_end[freed.first + freed.second] = it;
}

Arena::Stats Arena::stats() const
{
    Arena::Stats r{ 0, 0, 0, chunks_used.size(), chunks_free.size() };
    for (const auto& chunk: chunks_used)
        r.used += chunk.second;
    for (const auto& chunk: chunks_free)
        r.free += chunk.second->first;
    r.total = r.used + r.free;
    return r;
}

/*******************************************************************************/
// Implementation: Win32LockedPageAllocator

#ifdef WIN32
/** LockedPageAllocator specialized for Windows.
 */
class Win32LockedPageAllocator: public LockedPageAllocator
{
public:
    Win32LockedPageAllocator();
    void* AllocateLocked(size_t len, bool *lockingSuccess) override;
    void FreeLocked(void* addr, size_t len) override;
    size_t GetLimit() override;
private:
    /** Raise the process working set so len more bytes can be locked. */
    bool GrowWorkingSet(size_t len);
    size_t page_size;
};

Win32LockedPageAllocator::Win32LockedPageAllocator()
{
    // Determine system page size in bytes
    SYSTEM_INFO sSysInfo;
    GetSystemInfo(&sSysInfo);
    page_size = sSysInfo.dwPageSize;
}
void *Win32LockedPageAllocator::AllocateLocked(size_t len, bool *lockingSuccess)
{
    len = align_up(len, page_size);
    void *addr = VirtualAlloc(nullptr, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (addr) {
        // VirtualLock is used to attempt to keep keying material out of swap. Note
        // that it does not provide this as a guarantee, but, in practice, memory
        // that has been VirtualLock'd almost never gets written to the pagefile
        // except in rare circumstances where memory is extremely low.
        *lockingSuccess = VirtualLock(addr, len) != 0;
        // VirtualLock can lock no more than the process's minimum working set
        // minus a small system overhead, and fails with ERROR_WORKING_SET_QUOTA
        // past that (MS docs, VirtualLock). The default minimum is about 200 KiB,
        // less than one arena, so the first lock on a stock desktop fails (F-730).
        // Grow the working set by this region plus a margin and retry once.
        if (!*lockingSuccess && GetLastError() == ERROR_WORKING_SET_QUOTA && GrowWorkingSet(len)) {
            *lockingSuccess = VirtualLock(addr, len) != 0;
        }
    }
    return addr;
}
bool Win32LockedPageAllocator::GrowWorkingSet(size_t len)
{
    // Headroom for the system overhead VirtualLock reserves from the minimum.
    constexpr SIZE_T margin{64 * 1024};
    const HANDLE process{GetCurrentProcess()};
    SIZE_T min_ws{0}, max_ws{0};
    if (GetProcessWorkingSetSize(process, &min_ws, &max_ws) == 0) return false;
    constexpr SIZE_T size_max{std::numeric_limits<SIZE_T>::max()};
    if (len > size_max - margin) return false;
    const SIZE_T grow{len + margin};
    if (min_ws > size_max - grow) return false;
    min_ws += grow;
    // The maximum must stay at or above the minimum; saturate rather than wrap.
    max_ws = max_ws > size_max - grow ? size_max : max_ws + grow;
    // Raising the working set needs SE_INC_WORKING_SET_NAME, which Windows grants
    // to ordinary users by default. The working set is not shrunk again in
    // FreeLocked: shrinking can fail, would race other arenas' locks, and the
    // pool is a few hundred KiB.
    return SetProcessWorkingSetSize(process, min_ws, max_ws) != 0;
}
void Win32LockedPageAllocator::FreeLocked(void* addr, size_t len)
{
    len = align_up(len, page_size);
    memory_cleanse(addr, len);
    VirtualUnlock(addr, len);
    // Release the pages too, as the interface promises and as the POSIX
    // munmap does (S0081-C-02).
    VirtualFree(addr, 0, MEM_RELEASE);
}

size_t Win32LockedPageAllocator::GetLimit()
{
    // No fixed limit: AllocateLocked grows the working set on demand. Returning
    // the minimum working set here capped the first arena at exactly the size
    // VirtualLock can never lock (F-730).
    return std::numeric_limits<size_t>::max();
}
#endif

/*******************************************************************************/
// Implementation: PosixLockedPageAllocator

#ifndef WIN32
/** LockedPageAllocator specialized for OSes that don't try to be
 * special snowflakes.
 */
class PosixLockedPageAllocator: public LockedPageAllocator
{
public:
    PosixLockedPageAllocator();
    void* AllocateLocked(size_t len, bool *lockingSuccess) override;
    void FreeLocked(void* addr, size_t len) override;
    size_t GetLimit() override;
private:
    size_t page_size;
};

PosixLockedPageAllocator::PosixLockedPageAllocator()
{
    // Determine system page size in bytes
#if defined(PAGESIZE) // defined in limits.h
    page_size = PAGESIZE;
#else                   // assume some POSIX OS
    page_size = sysconf(_SC_PAGESIZE);
#endif
}

void *PosixLockedPageAllocator::AllocateLocked(size_t len, bool *lockingSuccess)
{
    void *addr;
    len = align_up(len, page_size);
    addr = mmap(nullptr, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (addr == MAP_FAILED) {
        return nullptr;
    }
    *lockingSuccess = mlock(addr, len) == 0;
#if defined(MADV_DONTDUMP) // Linux
    madvise(addr, len, MADV_DONTDUMP);
#elif defined(MADV_NOCORE) // FreeBSD
    madvise(addr, len, MADV_NOCORE);
#endif
    return addr;
}
void PosixLockedPageAllocator::FreeLocked(void* addr, size_t len)
{
    len = align_up(len, page_size);
    memory_cleanse(addr, len);
    munlock(addr, len);
    munmap(addr, len);
}
size_t PosixLockedPageAllocator::GetLimit()
{
#ifdef RLIMIT_MEMLOCK
    struct rlimit rlim;
    if (getrlimit(RLIMIT_MEMLOCK, &rlim) == 0) {
        if (rlim.rlim_cur != RLIM_INFINITY) {
            return rlim.rlim_cur;
        }
    }
#endif
    return std::numeric_limits<size_t>::max();
}
#endif

/*******************************************************************************/
// Implementation: LockedPool

LockedPool::LockedPool(std::unique_ptr<LockedPageAllocator> allocator_in)
    : allocator(std::move(allocator_in))
{
}

LockedPool::~LockedPool() = default;

void* LockedPool::alloc(size_t size)
{
    // Don't handle impossible sizes
    if (size == 0 || size > ARENA_SIZE)
        return nullptr;

    void* addr{nullptr};
    bool locking_failed{false};
    {
        std::lock_guard<std::mutex> lock(mutex);
        // Try allocating from each current arena
        for (auto &arena: arenas) {
            addr = arena.alloc(size);
            if (addr) {
                return addr;
            }
        }
        // If that fails, create a new one
        if (new_arena(ARENA_SIZE, ARENA_ALIGN, locking_failed)) {
            addr = arenas.back().alloc(size);
        }
    }
    // Outside the pool lock, so the notifier may read stats() (F-622).
    if (locking_failed) RecordLockingFailure();
    return addr;
}

void LockedPool::RecordLockingFailure()
{
    LockingFailedNotifier notify;
    {
        std::lock_guard<std::mutex> lock(m_notify_mutex);
        if (m_locking_failed) return;
        m_locking_failed = true;
        notify = m_notifier;
    }
    if (notify) notify();
}

void LockedPool::SetLockingFailedNotifier(LockingFailedNotifier notifier)
{
    LockingFailedNotifier notify;
    {
        std::lock_guard<std::mutex> lock(m_notify_mutex);
        m_notifier = std::move(notifier);
        // The failure, if any, was already reported to the notifier it found;
        // this one has not heard of it yet. Deciding under the same lock as
        // RecordLockingFailure() means each notifier is told exactly once.
        if (m_locking_failed) notify = m_notifier;
    }
    if (notify) notify();
}

bool LockedPool::LockingFailed() const
{
    std::lock_guard<std::mutex> lock(m_notify_mutex);
    return m_locking_failed;
}

void LockedPool::free(void *ptr)
{
    // Freeing the null pointer has no effect, as the header promises (S0081-C-01).
    if (ptr == nullptr) return;
    std::lock_guard<std::mutex> lock(mutex);
    // TODO we can do better than this linear search by keeping a map of arena
    // extents to arena, and looking up the address.
    for (auto &arena: arenas) {
        if (arena.addressInArena(ptr)) {
            arena.free(ptr);
            return;
        }
    }
    throw std::runtime_error("LockedPool: invalid address not pointing to any arena");
}

LockedPool::Stats LockedPool::stats() const
{
    std::lock_guard<std::mutex> lock(mutex);
    LockedPool::Stats r{0, 0, 0, cumulative_bytes_locked, 0, 0};
    for (const auto &arena: arenas) {
        Arena::Stats i = arena.stats();
        r.used += i.used;
        r.free += i.free;
        r.total += i.total;
        r.chunks_used += i.chunks_used;
        r.chunks_free += i.chunks_free;
    }
    return r;
}

bool LockedPool::new_arena(size_t size, size_t align, bool& locking_failed)
{
    bool locked;
    // If this is the first arena, handle this specially: Cap the upper size
    // by the process limit. This makes sure that the first arena will at least
    // be locked. An exception to this is if the process limit is 0:
    // in this case no memory can be locked at all so we'll skip past this logic.
    if (arenas.empty()) {
        size_t limit = allocator->GetLimit();
        if (limit > 0) {
            size = std::min(size, limit);
        }
    }
    void *addr = allocator->AllocateLocked(size, &locked);
    if (!addr) {
        return false;
    }
    try {
        arenas.emplace_back(allocator.get(), addr, size, align);
    } catch (...) {
        // Without an arena nothing would ever cleanse and release these pages.
        allocator->FreeLocked(addr, size);
        throw;
    }
    if (locked) {
        cumulative_bytes_locked += size;
    } else {
        locking_failed = true;
    }
    return true;
}

LockedPool::LockedPageArena::LockedPageArena(LockedPageAllocator *allocator_in, void *base_in, size_t size_in, size_t align_in):
    Arena(base_in, size_in, align_in), base(base_in), size(size_in), allocator(allocator_in)
{
}
LockedPool::LockedPageArena::~LockedPageArena()
{
    allocator->FreeLocked(base, size);
}

/*******************************************************************************/
// Implementation: LockedPoolManager
//
LockedPoolManager::LockedPoolManager(std::unique_ptr<LockedPageAllocator> allocator_in):
    LockedPool(std::move(allocator_in))
{
}

void LockedPoolManager::CreateInstance()
{
    // Using a local static instance guarantees that the object is initialized
    // when it's first needed and also deinitialized after all objects that use
    // it are done with it.
#ifdef WIN32
    std::unique_ptr<LockedPageAllocator> allocator(new Win32LockedPageAllocator());
#else
    std::unique_ptr<LockedPageAllocator> allocator(new PosixLockedPageAllocator());
#endif
    static LockedPoolManager instance(std::move(allocator));
    LockedPoolManager::_instance = &instance;
}
