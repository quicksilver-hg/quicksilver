// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/lockedmemory.h>

#include <support/lockedpool.h>
#include <tinyformat.h>
#include <util/translation.h>

#include <ostream>

namespace common {
bilingual_str LockedMemoryUnavailableWarning()
{
    return _("Memory that holds vault keys could not be locked, so the operating system may write keys or "
             "passphrases to disk in swap. To prevent this, raise the locked-memory limit for Quicksilver "
             "(on Linux: ulimit -l, or LimitMEMLOCK= for a systemd service) and restart it, or encrypt or "
             "turn off swap.");
}

std::string LockedMemoryFailureLogLine(size_t locked_bytes, size_t pool_bytes)
{
    return strprintf("lockedpool lock=failed locked_bytes=%u pool_bytes=%u warn=keys-may-be-swapped",
                     locked_bytes, pool_bytes);
}

void PrintLockedMemoryFailure(LockedPool& pool, std::ostream& out)
{
    pool.SetLockingFailedNotifier([&pool, &out] {
        const LockedPool::Stats stats{pool.stats()};
        tfm::format(out, "Warning: %s\nWarning: %s\n",
                    LockedMemoryFailureLogLine(stats.locked, stats.total),
                    LockedMemoryUnavailableWarning().original);
        out.flush();
    });
}
} // namespace common
