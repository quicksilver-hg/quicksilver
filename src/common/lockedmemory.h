// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_COMMON_LOCKEDMEMORY_H
#define QUICKSILVER_COMMON_LOCKEDMEMORY_H

#include <cstddef>
#include <iosfwd>
#include <string>

class LockedPool;
struct bilingual_str;

namespace common {
//! The warning for memory that holds vault keys and could not be locked (F-622).
//! The node raises it as Warning::LOCKED_MEMORY_UNAVAILABLE; the standalone tools
//! print it.
bilingual_str LockedMemoryUnavailableWarning();

//! The one log line for that failure, without a trailing newline.
std::string LockedMemoryFailureLogLine(size_t locked_bytes, size_t pool_bytes);

/**
 * For the standalone tools (quicksilver-agent, quicksilver-vault), which have no
 * node warnings and no default log: install on `pool` a notifier that writes the
 * log line and the warning to `out`, once, the first time the pool keeps an arena
 * the OS would not lock (at once if that has already happened). `out` must
 * outlive the notifier; remove it with pool.SetLockingFailedNotifier(nullptr).
 */
void PrintLockedMemoryFailure(LockedPool& pool, std::ostream& out);
} // namespace common

#endif // QUICKSILVER_COMMON_LOCKEDMEMORY_H
