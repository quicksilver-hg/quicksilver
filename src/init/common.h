// Copyright (c) 2021-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! @file
//! @brief Common init functions shared by the node and vault binaries.

#ifndef QUICKSILVER_INIT_COMMON_H
#define QUICKSILVER_INIT_COMMON_H

#include <util/result.h>

class ArgsManager;

namespace init {
void AddLoggingArgs(ArgsManager& args);
void SetLoggingOptions(const ArgsManager& args);
[[nodiscard]] util::Result<void> SetLoggingCategories(const ArgsManager& args);
[[nodiscard]] util::Result<void> SetLoggingLevel(const ArgsManager& args);
//! Open the log outputs and write the startup lines. Does nothing once logging has started.
bool StartLogging(const ArgsManager& args);
void LogPackageVersion();
} // namespace init

#endif // QUICKSILVER_INIT_COMMON_H
