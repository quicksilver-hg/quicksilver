// Copyright (c) 2010-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! @file common/types.h is a home for simple enum and struct type definitions
//! that can be used internally by functions in the libquicksilver_common library,
//! but also used externally by node, vault, and GUI code.
//!
//! This file is intended to define only simple types that do not have external
//! dependencies. More complicated types should be defined in dedicated header
//! files.

#ifndef QUICKSILVER_COMMON_TYPES_H
#define QUICKSILVER_COMMON_TYPES_H

namespace common {
enum class PSQTError {
    MISSING_INPUTS,
    SIGHASH_MISMATCH,
    UNSUPPORTED,
    //! A signature to be made covers the proof-of-work, which the transaction does not have yet (F-623).
    POW_TAIL_MISSING,
};
} // namespace common

#endif // QUICKSILVER_COMMON_TYPES_H
