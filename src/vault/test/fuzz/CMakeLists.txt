# Copyright (c) 2023-present The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

target_sources(fuzz
  PRIVATE
    coincontrol.cpp
    coinselection.cpp
    crypter.cpp
    notifications_pq.cpp
    scriptpubkeyman.cpp
    spend_pq.cpp
)
target_link_libraries(fuzz quicksilver_vault)
