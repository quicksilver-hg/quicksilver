// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef QUICKSILVER_AGENT_PEERTRANSPORT_H
#define QUICKSILVER_AGENT_PEERTRANSPORT_H

#include <net.h>
#include <uint256.h>
#include <util/result.h>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>

class CBlock;
class CChainParams;

namespace agent {

inline constexpr int64_t DEFAULT_AGENT_PEER_TIMEOUT_MS{10'000};

struct PeerTransactionRelayResult {
    CService peer;
    bool connected{false};
    bool peer_version_received{false};
    bool peer_verack_received{false};
    bool local_verack_sent{false};
    bool sent_tx{false};
    bool peer_acknowledged{false};
    size_t wire_tx_bytes{0};
    std::string error;
};

struct PeerHandshakeResult {
    bool peer_version_received{false};
    bool peer_verack_received{false};
    bool local_verack_sent{false};
    std::string error;
};

/** Frame `message` for the active network and send all of it within `timeout`.
 *  Returns the number of bytes written. */
util::Result<size_t> SendWireMessage(const Sock& sock,
                                     const CSerializedNetMsg& message,
                                     std::chrono::milliseconds timeout);

/** Receive one framed message for the active network. `timeout` bounds the header and
 *  payload together. Rejects a foreign network magic, an invalid message type, an
 *  oversized payload and a bad checksum. */
util::Result<CSerializedNetMsg> ReceiveWireMessage(const Sock& sock, std::chrono::milliseconds timeout);

PeerHandshakeResult CompletePeerHandshake(const Sock& sock, const CService& peer, std::chrono::milliseconds timeout);

/** Send a transaction and wait for a pong proving ordered peer processing. */
PeerTransactionRelayResult RelayTransactionOnSocket(const Sock& sock,
                                                    const CSerializedNetMsg& tx_payload,
                                                    std::chrono::milliseconds timeout,
                                                    uint64_t nonce);

/** Ask the peer for each block in `hashes`, with witness, a batch at a time, and pass
 *  each block to `on_block` once its hash is one that was asked for and its merkle
 *  root commits to exactly its transactions. Fails when a block does not match, the
 *  peer sends notfound, or `timeout` passes without a message (a node answers a block
 *  it does not have with silence). */
util::Result<void> FetchBlocksOnSocket(const Sock& sock,
                                       const std::vector<uint256>& hashes,
                                       std::chrono::milliseconds timeout,
                                       const std::function<void(const CBlock&)>& on_block);

/** Decode the active network's BIP155 fixed-seed blob into usable endpoints.
 *  Throws std::ios_base::failure if the blob is malformed. */
std::vector<CService> FixedSeedPeers();
std::vector<CService> FixedSeedPeers(const CChainParams& params);

/** Connect directly or through the proxy configured for the peer's network. */
std::unique_ptr<Sock> ConnectToPeer(const CService& peer);

PeerTransactionRelayResult SendTransactionToOnePeer(const CService& peer,
                                                    const CSerializedNetMsg& tx_payload,
                                                    std::chrono::milliseconds timeout);

} // namespace agent

#endif // QUICKSILVER_AGENT_PEERTRANSPORT_H
