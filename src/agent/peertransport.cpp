// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <agent/peertransport.h>

#include <quicksilver-build-config.h> // IWYU pragma: keep

#include <chainparams.h>
#include <clientversion.h>
#include <common/system.h>
#include <compat/compat.h>
#include <consensus/merkle.h>
#include <hash.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/protocol_version.h>
#include <primitives/block.h>
#include <protocol.h>
#include <random.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/threadinterrupt.h>
#include <util/time.h>
#include <util/translation.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <exception>
#include <ios>
#include <memory>
#include <optional>
#include <limits>
#include <set>
#include <string>
#include <vector>

namespace agent {
namespace {

constexpr int MAX_AGENT_PEER_HANDSHAKE_MESSAGES{64};

std::vector<unsigned char> FrameWireMessage(const CSerializedNetMsg& message)
{
    const uint256 payload_hash{Hash(message.data)};
    CMessageHeader header{Params().MessageStart(), message.m_type.c_str(), static_cast<unsigned int>(message.data.size())};
    std::memcpy(header.pchChecksum, payload_hash.begin(), CMessageHeader::CHECKSUM_SIZE);

    std::vector<unsigned char> bytes;
    bytes.reserve(CMessageHeader::HEADER_SIZE + message.data.size());
    VectorWriter{bytes, 0, header};
    bytes.insert(bytes.end(), message.data.begin(), message.data.end());
    return bytes;
}

util::Result<std::vector<unsigned char>> ReceiveBytes(const Sock& sock,
                                                      size_t byte_count,
                                                      std::chrono::milliseconds timeout)
{
    std::vector<unsigned char> bytes(byte_count);
    size_t received{0};
    const auto deadline{GetTime<std::chrono::milliseconds>() + timeout};
    while (received < byte_count) {
        const auto now{GetTime<std::chrono::milliseconds>()};
        if (now >= deadline) {
            return util::Error{Untranslated(strprintf("Timed out waiting for %s bytes from peer", util::ToString(byte_count - received)))};
        }

        Sock::Event occurred{};
        const auto wait_time{std::min(deadline - now, std::chrono::milliseconds{250})};
        if (!sock.Wait(wait_time, Sock::RECV, &occurred)) {
            return util::Error{Untranslated(strprintf("Peer socket wait failed: %s", NetworkErrorString(WSAGetLastError())))};
        }
        if (occurred == 0) {
            continue;
        }
        if (occurred & Sock::ERR) {
            return util::Error{Untranslated("Peer socket reported an error")};
        }

        const ssize_t read_count{sock.Recv(bytes.data() + received, byte_count - received, MSG_DONTWAIT)};
        if (read_count > 0) {
            received += static_cast<size_t>(read_count);
            continue;
        }
        if (read_count == 0) {
            return util::Error{Untranslated("Peer closed connection")};
        }
        const int error{WSAGetLastError()};
        if (error != WSAEAGAIN && error != WSAEINTR && error != WSAEWOULDBLOCK && error != WSAEINPROGRESS) {
            return util::Error{Untranslated(strprintf("Could not receive from peer: %s", NetworkErrorString(error)))};
        }
    }
    return bytes;
}

} // namespace

util::Result<size_t> SendWireMessage(const Sock& sock,
                                     const CSerializedNetMsg& message,
                                     std::chrono::milliseconds timeout)
{
    const std::vector<unsigned char> bytes{FrameWireMessage(message)};
    CThreadInterrupt interrupt;
    try {
        sock.SendComplete(bytes, timeout, interrupt);
    } catch (const std::exception& e) {
        return util::Error{Untranslated(strprintf("Could not send %s message: %s", message.m_type, e.what()))};
    }
    return bytes.size();
}

util::Result<CSerializedNetMsg> ReceiveWireMessage(const Sock& sock, std::chrono::milliseconds timeout)
{
    const auto deadline{std::chrono::steady_clock::now() + timeout};
    auto header_bytes{ReceiveBytes(sock, CMessageHeader::HEADER_SIZE, timeout)};
    if (!header_bytes) return util::Error{util::ErrorString(header_bytes)};

    CMessageHeader header;
    try {
        DataStream stream{Span<const unsigned char>{header_bytes->data(), header_bytes->size()}};
        stream >> header;
    } catch (const std::exception& e) {
        return util::Error{Untranslated(strprintf("Could not decode peer message header: %s", e.what()))};
    }

    if (header.pchMessageStart != Params().MessageStart()) {
        return util::Error{Untranslated("Peer sent a message for a different network")};
    }
    if (!header.IsMessageTypeValid()) {
        return util::Error{Untranslated("Peer sent an invalid message type")};
    }
    if (header.nMessageSize > MAX_PROTOCOL_MESSAGE_LENGTH) {
        return util::Error{Untranslated(strprintf("Peer message %s is too large: %s bytes", header.GetMessageType(), util::ToString(header.nMessageSize)))};
    }

    const auto now{std::chrono::steady_clock::now()};
    if (now >= deadline) return util::Error{Untranslated("Peer message timed out")};
    auto payload{ReceiveBytes(sock, header.nMessageSize, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now))};
    if (!payload) return util::Error{util::ErrorString(payload)};

    const uint256 payload_hash{Hash(*payload)};
    if (std::memcmp(payload_hash.begin(), header.pchChecksum, CMessageHeader::CHECKSUM_SIZE) != 0) {
        return util::Error{Untranslated(strprintf("Peer message %s has an invalid checksum", header.GetMessageType()))};
    }

    CSerializedNetMsg message;
    message.m_type = header.GetMessageType();
    message.data = std::move(*payload);
    return message;
}

namespace {

CSerializedNetMsg MakeAgentVersionMessage(const CService& peer)
{
    const int64_t now{count_seconds(GetTime<std::chrono::seconds>())};
    const uint64_t nonce{static_cast<uint64_t>(count_microseconds(GetTime<std::chrono::microseconds>()))};
    return NetMsg::Make(NetMsgType::VERSION,
                        PROTOCOL_VERSION,
                        uint64_t{NODE_NONE},
                        now,
                        uint64_t{NODE_NONE},
                        CNetAddr::V1(peer),
                        uint64_t{NODE_NONE},
                        CNetAddr::V1(CService{}),
                        nonce,
                        FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {"agent"}),
                        int32_t{0},
                        true);
}

//! The fields the node itself requires of a version message (net_processing's
//! VERSION handler), and its minimum protocol version. Anything less is refused
//! before the agent answers with verack.
std::optional<std::string> PeerVersionError(const CSerializedNetMsg& message)
{
    int32_t version{0};
    try {
        DataStream stream{MakeByteSpan(message.data)};
        uint64_t services{0};
        int64_t time{0};
        CService addr_me;
        stream >> version >> services >> time;
        stream.ignore(8); // addr_me's service bits
        stream >> CNetAddr::V1(addr_me);
    } catch (const std::ios_base::failure&) {
        return "peer sent a malformed version message";
    }
    if (version < MIN_PEER_PROTO_VERSION) {
        return strprintf("peer protocol version %d is older than the minimum %d", version, MIN_PEER_PROTO_VERSION);
    }
    return std::nullopt;
}

util::Result<void> SendHandshakeFeatureMessages(const Sock& sock, std::chrono::milliseconds timeout)
{
    auto sent_wtxidrelay{SendWireMessage(sock, NetMsg::Make(NetMsgType::WTXIDRELAY), timeout)};
    if (!sent_wtxidrelay) return util::Error{util::ErrorString(sent_wtxidrelay)};
    auto sent_sendaddrv2{SendWireMessage(sock, NetMsg::Make(NetMsgType::SENDADDRV2), timeout)};
    if (!sent_sendaddrv2) return util::Error{util::ErrorString(sent_sendaddrv2)};
    auto sent_verack{SendWireMessage(sock, NetMsg::Make(NetMsgType::VERACK), timeout)};
    if (!sent_verack) return util::Error{util::ErrorString(sent_verack)};
    return {};
}

} // namespace

PeerHandshakeResult CompletePeerHandshake(const Sock& sock, const CService& peer, std::chrono::milliseconds timeout)
{
    PeerHandshakeResult result;

    auto sent_version{SendWireMessage(sock, MakeAgentVersionMessage(peer), timeout)};
    if (!sent_version) {
        result.error = util::ErrorString(sent_version).original;
        return result;
    }

    for (int message_count{0}; message_count < MAX_AGENT_PEER_HANDSHAKE_MESSAGES && !(result.peer_version_received && result.peer_verack_received); ++message_count) {
        auto peer_message{ReceiveWireMessage(sock, timeout)};
        if (!peer_message) {
            result.error = util::ErrorString(peer_message).original;
            return result;
        }
        if (peer_message->m_type == NetMsgType::VERSION) {
            if (result.peer_version_received) {
                result.error = "peer sent duplicate version message";
                return result;
            }
            if (const auto version_error{PeerVersionError(*peer_message)}) {
                result.error = *version_error;
                return result;
            }
            result.peer_version_received = true;
            auto sent_features{SendHandshakeFeatureMessages(sock, timeout)};
            if (!sent_features) {
                result.error = util::ErrorString(sent_features).original;
                return result;
            }
            result.local_verack_sent = true;
            continue;
        }
        if (peer_message->m_type == NetMsgType::VERACK) {
            result.peer_verack_received = true;
            continue;
        }
        if (peer_message->m_type == NetMsgType::PING && peer_message->data.size() == sizeof(uint64_t)) {
            CSerializedNetMsg pong;
            pong.m_type = NetMsgType::PONG;
            pong.data = peer_message->data;
            auto sent_pong{SendWireMessage(sock, pong, timeout)};
            if (!sent_pong) {
                result.error = util::ErrorString(sent_pong).original;
                return result;
            }
        }
    }
    if (!result.peer_version_received || !result.peer_verack_received || !result.local_verack_sent) {
        result.error = "peer handshake did not complete";
    }
    return result;
}

std::vector<CService> FixedSeedPeers()
{
    return FixedSeedPeers(Params());
}

std::vector<CService> FixedSeedPeers(const CChainParams& params)
{
    std::vector<CService> peers;
    ParamsStream stream{DataStream{params.FixedSeeds()}, CAddress::V2_NETWORK};
    while (!stream.eof()) {
        CService peer;
        stream >> peer;
        if (peer.IsValid() && peer.GetPort() != 0) {
            peers.push_back(peer);
        }
    }
    return peers;
}

std::unique_ptr<Sock> ConnectToPeer(const CService& peer)
{
    Proxy proxy;
    if (GetProxy(peer.GetNetwork(), proxy)) {
        bool proxy_connection_failed{false};
        return ConnectThroughProxy(proxy,
                                   peer.ToStringAddr(),
                                   peer.GetPort(),
                                   proxy_connection_failed);
    }
    return ConnectDirectly(peer, /*manual_connection=*/true);
}

PeerTransactionRelayResult RelayTransactionOnSocket(const Sock& sock,
                                                    const CSerializedNetMsg& tx_payload,
                                                    std::chrono::milliseconds timeout,
                                                    uint64_t nonce)
{
    PeerTransactionRelayResult result;
    auto sent_tx{SendWireMessage(sock, tx_payload, timeout)};
    if (!sent_tx) {
        result.error = util::ErrorString(sent_tx).original;
        return result;
    }
    result.sent_tx = true;
    result.wire_tx_bytes = *sent_tx;

    const auto deadline{std::chrono::steady_clock::now() + timeout};
    auto sent_ping{SendWireMessage(sock, NetMsg::Make(NetMsgType::PING, nonce), timeout)};
    if (!sent_ping) {
        result.error = util::ErrorString(sent_ping).original;
        return result;
    }
    while (std::chrono::steady_clock::now() < deadline) {
        const auto remaining{std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now())};
        if (remaining <= std::chrono::milliseconds::zero()) break;
        auto message{ReceiveWireMessage(sock, remaining)};
        if (!message) break;
        if (message->m_type == NetMsgType::PONG && message->data.size() == sizeof(uint64_t)) {
            DataStream stream{Span<const unsigned char>{message->data.data(), message->data.size()}};
            uint64_t received_nonce{0};
            stream >> received_nonce;
            if (received_nonce == nonce) {
                result.peer_acknowledged = true;
                return result;
            }
        } else if (message->m_type == NetMsgType::PING && message->data.size() == sizeof(uint64_t)) {
            CSerializedNetMsg pong;
            pong.m_type = NetMsgType::PONG;
            pong.data = message->data;
            auto sent_pong{SendWireMessage(sock, pong, remaining)};
            if (!sent_pong) break;
        }
    }
    result.error = "peer did not acknowledge the transaction within the timeout";
    return result;
}

//! Blocks asked for in one getdata. Each may be up to MAX_PROTOCOL_MESSAGE_LENGTH, so
//! a small batch keeps the peer's send buffer, not the agent, the limit.
static constexpr size_t MAX_AGENT_BLOCK_BATCH{16};
//! Messages other than the blocks asked for (inv, addr, ping, ...) tolerated per batch.
static constexpr int MAX_AGENT_BLOCK_BATCH_OTHER_MESSAGES{1000};

util::Result<void> FetchBlocksOnSocket(const Sock& sock,
                                       const std::vector<uint256>& hashes,
                                       std::chrono::milliseconds timeout,
                                       const std::function<void(const CBlock&)>& on_block)
{
    for (size_t start{0}; start < hashes.size(); start += MAX_AGENT_BLOCK_BATCH) {
        const size_t end{std::min(hashes.size(), start + MAX_AGENT_BLOCK_BATCH)};
        std::vector<CInv> request;
        std::set<uint256> outstanding;
        for (size_t i{start}; i < end; ++i) {
            if (outstanding.insert(hashes[i]).second) request.emplace_back(MSG_WITNESS_BLOCK, hashes[i]);
        }
        auto sent{SendWireMessage(sock, NetMsg::Make(NetMsgType::GETDATA, request), timeout)};
        if (!sent) return util::Error{util::ErrorString(sent)};

        int other_messages{0};
        while (!outstanding.empty()) {
            auto message{ReceiveWireMessage(sock, timeout)};
            if (!message) return util::Error{util::ErrorString(message)};
            if (message->m_type == NetMsgType::BLOCK) {
                CBlock block;
                try {
                    DataStream stream{MakeByteSpan(message->data)};
                    stream >> TX_WITH_WITNESS(block);
                } catch (const std::ios_base::failure&) {
                    return util::Error{Untranslated("peer sent a malformed block")};
                }
                const uint256 hash{block.GetHash()};
                if (!outstanding.contains(hash)) {
                    return util::Error{Untranslated(strprintf("peer sent block %s, which was not requested", hash.ToString()))};
                }
                bool mutated{false};
                if (BlockMerkleRoot(block, &mutated) != block.hashMerkleRoot || mutated) {
                    return util::Error{Untranslated(strprintf("peer sent block %s with transactions its header does not commit to", hash.ToString()))};
                }
                on_block(block);
                outstanding.erase(hash);
                continue;
            }
            if (message->m_type == NetMsgType::NOTFOUND) {
                return util::Error{Untranslated("peer does not have a requested block")};
            }
            if (message->m_type == NetMsgType::PING && message->data.size() == sizeof(uint64_t)) {
                CSerializedNetMsg pong;
                pong.m_type = NetMsgType::PONG;
                pong.data = message->data;
                auto sent_pong{SendWireMessage(sock, pong, timeout)};
                if (!sent_pong) return util::Error{util::ErrorString(sent_pong)};
            }
            if (++other_messages > MAX_AGENT_BLOCK_BATCH_OTHER_MESSAGES) {
                return util::Error{Untranslated("peer sent too many other messages before the requested blocks")};
            }
        }
    }
    return {};
}

PeerTransactionRelayResult SendTransactionToOnePeer(const CService& peer,
                                                    const CSerializedNetMsg& tx_payload,
                                                    std::chrono::milliseconds timeout)
{
    PeerTransactionRelayResult result;
    result.peer = peer;

    nConnectTimeout = static_cast<int>(std::min<int64_t>(timeout.count(), std::numeric_limits<int>::max()));
    std::unique_ptr<Sock> sock{ConnectToPeer(peer)};
    if (!sock) {
        result.error = strprintf("could not connect to peer %s", peer.ToStringAddrPort());
        return result;
    }
    result.connected = true;

    const PeerHandshakeResult handshake{CompletePeerHandshake(*sock, peer, timeout)};
    result.peer_version_received = handshake.peer_version_received;
    result.peer_verack_received = handshake.peer_verack_received;
    result.local_verack_sent = handshake.local_verack_sent;
    if (!handshake.error.empty()) {
        result.error = handshake.error;
        return result;
    }

    const auto relay{RelayTransactionOnSocket(*sock, tx_payload, timeout, GetRandHash().GetUint64(0))};
    result.sent_tx = relay.sent_tx;
    result.peer_acknowledged = relay.peer_acknowledged;
    result.wire_tx_bytes = relay.wire_tx_bytes;
    result.error = relay.error;
    return result;
}

} // namespace agent
