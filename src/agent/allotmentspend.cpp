// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <agent/allotmentspend.h>

#include <addresstype.h>
#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <crypto/cuckatoo/gpu_solver.h>
#include <crypto/slhdsa/slhdsa.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <slhdsakey.h>
#include <support/cleanse.h>
#include <tinyformat.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <algorithm>
#include <limits>
#include <map>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace agent {

bool AllowsAllotmentCpuFallback(uint8_t edgebits, bool allow_cpu_txpow)
{
    static const uint8_t sandbox_edgebits{CChainParams::Sandbox({})->GetConsensus().nTxEdgeBits};
    static const uint8_t real_edgebits{CChainParams::Main()->GetConsensus().nTxEdgeBits};
    return edgebits == sandbox_edgebits || (edgebits == real_edgebits && allow_cpu_txpow);
}

namespace {

util::Result<void> ImportAgentDescriptor(AllotmentSpendContext& context)
{
    // F-724 (D7): exactly slh(A), the public single-key form, and A's 48-byte seed. Keep this
    // boundary narrower than the descriptor parser: ranged keys and private descriptors are not allotments.
    static const std::regex shape{R"(^slh\(([0-9a-f]{64})\)#[0-9a-z]{8}$)"};
    std::smatch roles;
    const std::string& descriptor{context.bundle.funding_descriptor};
    const std::string shape_error{"funding_descriptor must be a canonical slh(A) descriptor"};
    if (!std::regex_match(descriptor, roles, shape)) {
        return util::Error{Untranslated(shape_error)};
    }
    FlatSigningProvider parsed;
    std::string error;
    auto descs{Parse(descriptor, parsed, error, /*require_checksum=*/true)};
    if (descs.size() != 1 || descs[0]->ToString() != descriptor || !parsed.slh_keys.empty()) {
        return util::Error{Untranslated(shape_error)};
    }
    std::vector<CScript> scripts;
    if (!descs[0]->Expand(0, parsed, scripts, context.signing_provider) || scripts.size() != 1) {
        return util::Error{Untranslated(shape_error)};
    }
    if (scripts[0] != GetScriptForDestination(context.funding_destination)) {
        return util::Error{Untranslated("funding_descriptor does not match the bundle funding address")};
    }
    const std::string& seed_hex{context.bundle.agent_secret};
    if (seed_hex.size() != 2 * slhdsa::SEED_SIZE || !IsHex(seed_hex)) {
        return util::Error{Untranslated("agent_secret_seed is not a 48-byte SLH-DSA seed in hex")};
    }
    std::vector<unsigned char> seed{ParseHex(seed_hex)};
    SLHDSAKey key{SLHDSAKey::FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed.data(), slhdsa::SEED_SIZE})};
    memory_cleanse(seed.data(), seed.size());
    const std::vector<unsigned char> agent_pubkey{ParseHex(roles[1].str())};
    if (key.GetPubKey() != uint256{Span{agent_pubkey}}) {
        return util::Error{Untranslated("agent_secret_seed does not match the descriptor's key")};
    }
    context.funding_script = scripts[0];
    context.signing_provider.slh_keys.emplace(key.GetPubKey(), std::move(key));
    return {};
}

util::Result<void> ProveAgentSpend(CMutableTransaction& transaction,
                                   const CBlockIndex* anchor,
                                   const Consensus::Params& consensus,
                                   const uint256& proof_target,
                                   const cuckatoo::SolverCancelCallback& cancel,
                                   bool allow_cpu_txpow)
{
    if (anchor == nullptr || anchor->nHeight < 0) {
        return util::Error{Untranslated("Per-transaction proof-of-work requires a validated anchor.")};
    }
    // nCongestion is a header field (header-field congestion pricing), so the anchor
    // index carries the real multiplier m. See doc/design/agent-client.md for what that
    // is and is not worth: the value is unvalidated SPV-grade -- a full node would have
    // rejected the block at connect if it were wrong -- and both failure directions are
    // bounded (too high wastes work, too low gets the transaction rejected; neither
    // loses funds).
    transaction.nAnchorHeight = static_cast<uint32_t>(anchor->nHeight);

    const arith_uint256 target{UintToArith256(proof_target)};

    const std::vector<unsigned char> preimage{CTransaction(transaction).PowPreimage(anchor->GetBlockHash())};
    cuckatoo::Cycle cycle{};
    uint32_t nonce{0};
    const bool cpu_fallback{AllowsAllotmentCpuFallback(consensus.nTxEdgeBits, allow_cpu_txpow)};
    uint32_t start_nonce{0};
    while (true) {
        // Checked at the top of every iteration, not only inside the solver: this
        // loop is unbounded -- each pass starts a fresh 2^24-attempt budget and it
        // exits only on a cycle that beats the target -- so a cancel arriving
        // between attempts would otherwise be swallowed and the grind continue.
        if (cancel && cancel()) {
            return util::Error{Untranslated("Per-transaction proof-of-work was cancelled.")};
        }
        cuckatoo::GpuSolveStatus solver_status{cuckatoo::GpuSolveStatus::kNoCycle};
        const auto accept = [&](const cuckatoo::Cycle& candidate, uint32_t) {
            return UintToArith256(cuckatoo::CuckatooProofHash(candidate)) <= target;
        };
        if (!cuckatoo::CuckatooSolveBytes(preimage.data(), preimage.size(), consensus.nTxEdgeBits, start_nonce, 1u << 24, cycle, nonce, cpu_fallback,
                                          /*progress=*/{}, cancel, &solver_status,
                                          /*discarded_cycles=*/nullptr, accept)) {
            // A cancelled solve is not a failure to find a proof, and SolverFault()
            // deliberately returns nullopt for it -- so without this the operator
            // would be told the grind could not produce a proof.
            if (solver_status == cuckatoo::GpuSolveStatus::kCancelled) {
                return util::Error{Untranslated("Per-transaction proof-of-work was cancelled.")};
            }
            // "No graphics helper configured" and "the helper ran and failed" used
            // to read identically, which sent an operator with a working
            // -cuckatoosolver and selected -cuckatoodevice but a dead card looking
            // for a configuration mistake.
            if (const auto fault = cuckatoo::SolverFault(solver_status, cpu_fallback, "-allowcputxpow")) {
                return util::Error{Untranslated("Per-transaction proof-of-work failed. " + *fault)};
            }
            return util::Error{Untranslated("Could not produce per-tx proof-of-work")};
        }
        // A cycle is necessary but not sufficient: it must also meet the target this
        // transaction's size implies, which the first cycle found almost never does,
        // so keep trying from the next nonce.
        if (UintToArith256(cuckatoo::CuckatooProofHash(cycle)) <= target) break;
        if (nonce == std::numeric_limits<uint32_t>::max()) {
            return util::Error{Untranslated("Could not produce per-tx proof-of-work")};
        }
        start_nonce = nonce + 1;
    }

    transaction.nCycle = cycle;
    transaction.nPowNonce = nonce;
    return {};
}

util::Result<AllotmentSignedSpend> CreateSignedAllotmentSpendWithInputs(const AllotmentSpendContext& context,
                                                                            const std::vector<AllotmentSpendInput>& inputs,
                                                                            const CTxDestination& destination,
                                                                            CAmount spend_amount,
                                                                            CAmount spent_today,
                                                                            bool prove,
                                                                            const CBlockIndex* anchor,
                                                                            const Consensus::Params& consensus,
                                                                            const cuckatoo::SolverCancelCallback& cancel,
                                                                            bool allow_cpu_txpow)
{
    if (inputs.empty()) {
        return util::Error{Untranslated("Agent allotment spend requires at least one funding output.")};
    }
    if (!IsValidDestination(destination)) {
        return util::Error{Untranslated("Agent allotment spend destination is not valid for this chain.")};
    }
    // D8: from the post-quantum fork height a block may create only witness v2 (slhdsa) and OP_RETURN
    // outputs. The spend can be mined only above its anchor, the header tip, so when the block after
    // the anchor is at the fork height or later the refusal is certain. Without an anchor the agent
    // does not know the height, and the node refuses the spend instead.
    if (anchor && anchor->nHeight + 1 >= consensus.nPQForkHeight && !IsAllowedOutputFromPQFork(GetScriptForDestination(destination))) {
        return util::Error{Untranslated(strprintf("Only slhdsa addresses are accepted. %s is not one.", EncodeDestination(destination)))};
    }

    const AllotmentPolicyState state{
        .funding_available = context.bundle.policy_request.funding_available,
        .spent_today = spent_today,
    };
    const AllotmentPolicyCheck check{CheckAllotmentSpend(context.bundle.policy_request.policy, state, spend_amount)};
    if (!check.allowed()) {
        return util::Error{Untranslated(strprintf("Agent allotment policy rejected spend: %s", AllotmentPolicyResultCodeString(check.code)))};
    }

    std::set<COutPoint> seen_inputs;
    CAmount input_amount{0};
    for (const AllotmentSpendInput& input : inputs) {
        if (input.prevout.IsNull()) {
            return util::Error{Untranslated("Agent allotment spend prevout must not be null.")};
        }
        if (!seen_inputs.insert(input.prevout).second) {
            return util::Error{Untranslated("Agent allotment spend must not include duplicate funding outputs.")};
        }
        if (input.amount <= 0 || !MoneyRange(input.amount)) {
            return util::Error{Untranslated("Agent allotment spend prevout amount must be a valid positive cinnabar amount.")};
        }
        if (!MoneyRange(input_amount + input.amount)) {
            return util::Error{Untranslated("Agent allotment spend input amount is out of range.")};
        }
        input_amount += input.amount;
    }
    if (spend_amount > input_amount) {
        return util::Error{Untranslated("Agent allotment spend amount exceeds the selected funding outputs.")};
    }

    CMutableTransaction transaction;
    transaction.vin.reserve(inputs.size());
    for (const AllotmentSpendInput& input : inputs) {
        transaction.vin.emplace_back(input.prevout);
    }
    transaction.vout.emplace_back(spend_amount, GetScriptForDestination(destination));

    const CAmount change_amount{input_amount - spend_amount};
    if (change_amount > 0) {
        transaction.vout.emplace_back(change_amount, context.funding_script);
    }

    // A v2 witness is about 7.9 KB per input, so a spend from many small outputs can pass the standard
    // weight and never relay. Refuse it before spending 0.7 s per input on signatures. Witness bytes:
    // segwit marker and flag (2), then per input an item count (1), a length prefix (3) and the signature.
    {
        const int64_t witness_bytes{2 + static_cast<int64_t>(transaction.vin.size()) * (1 + 3 + static_cast<int64_t>(slhdsa::SIGNATURE_SIZE))};
        const int64_t estimated_weight{GetTransactionWeight(CTransaction{transaction}) + witness_bytes};
        if (estimated_weight > MAX_STANDARD_TX_WEIGHT) {
            return util::Error{Untranslated(strprintf("Agent allotment spend needs %u funding outputs, too many for one transaction to relay. Spend a smaller amount.", transaction.vin.size()))};
        }
    }

    // F-623: prove first, then sign. A SIGHASH_DEFAULT witness v2 signature covers the proof-of-work
    // tail, and the proof pre-image leaves out the witness, so the proof is ground on the unsigned
    // spend. Its target is priced on the signed size: each input carries a placeholder witness of
    // exactly a signature's size (SLH-DSA signatures have a fixed size, and SIGHASH_DEFAULT adds no
    // hash-type byte), which the real signature then replaces byte for byte.
    uint256 proof_target;
    if (prove) {
        for (CTxIn& in : transaction.vin) in.scriptWitness.stack = {std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE, 0)};
        proof_target = GetTxPowTarget(consensus, anchor, CTransaction{transaction});
        for (CTxIn& in : transaction.vin) in.scriptWitness.SetNull();
        auto proof_result{ProveAgentSpend(transaction, anchor, consensus, proof_target, cancel, allow_cpu_txpow)};
        if (!proof_result) return util::Error{util::ErrorString(proof_result)};
    }

    // F-724 (D7): the agent signs alone with A, pure deterministic SLH-DSA with the empty context
    // that witness v2 spends use (about 0.7 s per input). The witness is the signature only. Without
    // a proof (-prove=0, offline tests only) the signature covers an empty tail, so that spend can
    // never be valid on its own; it is not meant to relay.
    std::map<COutPoint, Coin> coins;
    for (const AllotmentSpendInput& input : inputs) {
        coins.emplace(input.prevout, Coin{CTxOut{input.amount, context.funding_script}, /*nHeightIn=*/0, /*fCoinBaseIn=*/false});
    }
    std::map<int, bilingual_str> input_errors;
    if (!SignTransaction(transaction, &context.signing_provider, coins, SIGHASH_DEFAULT, input_errors)) {
        return util::Error{Untranslated("Agent allotment signing failed.")};
    }
    // The signed size is the size the proof was priced on.
    if (prove && GetTxPowTarget(consensus, anchor, CTransaction{transaction}) != proof_target) {
        return util::Error{Untranslated("Could not produce per-tx proof-of-work")};
    }

    return AllotmentSignedSpend{
        .transaction = CTransaction{transaction},
        .proof_target = proof_target,
        .policy_check = check,
        .change_amount = change_amount,
        .input_amount = input_amount,
        .inputs = inputs,
    };
}

util::Result<std::vector<AllotmentSpendInput>> SelectBundleFundingOutputs(const AllotmentSpendContext& context,
                                                                            CAmount spend_amount)
{
    if (context.bundle.funding_outputs.empty()) {
        return util::Error{Untranslated("Agent allotment bundle does not include funding outputs; pass -prevtxid, -prevout, and -prevamount or copy a fresh desktop bundle.")};
    }

    std::vector<AllotmentFundingOutputArtifact> outputs{context.bundle.funding_outputs};
    std::sort(outputs.begin(), outputs.end(), [](const auto& a, const auto& b) {
        if (a.amount != b.amount) return a.amount > b.amount;
        if (a.txid != b.txid) return a.txid < b.txid;
        return a.vout < b.vout;
    });

    std::vector<AllotmentSpendInput> selected;
    CAmount selected_amount{0};
    for (const AllotmentFundingOutputArtifact& output : outputs) {
        auto txid{Txid::FromHex(output.txid)};
        if (!txid.has_value()) {
            return util::Error{Untranslated("Agent allotment bundle funding output txid must be a transaction id hex string.")};
        }
        selected.push_back(AllotmentSpendInput{
            .prevout = COutPoint{*txid, output.vout},
            .amount = output.amount,
        });
        if (!MoneyRange(selected_amount + output.amount)) {
            return util::Error{Untranslated("Agent allotment bundle funding output amount is out of range.")};
        }
        selected_amount += output.amount;
        if (selected_amount >= spend_amount) break;
    }

    if (selected_amount < spend_amount) {
        return util::Error{Untranslated("Agent allotment bundle does not include enough spendable funding outputs for this spend.")};
    }
    return selected;
}

} // namespace

util::Result<AllotmentSpendContext> ImportAllotmentBundle(std::string_view bundle_json,
                                                              std::string_view expected_chain,
                                                              std::string_view expected_genesis_hash)
{
    auto bundle{DecodeAllotmentPolicyBundle(bundle_json, expected_chain, expected_genesis_hash)};
    if (!bundle) return util::Error{util::ErrorString(bundle)};

    CTxDestination funding_destination{DecodeDestination(bundle->funding_address)};
    if (!IsValidDestination(funding_destination)) {
        return util::Error{Untranslated("funding_address is not valid for this chain")};
    }

    AllotmentSpendContext context;
    context.bundle = *bundle;
    context.funding_destination = funding_destination;
    auto key_result{ImportAgentDescriptor(context)};
    if (!key_result) return util::Error{util::ErrorString(key_result)};

    return context;
}

util::Result<AllotmentSignedSpend> CreateSignedAllotmentSpend(const AllotmentSpendContext& context,
                                                                  const AllotmentSpendRequest& request,
                                                                  const Consensus::Params& consensus)
{
    return CreateSignedAllotmentSpendWithInputs(
        context,
        {AllotmentSpendInput{.prevout = request.prevout, .amount = request.prevout_value}},
        request.destination,
        request.spend_amount,
        request.spent_today,
        request.prove,
        request.anchor,
        consensus,
        request.cancel,
        request.allow_cpu_txpow);
}

util::Result<AllotmentSignedSpend> CreateSignedAllotmentSpendFromBundleOutputs(const AllotmentSpendContext& context,
                                                                                   const AllotmentBundleSpendRequest& request,
                                                                                   const Consensus::Params& consensus)
{
    auto selected{SelectBundleFundingOutputs(context, request.spend_amount)};
    if (!selected) return util::Error{util::ErrorString(selected)};

    return CreateSignedAllotmentSpendWithInputs(
        context,
        *selected,
        request.destination,
        request.spend_amount,
        request.spent_today,
        request.prove,
        request.anchor,
        consensus,
        request.cancel,
        request.allow_cpu_txpow);
}

} // namespace agent
