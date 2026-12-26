// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/validation.h>
#include <crypto/slhdsa/slhdsa.h>
#include <key.h>
#include <random.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/util/pq.h>
#include <test/util/setup_common.h>
#include <txrelaypool.h>
#include <util/chaintype.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

struct TxValidationCacheSetup : public TestChain100Setup {
    explicit TxValidationCacheSetup(std::vector<const char*> extra_args = {})
        : TestChain100Setup{ChainType::SANDBOX, {.extra_args = std::move(extra_args)}}
    {
        const_cast<Consensus::Params&>(Params().GetConsensus()).fTxPowNoCycle = true;
    }

    void ProveTxPowAtTip(CMutableTransaction& tx)
    {
        LOCK(::cs_main);
        ProveTxPowForTest(tx, *Assert(m_node.chainman->ActiveChain().Tip()), Params().GetConsensus());
    }
};

//! F-726: the historic (pre-fork) mainnet shapes, P2PKH and P2WPKH spends, validated with the post-quantum
//! fork off.
struct PreForkSetup : public TxValidationCacheSetup {
    PreForkSetup()
        : TxValidationCacheSetup{{"-testactivationheight=pqfork@never"}} {}
};

bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       ValidationCache& validation_cache,
                       std::vector<CScriptCheck>* pvChecks) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

BOOST_AUTO_TEST_SUITE(txvalidationcache_tests)

BOOST_FIXTURE_TEST_CASE(tx_relaypool_block_doublespend, TxValidationCacheSetup)
{
    // Make sure skipping validation of transactions that were
    // validated going into the memory pool does not allow
    // double-spends in blocks to pass validation when they should not.

    // F-726: the coinbases pay coinbasePQKey's witness v2 script from block 1 (D8).
    const CScript scriptPubKey{pq_test::V2Script(coinbasePQKey)};

    const auto ToRelayPool = [this](const CMutableTransaction& tx) {
        LOCK(cs_main);

        const RelayPoolAcceptResult result = m_node.chainman->ProcessTransaction(MakeTransactionRef(tx));
        return result.m_result_type == RelayPoolAcceptResult::ResultType::VALID;
    };

    // Create a double-spend of mature coinbase txn:
    std::vector<CMutableTransaction> spends;
    spends.resize(2);
    for (int i = 0; i < 2; i++)
    {
        spends[i].version = 1;
        spends[i].vin.resize(1);
        spends[i].vin[0].prevout.hash = m_coinbase_txns[0]->GetHash();
        spends[i].vin[0].prevout.n = 0;
        spends[i].vout.resize(1);
        spends[i].vout[0].nValue = m_coinbase_txns[0]->vout[0].nValue;
        // Distinct outputs make two distinct spends; from the fork every output is witness v2 (D8).
        spends[i].vout[0].scriptPubKey = pq_test::V2Script(pq_test::MakePQKey(/*tweak=*/static_cast<unsigned char>(2 + i)));

        // Prove over a placeholder witness of the signature's size, then sign with SLH-DSA: the
        // signature commits the PoW tail (SIGHASH_DEFAULT, F-623).
        spends[i].vin[0].scriptWitness.stack = {std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE)};
        ProveTxPowAtTip(spends[i]);
        const COutPoint prevout{m_coinbase_txns[0]->GetHash(), 0};
        BOOST_REQUIRE_EQUAL(SignPQInputs(spends[i], {{prevout, Coin{m_coinbase_txns[0]->vout[0], /*nHeightIn=*/1, /*fCoinBaseIn=*/true}}}).size(), 1U);
    }
    BOOST_REQUIRE(spends[0].GetHash() != spends[1].GetHash());

    CBlock block;

    // Test 1: block with both of those transactions should be rejected.
    block = CreateAndProcessBlock(spends, scriptPubKey, nullptr, /*require_processed=*/false);
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->ActiveChain().Tip()->GetBlockHash() != block.GetHash());
    }

    // Test 2: ... and should be rejected if spend1 is in the memory pool
    BOOST_CHECK(ToRelayPool(spends[0]));
    block = CreateAndProcessBlock(spends, scriptPubKey, nullptr, /*require_processed=*/false);
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->ActiveChain().Tip()->GetBlockHash() != block.GetHash());
    }
    BOOST_CHECK_EQUAL(m_node.relaypool->size(), 1U);
    WITH_LOCK(m_node.relaypool->cs, m_node.relaypool->removeRecursive(CTransaction{spends[0]}, RelayPoolRemovalReason::CONFLICT));
    BOOST_CHECK_EQUAL(m_node.relaypool->size(), 0U);

    // Test 3: ... and should be rejected if spend2 is in the memory pool
    BOOST_CHECK(ToRelayPool(spends[1]));
    block = CreateAndProcessBlock(spends, scriptPubKey, nullptr, /*require_processed=*/false);
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->ActiveChain().Tip()->GetBlockHash() != block.GetHash());
    }
    BOOST_CHECK_EQUAL(m_node.relaypool->size(), 1U);
    WITH_LOCK(m_node.relaypool->cs, m_node.relaypool->removeRecursive(CTransaction{spends[1]}, RelayPoolRemovalReason::CONFLICT));
    BOOST_CHECK_EQUAL(m_node.relaypool->size(), 0U);

    // Final sanity test: first spend in *m_node.relaypool, second in block, that's OK:
    std::vector<CMutableTransaction> oneSpend;
    oneSpend.push_back(spends[0]);
    BOOST_CHECK(ToRelayPool(spends[1]));
    block = CreateAndProcessBlock(oneSpend, scriptPubKey);
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->ActiveChain().Tip()->GetBlockHash() == block.GetHash());
    }
    // spends[1] should have been removed from the relaypool when the
    // block with spends[0] is accepted:
    BOOST_CHECK_EQUAL(m_node.relaypool->size(), 0U);
}

// Run CheckInputScripts (using CoinsTip()) on the given transaction, for all script
// flags.  Test that CheckInputScripts passes for all flags that don't overlap with
// the failing_flags argument, but otherwise fails.
// CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY (and future NOP codes that may
// get reassigned) have an interaction with DISCOURAGE_UPGRADABLE_NOPS: if
// the script flags used contain DISCOURAGE_UPGRADABLE_NOPS but don't contain
// CHECKLOCKTIMEVERIFY (or CHECKSEQUENCEVERIFY), but the script does contain
// OP_CHECKLOCKTIMEVERIFY (or OP_CHECKSEQUENCEVERIFY), then script execution
// should fail.
// The flag combinations below capture this interaction for NOP upgrades.
static void ValidateCheckInputsForAllFlags(const CTransaction &tx, uint32_t failing_flags, bool add_to_cache, CCoinsViewCache& active_coins_tip, ValidationCache& validation_cache) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    PrecomputedTransactionData txdata;

    FastRandomContext insecure_rand(true);

    for (int count = 0; count < 10000; ++count) {
        TxValidationState state;

        // Randomly selects flag combinations
        uint32_t test_flags = (uint32_t) insecure_rand.randrange((SCRIPT_VERIFY_END_MARKER - 1) << 1);
        // The secp256k1 sunset (F-724) fails every transaction here that verifies a signature, and
        // only under the flags that make it verify one; failing_flags cannot express that, so it is
        // left out of the draw and checked directly below (valid_with_witness_tx).
        test_flags &= ~(uint32_t)SCRIPT_VERIFY_NO_SECP;

        // Filter out incompatible flag choices
        if ((test_flags & SCRIPT_VERIFY_CLEANSTACK)) {
            // CLEANSTACK requires WITNESS, see VerifyScript() in
            // script/interpreter.cpp
            test_flags |= SCRIPT_VERIFY_WITNESS;
        }
        bool ret = CheckInputScripts(tx, state, &active_coins_tip, test_flags, true, add_to_cache, txdata, validation_cache, nullptr);
        // CheckInputScripts should succeed iff test_flags doesn't intersect with
        // failing_flags
        bool expected_return_value = !(test_flags & failing_flags);
        BOOST_CHECK_EQUAL(ret, expected_return_value);

        // Test the caching
        if (ret && add_to_cache) {
            // Check that we get a cache hit if the tx was valid
            std::vector<CScriptCheck> scriptchecks;
            BOOST_CHECK(CheckInputScripts(tx, state, &active_coins_tip, test_flags, true, add_to_cache, txdata, validation_cache, &scriptchecks));
            BOOST_CHECK(scriptchecks.empty());
        } else {
            // Check that we get script executions to check, if the transaction
            // was invalid, or we didn't add to cache.
            std::vector<CScriptCheck> scriptchecks;
            BOOST_CHECK(CheckInputScripts(tx, state, &active_coins_tip, test_flags, true, add_to_cache, txdata, validation_cache, &scriptchecks));
            BOOST_CHECK_EQUAL(scriptchecks.size(), tx.vin.size());
        }
    }
}

BOOST_FIXTURE_TEST_CASE(checkinputs_test, PreForkSetup)
{
    // Test that passing CheckInputScripts with one set of script flags doesn't imply
    // that we would pass again with a different set of flags.
    //
    // F-726: historic. Before the fork, mainnet holds only P2PKH, P2WPKH and OP_RETURN outputs, so
    // this case runs with the fork off and is shrunk to those shapes. Its P2SH, bare CHECKLOCKTIMEVERIFY
    // and bare CHECKSEQUENCEVERIFY sub-cases are deleted: those outputs are refused from the fork (D8)
    // and never occur in mainnet history, and the plan removes P2SH and OP_CLTV/OP_CSV evaluation
    // (Task 10). The non-DER signature is on a P2PKH spend. The pre-fork fixture coinbase pays P2PKH
    // (P2PK is not a spendable output type, F-726).
    CScript p2pkh_scriptPubKey = GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
    CScript p2wpkh_scriptPubKey = GetScriptForDestination(WitnessV0KeyHash(coinbaseKey.GetPubKey()));
    BOOST_REQUIRE(m_coinbase_txns[0]->vout[0].scriptPubKey == p2pkh_scriptPubKey); // the pre-fork fixture coinbase

    FillableSigningProvider keystore;
    BOOST_CHECK(keystore.AddKey(coinbaseKey));

    // Fund a P2PKH output, a P2WPKH output and a P2PKH remainder from the first coinbase tx.
    CMutableTransaction spend_tx;

    spend_tx.version = 1;
    spend_tx.vin.resize(1);
    spend_tx.vin[0].prevout.hash = m_coinbase_txns[0]->GetHash();
    spend_tx.vin[0].prevout.n = 0;
    spend_tx.vout.resize(3);
    spend_tx.vout[0].nValue = 11*CENT;
    spend_tx.vout[0].scriptPubKey = p2pkh_scriptPubKey;
    spend_tx.vout[1].nValue = 11*CENT;
    spend_tx.vout[1].scriptPubKey = p2wpkh_scriptPubKey;
    spend_tx.vout[2].nValue = m_coinbase_txns[0]->vout[0].nValue - 22*CENT;
    spend_tx.vout[2].scriptPubKey = p2pkh_scriptPubKey;

    // Sign (DER)
    {
        std::vector<unsigned char> vchSig;
        uint256 hash = SignatureHash(p2pkh_scriptPubKey, spend_tx, 0, SIGHASH_ALL, 0, SigVersion::BASE);
        BOOST_CHECK(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        spend_tx.vin[0].scriptSig << vchSig << ToByteVector(coinbaseKey.GetPubKey());
    }
    ProveTxPowAtTip(spend_tx);

    CBlock block;
    block = CreateAndProcessBlock({spend_tx}, p2pkh_scriptPubKey);
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->ActiveChain().Tip()->GetBlockHash() == block.GetHash());
    }

    // Spend the P2PKH output with a non-DER signature.
    CMutableTransaction non_der_tx;
    non_der_tx.version = 1;
    non_der_tx.vin.resize(1);
    non_der_tx.vin[0].prevout.hash = spend_tx.GetHash();
    non_der_tx.vin[0].prevout.n = 0;
    non_der_tx.vout.resize(1);
    non_der_tx.vout[0].nValue = 11*CENT;
    non_der_tx.vout[0].scriptPubKey = p2pkh_scriptPubKey;
    {
        std::vector<unsigned char> vchSig;
        uint256 hash = SignatureHash(p2pkh_scriptPubKey, non_der_tx, 0, SIGHASH_ALL, 0, SigVersion::BASE);
        BOOST_CHECK(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char) 0); // padding byte makes this non-DER
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        non_der_tx.vin[0].scriptSig << vchSig << ToByteVector(coinbaseKey.GetPubKey());
    }
    ProveTxPowAtTip(non_der_tx);

    // Test that invalidity under a set of flags doesn't preclude validity
    // under other (eg consensus) flags.
    // non_der_tx is invalid according to DERSIG
    {
        LOCK(cs_main);

        TxValidationState state;
        PrecomputedTransactionData ptd_non_der_tx;

        BOOST_CHECK(!CheckInputScripts(CTransaction(non_der_tx), state, &m_node.chainman->ActiveChainstate().CoinsTip(), SCRIPT_VERIFY_DERSIG, true, true, ptd_non_der_tx, m_node.chainman->m_validation_cache, nullptr));

        // If we call again asking for scriptchecks (as happens in
        // ConnectBlock), we should add a script check object for this -- we're
        // not caching invalidity (if that changes, delete this test case).
        std::vector<CScriptCheck> scriptchecks;
        BOOST_CHECK(CheckInputScripts(CTransaction(non_der_tx), state, &m_node.chainman->ActiveChainstate().CoinsTip(), SCRIPT_VERIFY_DERSIG, true, true, ptd_non_der_tx, m_node.chainman->m_validation_cache, &scriptchecks));
        BOOST_CHECK_EQUAL(scriptchecks.size(), 1U);

        // Test that CheckInputScripts returns true iff DERSIG-enforcing flags are
        // not present.  Don't add these checks to the cache, so that we can
        // test later that block validation works fine in the absence of cached
        // successes.
        ValidateCheckInputsForAllFlags(CTransaction(non_der_tx), SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_STRICTENC, false, m_node.chainman->ActiveChainstate().CoinsTip(), m_node.chainman->m_validation_cache);
    }

    // And a block with this tx is invalid: DERSIG applies to every block above genesis
    // (F-726), and the block's script checks run with no cache entry to lean on.
    const CBlock non_der_block{CreateAndProcessBlock({non_der_tx}, p2pkh_scriptPubKey, /*chainstate=*/nullptr, /*require_processed=*/false)};
    LOCK(cs_main);
    BOOST_CHECK(m_node.chainman->ActiveChain().Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK(m_node.chainman->ActiveChainstate().CoinsTip().GetBestBlock() == block.GetHash());
    BOOST_CHECK(non_der_block.GetHash() != block.GetHash());

    // Test that passing CheckInputScripts with a valid witness doesn't imply success
    // for the same tx with a different witness.
    {
        CMutableTransaction valid_with_witness_tx;
        valid_with_witness_tx.version = 1;
        valid_with_witness_tx.vin.resize(1);
        valid_with_witness_tx.vin[0].prevout.hash = spend_tx.GetHash();
        valid_with_witness_tx.vin[0].prevout.n = 1;
        valid_with_witness_tx.vout.resize(1);
        valid_with_witness_tx.vout[0].nValue = 11*CENT;
        valid_with_witness_tx.vout[0].scriptPubKey = p2pkh_scriptPubKey;

        // Sign
        SignatureData sigdata;
        BOOST_CHECK(ProduceSignature(keystore, MutableTransactionSignatureCreator(valid_with_witness_tx, 0, 11 * CENT, SIGHASH_ALL), spend_tx.vout[1].scriptPubKey, sigdata));
        UpdateInput(valid_with_witness_tx.vin[0], sigdata);

        // This should be valid under all script flags.
        ValidateCheckInputsForAllFlags(CTransaction(valid_with_witness_tx), 0, true, m_node.chainman->ActiveChainstate().CoinsTip(), m_node.chainman->m_validation_cache);

        // ... except the secp256k1 sunset (F-724), even though it is now cached as valid under the others.
        {
            const unsigned int flags{SCRIPT_VERIFY_WITNESS};
            TxValidationState state;
            PrecomputedTransactionData txdata;
            BOOST_CHECK(CheckInputScripts(CTransaction(valid_with_witness_tx), state, &m_node.chainman->ActiveChainstate().CoinsTip(), flags, true, true, txdata, m_node.chainman->m_validation_cache, nullptr));
            TxValidationState state_sunset;
            PrecomputedTransactionData txdata_sunset;
            BOOST_CHECK(!CheckInputScripts(CTransaction(valid_with_witness_tx), state_sunset, &m_node.chainman->ActiveChainstate().CoinsTip(), flags | SCRIPT_VERIFY_NO_SECP, true, true, txdata_sunset, m_node.chainman->m_validation_cache, nullptr));
            BOOST_CHECK(state_sunset.GetRejectReason().find("secp256k1 signatures are not valid after the sunset height") != std::string::npos);
        }

        // Remove the witness, and check that it is now invalid.
        valid_with_witness_tx.vin[0].scriptWitness.SetNull();
        ValidateCheckInputsForAllFlags(CTransaction(valid_with_witness_tx), SCRIPT_VERIFY_WITNESS, true, m_node.chainman->ActiveChainstate().CoinsTip(), m_node.chainman->m_validation_cache);
    }

    {
        // Test a transaction with multiple inputs: a P2PKH input and a P2WPKH input.
        CMutableTransaction tx;

        tx.version = 1;
        tx.vin.resize(2);
        tx.vin[0].prevout.hash = spend_tx.GetHash();
        tx.vin[0].prevout.n = 2;
        tx.vin[1].prevout.hash = spend_tx.GetHash();
        tx.vin[1].prevout.n = 1;
        tx.vout.resize(1);
        tx.vout[0].nValue = spend_tx.vout[2].nValue + spend_tx.vout[1].nValue;
        tx.vout[0].scriptPubKey = p2pkh_scriptPubKey;

        // Sign
        for (int i = 0; i < 2; ++i) {
            const CTxOut& spent{spend_tx.vout[tx.vin[i].prevout.n]};
            SignatureData sigdata;
            BOOST_CHECK(ProduceSignature(keystore, MutableTransactionSignatureCreator(tx, i, spent.nValue, SIGHASH_ALL), spent.scriptPubKey, sigdata));
            UpdateInput(tx.vin[i], sigdata);
        }

        // This should be valid under all script flags
        ValidateCheckInputsForAllFlags(CTransaction(tx), 0, true, m_node.chainman->ActiveChainstate().CoinsTip(), m_node.chainman->m_validation_cache);

        // Check that if the second input is invalid, but the first input is
        // valid, the transaction is not cached.
        // Invalidate vin[1]
        tx.vin[1].scriptWitness.SetNull();

        TxValidationState state;
        PrecomputedTransactionData txdata;
        // This transaction is now invalid under segwit, because of the second input.
        BOOST_CHECK(!CheckInputScripts(CTransaction(tx), state, &m_node.chainman->ActiveChainstate().CoinsTip(), SCRIPT_VERIFY_WITNESS, true, true, txdata, m_node.chainman->m_validation_cache, nullptr));

        std::vector<CScriptCheck> scriptchecks;
        // Make sure this transaction was not cached (ie because the first
        // input was valid)
        BOOST_CHECK(CheckInputScripts(CTransaction(tx), state, &m_node.chainman->ActiveChainstate().CoinsTip(), SCRIPT_VERIFY_WITNESS, true, true, txdata, m_node.chainman->m_validation_cache, &scriptchecks));
        // Should get 2 script checks back -- caching is on a whole-transaction basis.
        BOOST_CHECK_EQUAL(scriptchecks.size(), 2U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
