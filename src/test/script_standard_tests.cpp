// Copyright (c) 2017-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key.h>
#include <key_io.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

BOOST_FIXTURE_TEST_SUITE(script_standard_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(dest_default_is_no_dest)
{
    CTxDestination dest;
    BOOST_CHECK(!IsValidDestination(dest));
}

BOOST_AUTO_TEST_CASE(script_standard_Solver_success)
{
    CKey keys[3];
    CPubKey pubkeys[3];
    for (int i = 0; i < 3; i++) {
        keys[i].MakeNewKey(true);
        pubkeys[i] = keys[i].GetPubKey();
    }

    CScript s;
    std::vector<std::vector<unsigned char> > solutions;

    // TxoutType::PUBKEYHASH
    s.clear();
    s << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::PUBKEYHASH);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0].GetID()));

    // TxoutType::NULL_DATA
    s.clear();
    s << OP_RETURN <<
        std::vector<unsigned char>({0}) <<
        std::vector<unsigned char>({75}) <<
        std::vector<unsigned char>({255});
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NULL_DATA);
    BOOST_CHECK_EQUAL(solutions.size(), 0U);

    // TxoutType::WITNESS_V0_KEYHASH
    s.clear();
    s << OP_0 << ToByteVector(pubkeys[0].GetID());
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::WITNESS_V0_KEYHASH);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0].GetID()));

    // TxoutType::WITNESS_V2_SLHDSA
    s.clear();
    s << OP_2 << ToByteVector(uint256::ONE);
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::WITNESS_V2_SLHDSA);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(uint256::ONE));

    // TxoutType::NONSTANDARD
    s.clear();
    s << OP_9 << OP_ADD << OP_11 << OP_EQUAL;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);
}

// F-726: the spendable output types are P2PKH, P2WPKH and witness v2 (fail-closed). Every script the
// inherited solver typed as P2PK, P2SH, bare multisig, P2WSH, Taproot or an unknown witness program is
// NONSTANDARD and solves to nothing.
BOOST_AUTO_TEST_CASE(script_standard_Solver_removed_types)
{
    CKey keys[3];
    CPubKey pubkeys[3];
    for (int i = 0; i < 3; i++) {
        keys[i].MakeNewKey(true);
        pubkeys[i] = keys[i].GetPubKey();
    }
    CKey ukey;
    ukey.MakeNewKey(/*fCompressed=*/false);

    const CScript p2pkh{GetScriptForDestination(PKHash(pubkeys[0]))};
    std::vector<CScript> removed;
    removed.push_back(CScript() << ToByteVector(pubkeys[0]) << OP_CHECKSIG);                // P2PK (compressed)
    removed.push_back(CScript() << ToByteVector(ukey.GetPubKey()) << OP_CHECKSIG);          // P2PK (uncompressed)
    removed.push_back(CScript() << OP_HASH160 << ToByteVector(CScriptID(p2pkh)) << OP_EQUAL); // P2SH
    removed.push_back(CScript() << OP_1 << ToByteVector(pubkeys[0]) << ToByteVector(pubkeys[1]) << OP_2 << OP_CHECKMULTISIG);
    removed.push_back(CScript() << OP_2 << ToByteVector(pubkeys[0]) << ToByteVector(pubkeys[1]) << ToByteVector(pubkeys[2]) << OP_3 << OP_CHECKMULTISIG);
    removed.push_back(CScript() << OP_0 << ToByteVector(uint256::ONE));                     // P2WSH shape
    removed.push_back(CScript() << OP_1 << ToByteVector(uint256::ZERO));                    // P2TR shape
    removed.push_back(CScript() << OP_16 << ToByteVector(uint256::ONE));                    // unknown witness version
    removed.push_back(CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73});         // inherited pay-to-anchor form
    removed.push_back(CScript() << OP_2 << std::vector<unsigned char>{0x4e, 0x73});         // v2, non-32-byte program
    removed.push_back(CScript() << OP_2 << std::vector<unsigned char>(33, 0x01));
    removed.push_back(CScript() << OP_TRUE);
    removed.push_back(CScript());
    for (const CScript& s : removed) {
        std::vector<std::vector<unsigned char>> solutions{{0x01}};
        BOOST_CHECK_MESSAGE(Solver(s, solutions) == TxoutType::NONSTANDARD, HexStr(s));
        BOOST_CHECK(solutions.empty());
    }
}

BOOST_AUTO_TEST_CASE(script_standard_Solver_failure)
{
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    CScript s;
    std::vector<std::vector<unsigned char> > solutions;

    // TxoutType::PUBKEYHASH with incorrectly sized key hash
    s.clear();
    s << OP_DUP << OP_HASH160 << ToByteVector(pubkey) << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::NULL_DATA with other opcodes
    s.clear();
    s << OP_RETURN << std::vector<unsigned char>({75}) << OP_ADD;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::WITNESS_V0_KEYHASH with incorrect program size
    s.clear();
    s << OP_0 << std::vector<unsigned char>(19, 0x01);
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

}

BOOST_AUTO_TEST_CASE(script_standard_ExtractDestination)
{
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    CScript s;
    CTxDestination address;

    // P2PK: no address on Quicksilver (F-726)
    s.clear();
    s << ToByteVector(pubkey) << OP_CHECKSIG;
    BOOST_CHECK(!ExtractDestination(s, address));
    BOOST_CHECK(std::get<CNoDestination>(address) == CNoDestination(s));

    // TxoutType::PUBKEYHASH
    s.clear();
    s << OP_DUP << OP_HASH160 << ToByteVector(pubkey.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK(ExtractDestination(s, address));
    BOOST_CHECK(std::get<PKHash>(address) == PKHash(pubkey));

    // P2SH: no address on Quicksilver (F-726)
    CScript redeemScript(s); // initialize with leftover P2PKH script
    s.clear();
    s << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
    BOOST_CHECK(!ExtractDestination(s, address));
    BOOST_CHECK(std::get<CNoDestination>(address) == CNoDestination(s));

    // Bare multisig: no address
    s.clear();
    s << OP_1 << ToByteVector(pubkey) << OP_1 << OP_CHECKMULTISIG;
    BOOST_CHECK(!ExtractDestination(s, address));

    // TxoutType::NULL_DATA
    s.clear();
    s << OP_RETURN << std::vector<unsigned char>({75});
    BOOST_CHECK(!ExtractDestination(s, address));

    // TxoutType::WITNESS_V0_KEYHASH
    s.clear();
    s << OP_0 << ToByteVector(pubkey.GetID());
    BOOST_CHECK(ExtractDestination(s, address));
    WitnessV0KeyHash keyhash;
    CHash160().Write(pubkey).Finalize(keyhash);
    BOOST_CHECK(std::get<WitnessV0KeyHash>(address) == keyhash);

    // P2WSH shape: no address on Quicksilver (F-726)
    s.clear();
    uint256 scripthash;
    CSHA256().Write(redeemScript.data(), redeemScript.size()).Finalize(scripthash.begin());
    s << OP_0 << ToByteVector(scripthash);
    BOOST_CHECK(!ExtractDestination(s, address));
    BOOST_CHECK(std::get<CNoDestination>(address) == CNoDestination(s));

    // Taproot shape: no address on Quicksilver (F-726)
    s.clear();
    s << OP_1 << ToByteVector(scripthash);
    BOOST_CHECK(!ExtractDestination(s, address));
    BOOST_CHECK(std::get<CNoDestination>(address) == CNoDestination(s));

    // Witness program with an unknown version: no address on Quicksilver (F-726)
    s.clear();
    s << OP_1 << ToByteVector(pubkey);
    BOOST_CHECK(!ExtractDestination(s, address));
    BOOST_CHECK(std::get<CNoDestination>(address) == CNoDestination(s));
}

BOOST_AUTO_TEST_CASE(script_standard_GetScriptFor_)
{
    CKey keys[3];
    CPubKey pubkeys[3];
    for (int i = 0; i < 3; i++) {
        keys[i].MakeNewKey(true);
        pubkeys[i] = keys[i].GetPubKey();
    }

    CScript expected, result;

    // PKHash
    expected.clear();
    expected << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    result = GetScriptForDestination(PKHash(pubkeys[0]));
    BOOST_CHECK(result == expected);

    // CNoDestination
    expected.clear();
    result = GetScriptForDestination(CNoDestination());
    BOOST_CHECK(result == expected);

    // A nonempty CNoDestination keeps its script: raw-transaction data outputs
    // reach GetScriptForDestination this way, holding an OP_RETURN script.
    const std::vector<unsigned char> data{0xde, 0xad, 0xbe, 0xef};
    expected.clear();
    expected << OP_RETURN << data;
    result = GetScriptForDestination(CNoDestination{expected});
    BOOST_CHECK(result == expected);
    BOOST_CHECK_EQUAL(HexStr(result), "6a04deadbeef");

    // WitnessV0KeyHash
    expected.clear();
    expected << OP_0 << ToByteVector(pubkeys[0].GetID());
    result = GetScriptForDestination(WitnessV0KeyHash(Hash160(ToByteVector(pubkeys[0]))));
    BOOST_CHECK(result == expected);
    result = GetScriptForDestination(WitnessV0KeyHash(pubkeys[0].GetID()));
    BOOST_CHECK(result == expected);

}

BOOST_AUTO_TEST_SUITE_END()
