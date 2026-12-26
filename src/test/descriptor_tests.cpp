// Copyright (c) 2018-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <outputtype.h>
#include <key.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/sign.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <optional>
#include <string>
#include <vector>

using namespace util::hex_literals;
using util::Split;

namespace {

void CheckUnparsable(const std::string& prv, const std::string& pub, const std::string& expected_error)
{
    FlatSigningProvider keys_priv, keys_pub;
    std::string error;
    auto parse_priv = Parse(prv, keys_priv, error);
    auto parse_pub = Parse(pub, keys_pub, error);
    BOOST_CHECK_MESSAGE(parse_priv.empty(), prv);
    BOOST_CHECK_MESSAGE(parse_pub.empty(), pub);
    BOOST_CHECK_EQUAL(error, expected_error);
}

/** Check that the script is inferred as non-standard */
void CheckInferRaw(const CScript& script)
{
    FlatSigningProvider dummy_provider;
    std::unique_ptr<Descriptor> desc = InferDescriptor(script, dummy_provider);
    BOOST_CHECK(desc->ToString().rfind("raw(", 0) == 0);
}

constexpr int DEFAULT = 0;
constexpr int RANGE = 1; // Expected to be ranged descriptor
constexpr int HARDENED = 2; // Derivation needs access to private keys
constexpr int UNSOLVABLE = 4; // This descriptor is not expected to be solvable
constexpr int SIGNABLE = 8; // We can sign with this descriptor (this is not true when actual BIP32 derivation is used, as that's not integrated in our signing code)
constexpr int DERIVE_HARDENED = 16; // The final derivation is hardened, i.e. ends with *' or *h
constexpr int MIXED_PUBKEYS = 32;
constexpr int MISSING_PRIVKEYS = 128; // Not all private keys are available, so ToPrivateString will fail.

/** Compare two descriptors. If only one of them has a checksum, the checksum is ignored. */
bool EqualDescriptor(std::string a, std::string b)
{
    bool a_check = (a.size() > 9 && a[a.size() - 9] == '#');
    bool b_check = (b.size() > 9 && b[b.size() - 9] == '#');
    if (a_check != b_check) {
        if (a_check) a = a.substr(0, a.size() - 9);
        if (b_check) b = b.substr(0, b.size() - 9);
    }
    return a == b;
}

bool EqualSigningProviders(const FlatSigningProvider& a, const FlatSigningProvider& b)
{
    return a.pubkeys == b.pubkeys
        && a.origins == b.origins
        && a.keys == b.keys;
}

std::string UseHInsteadOfApostrophe(const std::string& desc)
{
    std::string ret = desc;
    while (true) {
        auto it = ret.find('\'');
        if (it == std::string::npos) break;
        ret[it] = 'h';
    }

    // GetDescriptorChecksum returns "" if the checksum exists but is bad.
    // Switching apostrophes with 'h' breaks the checksum if it exists - recalculate it and replace the broken one.
    if (GetDescriptorChecksum(ret) == "") {
        ret = ret.substr(0, desc.size() - 9);
        ret += std::string("#") + GetDescriptorChecksum(ret);
    }
    return ret;
}

// Count the number of times an extended pubkey ("qpub" prefix on mainnet) appears in a descriptor string
static size_t CountQpubs(const std::string& desc)
{
    size_t count = 0;
    size_t p = desc.find("qpub", 0);
    while (p != std::string::npos) {
        count++;
        p = desc.find("qpub", p + 1);
    }
    return count;
}

const std::set<std::vector<uint32_t>> ONLY_EMPTY{{}};

std::set<CPubKey> GetKeyData(const FlatSigningProvider& provider, int flags) {
    std::set<CPubKey> ret;
    for (const auto& [_, pubkey] : provider.pubkeys) {
        ret.insert(pubkey);
    }
    return ret;
}

std::set<std::pair<CPubKey, KeyOriginInfo>> GetKeyOriginData(const FlatSigningProvider& provider, int flags) {
    std::set<std::pair<CPubKey, KeyOriginInfo>> ret;
    for (const auto& [_, data] : provider.origins) {
        ret.insert(data);
    }
    return ret;
}

void DoCheck(std::string prv, std::string pub, const std::string& norm_pub, int flags,
             const std::vector<std::vector<std::string>>& scripts, const std::optional<OutputType>& type, std::optional<uint256> op_desc_id = std::nullopt,
             const std::set<std::vector<uint32_t>>& paths = ONLY_EMPTY, bool replace_apostrophe_with_h_in_prv=false,
             bool replace_apostrophe_with_h_in_pub=false,
             std::optional<std::string> expected_prv = std::nullopt, std::optional<std::string> expected_pub = std::nullopt, int desc_index = 0)
{
    FlatSigningProvider keys_priv, keys_pub;
    std::set<std::vector<uint32_t>> left_paths = paths;
    std::string error;

    std::vector<std::unique_ptr<Descriptor>> parse_privs;
    std::vector<std::unique_ptr<Descriptor>> parse_pubs;
    // Check that parsing succeeds.
    if (replace_apostrophe_with_h_in_prv) {
        prv = UseHInsteadOfApostrophe(prv);
    }
    parse_privs = Parse(prv, keys_priv, error);
    BOOST_REQUIRE_MESSAGE(desc_index >= 0 && static_cast<size_t>(desc_index) < parse_privs.size(), error);
    if (replace_apostrophe_with_h_in_pub) {
        pub = UseHInsteadOfApostrophe(pub);
    }
    parse_pubs = Parse(pub, keys_pub, error);
    BOOST_REQUIRE_MESSAGE(desc_index >= 0 && static_cast<size_t>(desc_index) < parse_pubs.size(), error);

    auto& parse_priv = parse_privs.at(desc_index);
    auto& parse_pub = parse_pubs.at(desc_index);

    // We must be able to estimate the max satisfaction size for any solvable descriptor top descriptor (but combo).
    const bool is_nontop_or_nonsolvable{!parse_priv->IsSolvable() || !parse_priv->GetOutputType()};
    const auto max_sat_maxsig{parse_priv->MaxSatisfactionWeight(true)};
    const auto max_sat_nonmaxsig{parse_priv->MaxSatisfactionWeight(false)};
    BOOST_CHECK(max_sat_nonmaxsig <= max_sat_maxsig);
    const auto max_elems{parse_priv->MaxSatisfactionElems()};
    const bool is_input_size_info_set{max_sat_maxsig && max_sat_nonmaxsig && max_elems};
    BOOST_CHECK_MESSAGE(is_input_size_info_set || is_nontop_or_nonsolvable, prv);

    // The ScriptSize() must match the size of the Script string. (ScriptSize() is set for all descs but 'combo()'.)
    BOOST_CHECK_MESSAGE(parse_priv->ScriptSize() == scripts[0][0].size() / 2, "Invalid ScriptSize() for " + prv);

    // Check that the correct OutputType is inferred
    BOOST_CHECK(parse_priv->GetOutputType() == type);
    BOOST_CHECK(parse_pub->GetOutputType() == type);

    // Check private keys are extracted from the private version but not the public one.
    BOOST_CHECK(keys_priv.keys.size());
    BOOST_CHECK(!keys_pub.keys.size());

    // If expected_pub is provided, check that the serialize matches that.
    // Otherwise check that they serialize back to the public version.
    std::string pub1 = parse_priv->ToString();
    std::string pub2 = parse_pub->ToString();
    if (expected_pub) {
        BOOST_CHECK_MESSAGE(EqualDescriptor(*expected_pub, pub1), "Private ser: " + pub1 + " Public desc: " + *expected_pub);
        BOOST_CHECK_MESSAGE(EqualDescriptor(*expected_pub, pub2), "Public ser: " + pub2 + " Public desc: " + *expected_pub);
    } else {
        BOOST_CHECK_MESSAGE(EqualDescriptor(pub, pub1), "Private ser: " + pub1 + " Public desc: " + pub);
        BOOST_CHECK_MESSAGE(EqualDescriptor(pub, pub2), "Public ser: " + pub2 + " Public desc: " + pub);
    }

    // Check that the COMPAT identifier did not change
    if (op_desc_id) {
        BOOST_CHECK_MESSAGE(DescriptorID(*parse_priv) == *op_desc_id, "DescriptorID() " + DescriptorID(*parse_priv).ToString() + " does not match for priv " + prv);
    }

    // Check that both can be serialized with private key back to the private version, but not without private key.
    if (!(flags & MISSING_PRIVKEYS)) {
        std::string prv1;
        BOOST_CHECK(parse_priv->ToPrivateString(keys_priv, prv1));
        if (expected_prv) {
            BOOST_CHECK_MESSAGE(EqualDescriptor(*expected_prv, prv1), "Private ser: " + prv1 + "Private desc: " + *expected_prv);
        } else {
            BOOST_CHECK_MESSAGE(EqualDescriptor(prv, prv1), "Private ser: " + prv1 + " Private desc: " + prv);
        }
        BOOST_CHECK(!parse_priv->ToPrivateString(keys_pub, prv1));
        BOOST_CHECK(parse_pub->ToPrivateString(keys_priv, prv1));
        if (expected_prv) {
            BOOST_CHECK(EqualDescriptor(*expected_prv, prv1));
            BOOST_CHECK_MESSAGE(EqualDescriptor(*expected_prv, prv1), "Private ser: " + prv1 + " Private desc: " + *expected_prv);
        } else {
            BOOST_CHECK_MESSAGE(EqualDescriptor(prv, prv1), "Private ser: " + prv1 + " Private desc: " + prv);
        }
        BOOST_CHECK(!parse_pub->ToPrivateString(keys_pub, prv1));

        // Check that both can ExpandPrivate and get the same SigningProviders
        FlatSigningProvider priv_prov;
        parse_priv->ExpandPrivate(0, keys_priv, priv_prov);

        FlatSigningProvider pub_prov;
        parse_pub->ExpandPrivate(0, keys_priv, pub_prov);

        BOOST_CHECK_MESSAGE(EqualSigningProviders(priv_prov, pub_prov), "Private desc: " + prv + " Pub desc: " + pub);
    }

    // Check that private can produce the normalized descriptors
    std::string norm1;
    BOOST_CHECK(parse_priv->ToNormalizedString(keys_priv, norm1));
    BOOST_CHECK_MESSAGE(EqualDescriptor(norm1, norm_pub), "priv->ToNormalizedString(): " + norm1 + " Norm. desc: " + norm_pub);
    BOOST_CHECK(parse_pub->ToNormalizedString(keys_priv, norm1));
    BOOST_CHECK_MESSAGE(EqualDescriptor(norm1, norm_pub), "pub->ToNormalizedString(): " + norm1 + " Norm. desc: " + norm_pub);

    // Check whether IsRange on both returns the expected result
    BOOST_CHECK_EQUAL(parse_pub->IsRange(), (flags & RANGE) != 0);
    BOOST_CHECK_EQUAL(parse_priv->IsRange(), (flags & RANGE) != 0);

    // * For ranged descriptors,  the `scripts` parameter is a list of expected result outputs, for subsequent
    //   positions to evaluate the descriptors on (so the first element of `scripts` is for evaluating the
    //   descriptor at 0; the second at 1; and so on). To verify this, we evaluate the descriptors once for
    //   each element in `scripts`.
    // * For non-ranged descriptors, we evaluate the descriptors at positions 0, 1, and 2, but expect the
    //   same result in each case, namely the first element of `scripts`. Because of that, the size of
    //   `scripts` must be one in that case.
    if (!(flags & RANGE)) assert(scripts.size() == 1);
    size_t max = (flags & RANGE) ? scripts.size() : 3;

    // Iterate over the position we'll evaluate the descriptors in.
    for (size_t i = 0; i < max; ++i) {
        // Call the expected result scripts `ref`.
        const auto& ref = scripts[(flags & RANGE) ? i : 0];
        // When t=0, evaluate the `prv` descriptor; when t=1, evaluate the `pub` descriptor.
        for (int t = 0; t < 2; ++t) {
            // When the descriptor is hardened, evaluate with access to the private keys inside.
            const FlatSigningProvider& key_provider = (flags & HARDENED) ? keys_priv : keys_pub;

            // Evaluate the descriptor selected by `t` in position `i`.
            FlatSigningProvider script_provider, script_provider_cached;
            std::vector<CScript> spks, spks_cached;
            DescriptorCache desc_cache;
            BOOST_CHECK((t ? parse_priv : parse_pub)->Expand(i, key_provider, spks, script_provider, &desc_cache));

            // Compare the output with the expected result.
            BOOST_REQUIRE_EQUAL(spks.size(), ref.size());

            // Try to expand again using cached data, and compare.
            BOOST_CHECK(parse_pub->ExpandFromCache(i, desc_cache, spks_cached, script_provider_cached));
            BOOST_CHECK(spks == spks_cached);
            BOOST_CHECK(GetKeyData(script_provider, flags) == GetKeyData(script_provider_cached, flags));
            BOOST_CHECK(GetKeyOriginData(script_provider, flags) == GetKeyOriginData(script_provider_cached, flags));

            // Check whether keys are in the cache
            const auto& der_qpub_cache = desc_cache.GetCachedDerivedExtPubKeys();
            const auto& parent_qpub_cache = desc_cache.GetCachedParentExtPubKeys();
            const size_t num_qpubs = CountQpubs(pub1);
            if ((flags & RANGE) && !(flags & (DERIVE_HARDENED))) {
                // For ranged, unhardened derivation, None of the keys in origins should appear in the cache but the cache should have parent keys
                // But we can derive one level from each of those parent keys and find them all
                BOOST_CHECK(der_qpub_cache.empty());
                BOOST_CHECK(parent_qpub_cache.size() > 0);
                std::set<CPubKey> pubkeys;
                for (const auto& qpub_pair : parent_qpub_cache) {
                    const CExtPubKey& qpub = qpub_pair.second;
                    CExtPubKey der;
                    BOOST_CHECK(qpub.Derive(der, i));
                    pubkeys.insert(der.pubkey);
                }
                int count_pks = 0;
                for (const auto& origin_pair : script_provider_cached.origins) {
                    const CPubKey& pk = origin_pair.second.first;
                    count_pks += pubkeys.count(pk);
                }
                if (flags & MIXED_PUBKEYS) {
                    BOOST_CHECK_EQUAL(num_qpubs, count_pks);
                } else {
                    BOOST_CHECK_EQUAL(script_provider_cached.origins.size(), count_pks);
                }
            } else if (num_qpubs > 0) {
                // For ranged, hardened derivation, or not ranged, but has an qpub, all of the keys should appear in the cache
                BOOST_CHECK(der_qpub_cache.size() + parent_qpub_cache.size() == num_qpubs);
                if (!(flags & MIXED_PUBKEYS)) {
                    BOOST_CHECK(num_qpubs == script_provider_cached.origins.size());
                }
                // Get all of the derived pubkeys
                std::set<CPubKey> pubkeys;
                for (const auto& qpub_map_pair : der_qpub_cache) {
                    for (const auto& qpub_pair : qpub_map_pair.second) {
                        const CExtPubKey& qpub = qpub_pair.second;
                        pubkeys.insert(qpub.pubkey);
                    }
                }
                // Derive one level from all of the parents
                for (const auto& qpub_pair : parent_qpub_cache) {
                    const CExtPubKey& qpub = qpub_pair.second;
                    pubkeys.insert(qpub.pubkey);
                    CExtPubKey der;
                    BOOST_CHECK(qpub.Derive(der, i));
                    pubkeys.insert(der.pubkey);
                }
                int count_pks = 0;
                for (const auto& origin_pair : script_provider_cached.origins) {
                    const CPubKey& pk = origin_pair.second.first;
                    count_pks += pubkeys.count(pk);
                }
                if (flags & MIXED_PUBKEYS) {
                    BOOST_CHECK_EQUAL(num_qpubs, count_pks);
                } else {
                    BOOST_CHECK_EQUAL(script_provider_cached.origins.size(), count_pks);
                }
            } else if (!(flags & MIXED_PUBKEYS)) {
                // Only const pubkeys, nothing should be cached
                BOOST_CHECK(der_qpub_cache.empty());
                BOOST_CHECK(parent_qpub_cache.empty());
            }

            // Make sure we can expand using cached qpubs for unhardened derivation
            if (!(flags & DERIVE_HARDENED)) {
                // Evaluate the descriptor at i + 1
                FlatSigningProvider script_provider1, script_provider_cached1;
                std::vector<CScript> spks1, spk1_from_cache;
                BOOST_CHECK((t ? parse_priv : parse_pub)->Expand(i + 1, key_provider, spks1, script_provider1, nullptr));

                // Try again but use the cache from expanding i. That cache won't have the pubkeys for i + 1, but will have the parent qpub for derivation.
                BOOST_CHECK(parse_pub->ExpandFromCache(i + 1, desc_cache, spk1_from_cache, script_provider_cached1));
                BOOST_CHECK(spks1 == spk1_from_cache);
                BOOST_CHECK(GetKeyData(script_provider1, flags) == GetKeyData(script_provider_cached1, flags));
                BOOST_CHECK(GetKeyOriginData(script_provider1, flags) == GetKeyOriginData(script_provider_cached1, flags));
            }

            // For each of the produced scripts, verify solvability, and when possible, try to sign a transaction spending it.
            for (size_t n = 0; n < spks.size(); ++n) {
                BOOST_CHECK_EQUAL(ref[n], HexStr(spks[n]));

                if (flags & SIGNABLE) {
                    CMutableTransaction spend;
                    spend.vin.resize(1);
                    spend.vout.resize(1);
                    std::vector<CTxOut> utxos(1);
                    PrecomputedTransactionData txdata;
                    txdata.Init(spend, std::move(utxos), /*force=*/true);
                    MutableTransactionSignatureCreator creator{spend, 0, CAmount{0}, &txdata, SIGHASH_DEFAULT};
                    SignatureData sigdata;
                    const auto prod_sig_res = ProduceSignature(FlatSigningProvider{keys_priv}.Merge(FlatSigningProvider{script_provider}), creator, spks[n], sigdata);
                    BOOST_CHECK_MESSAGE(prod_sig_res, prv);
                }

                /* Infer a descriptor from the generated script, and verify its solvability and that it roundtrips. */
                auto inferred = InferDescriptor(spks[n], script_provider);
                BOOST_CHECK_EQUAL(inferred->IsSolvable(), !(flags & UNSOLVABLE));
                std::vector<CScript> spks_inferred;
                FlatSigningProvider provider_inferred;
                BOOST_CHECK(inferred->Expand(0, provider_inferred, spks_inferred, provider_inferred));
                BOOST_CHECK_EQUAL(spks_inferred.size(), 1U);
                BOOST_CHECK(spks_inferred[0] == spks[n]);
                BOOST_CHECK_EQUAL(InferDescriptor(spks_inferred[0], provider_inferred)->IsSolvable(), !(flags & UNSOLVABLE));
                BOOST_CHECK(GetKeyOriginData(provider_inferred, flags) == GetKeyOriginData(script_provider, flags));
            }

            // Test whether the observed key path is present in the 'paths' variable (which contains expected, unobserved paths),
            // and then remove it from that set.
            for (const auto& origin : script_provider.origins) {
                BOOST_CHECK_MESSAGE(paths.count(origin.second.second.path), "Unexpected key path: " + prv);
                left_paths.erase(origin.second.second.path);
            }
        }
    }

    // Verify no expected paths remain that were not observed.
    BOOST_CHECK_MESSAGE(left_paths.empty(), "Not all expected key paths found: " + prv);
}

void Check(const std::string& prv, const std::string& pub, const std::string& norm_pub, int flags,
           const std::vector<std::vector<std::string>>& scripts, const std::optional<OutputType>& type, std::optional<uint256> op_desc_id = std::nullopt,
           const std::set<std::vector<uint32_t>>& paths = ONLY_EMPTY,
           std::optional<std::string> expected_prv = std::nullopt, std::optional<std::string> expected_pub = std::nullopt, int desc_index = 0)
{
    // Do not replace apostrophes with 'h' in prv and pub
    DoCheck(prv, pub, norm_pub, flags, scripts, type, op_desc_id, paths, /*replace_apostrophe_with_h_in_prv=*/false,
            /*replace_apostrophe_with_h_in_pub=*/false,
            expected_prv, expected_pub, desc_index);

    // Replace apostrophes with 'h' both in prv and in pub, if apostrophes are found in both
    if (prv.find('\'') != std::string::npos && pub.find('\'') != std::string::npos) {
        DoCheck(prv, pub, norm_pub, flags, scripts, type, op_desc_id, paths, /*replace_apostrophe_with_h_in_prv=*/true,
                /*replace_apostrophe_with_h_in_pub=*/true,
                expected_prv, expected_pub, desc_index);
    }
}

void CheckMultipath(const std::string& prv,
        const std::string& pub,
        const std::vector<std::string>& expanded_prvs,
        const std::vector<std::string>& expanded_pubs,
        const std::vector<std::string>& expanded_norm_pubs,
        int flags,
        const std::vector<std::vector<std::vector<std::string>>>& scripts,
        const std::optional<OutputType>& type,
        const std::vector<std::set<std::vector<uint32_t>>>& paths)
{
    assert(expanded_prvs.size() == expanded_pubs.size());
    assert(expanded_prvs.size() == expanded_norm_pubs.size());
    assert(expanded_prvs.size() == scripts.size());
    assert(expanded_prvs.size() == paths.size());
    for (size_t i = 0; i < expanded_prvs.size(); ++i) {
        Check(prv, pub, expanded_norm_pubs.at(i), flags, scripts.at(i), type, std::nullopt, paths.at(i),
              expanded_prvs.at(i), expanded_pubs.at(i), i);
    }

    // The descriptor for each path must be standalone. They should not share common references. Test this
    // by parsing a multipath descriptor expression, deallocating all but one of the descriptors and making
    // sure we can perform operations on it.
    FlatSigningProvider prov, out;
    std::string error;
    const auto desc{[&](){
        auto parsed{Parse(prv, prov, error)};
        BOOST_REQUIRE(parsed.size() > 1);
        return std::move(parsed.at(0));
    }()};
    desc->ToString();
    std::vector<CScript> out_scripts;
    BOOST_REQUIRE(desc->Expand(0, prov, out_scripts, out));
    const auto& expected_scripts{scripts.at(0).at(0)};
    BOOST_REQUIRE_EQUAL(out_scripts.size(), expected_scripts.size());
    for (size_t i{0}; i < out_scripts.size(); ++i) {
        BOOST_CHECK_EQUAL(HexStr(out_scripts[i]), expected_scripts[i]);
    }
}

void CheckInferDescriptor(const std::string& script_hex, const std::string& expected_desc, const std::vector<std::pair<std::string, std::string>>& origin_pubkeys)
{
    std::vector<unsigned char> script_bytes{ParseHex(script_hex)};
    const CScript& script{script_bytes.begin(), script_bytes.end()};

    FlatSigningProvider provider;
    for (const auto& [pubkey_hex, origin_str] : origin_pubkeys) {
        CPubKey origin_pubkey{ParseHex(pubkey_hex)};
        provider.pubkeys.emplace(origin_pubkey.GetID(), origin_pubkey);

        if (!origin_str.empty()) {
            KeyOriginInfo info;
            Span<const char> origin_sp{origin_str};
            std::vector<Span<const char>> origin_split = Split(origin_sp, "/");
            std::string fpr_str(origin_split[0].begin(), origin_split[0].end());
            auto fpr_bytes = ParseHex(fpr_str);
            std::copy(fpr_bytes.begin(), fpr_bytes.end(), info.fingerprint);
            for (size_t i = 1; i < origin_split.size(); ++i) {
                Span<const char> elem = origin_split[i];
                bool hardened = false;
                if (elem.size() > 0) {
                    const char last = elem[elem.size() - 1];
                    if (last == '\'' || last == 'h') {
                        elem = elem.first(elem.size() - 1);
                        hardened = true;
                    }
                }
                uint32_t p;
                assert(ParseUInt32(std::string(elem.begin(), elem.end()), &p));
                info.path.push_back(p | (((uint32_t)hardened) << 31));
            }

            provider.origins.emplace(origin_pubkey.GetID(), std::make_pair(origin_pubkey, info));
        }
    }

    std::string checksum{GetDescriptorChecksum(expected_desc)};

    std::unique_ptr<Descriptor> desc = InferDescriptor(script, provider);
    BOOST_CHECK_EQUAL(desc->ToString(), expected_desc + "#" + checksum);
}

}

BOOST_FIXTURE_TEST_SUITE(descriptor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(descriptor_test)
{
    Check("pkh([deadbeef/1/2'/3/4']RgtGk6v4rMTyxCQR7gX9QLo47m1GkWp41HaLbSmo8DdBASNdVmxW)", "pkh([deadbeef/1/2'/3/4']03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)", "pkh([deadbeef/1/2h/3/4h]03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)", SIGNABLE, {{"76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac"}}, OutputType::BASE58, /*op_desc_id=*/uint256{"628130ae0530f2b24faf1ad2744a83568ac0ffac43e703e30c00d5f137869b84"}, {{1,0x80000002UL,3,0x80000004UL}});
    Check("wpkh(RgtGk6v4rMTyxCQR7gX9QLo47m1GkWp41HaLbSmo8DdBASNdVmxW)", "wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)", "wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)", SIGNABLE, {{"00149a1c78a507689f6f54b847ad1cef1e614ee23f1e"}}, OutputType::BECH32, /*op_desc_id=*/uint256{"4a47b7f497721bf3fc48c69a5d22bc1f3617238649a8ba7cb96fbd92fec84a7e"});
    CheckUnparsable("pkh(deadbeef/1/2'/3/4']RgtGk6v4rMTyxCQR7gX9QLo47m1GkWp41HaLbSmo8DdBASNdVmxW)", "pkh(deadbeef/1/2h/3/4h]03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)", "pkh(): Key origin start '[ character expected but not found, got 'd' instead"); // Missing start bracket in key origin
    CheckUnparsable("pkh([deadbeef]/1/2'/3/4']RgtGk6v4rMTyxCQR7gX9QLo47m1GkWp41HaLbSmo8DdBASNdVmxW)", "pkh([deadbeef]/1/2'/3/4']03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)", "pkh(): Multiple ']' characters found for a single pubkey");    Check("pkh(6bQrLHJ1RKgeNZwhMYcNqnihahnNhDePtGY7ht9no3QbvssuXiQ)", "pkh(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)", "pkh(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)", SIGNABLE, {{"76a914b5bd079c4d57cc7fc28ecf8213a6b791625b818388ac"}}, OutputType::BASE58, /*op_desc_id=*/uint256{"36657e8690d4015032da1a8c1e37b315c3f7ccb010e6ada12967878711962991"});
    CheckUnparsable("wpkh(6bQrLHJ1RKgeNZwhMYcNqnihahnNhDePtGY7ht9no3QbvssuXiQ)", "wpkh(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)", "wpkh(): Uncompressed keys are not allowed");    CheckUnparsable("", "pkh(07a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)", "pkh(): Hybrid public keys are not allowed");
    Check("pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/2147483647'/0)", "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/2147483647'/0)", "pkh([bd16bee5/2147483647h]qpub3sTG7QvzwzhG6r45VpPF4hLC9TP4PZHEDzsW4sgVELEVEqNgefjDoxb7d5kn5HJUHxBLVM3ownPJJGCY56jSce1cnEGxqCRfepQ1FF1R2XS/0)", HARDENED, {{"76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"}}, OutputType::BASE58, /*op_desc_id=*/uint256{"a3d550d2a84faae4b20ce7937f07caf7421c23e8b28df097feffe6674b4cb62d"}, {{0xFFFFFFFFUL,0}});

    Check("wpkh([ffffffff/13']qprv7eTuhuPpSJ52cDD1jVHKzQhsgcBbjZGprkPamRF9Gdw4aMPQ2YMU52r5Usqgkb9FBVUZuSawaykiLnihvFN2RzAEGdnyk966rZzYCCKTA5X/1/2/*)", "wpkh([ffffffff/13']qpub3sTG7QviGfdKphHUqWpLMYecEe2691zgDyKBZoekpyU3T9iYa5ficqAZL9UzxEXnaC7DXzPpKAzvaDhqd7vVywLNjiy37gAGMsrGDPYnxK9/1/2/*)", "wpkh([ffffffff/13h]qpub3sTG7QviGfdKphHUqWpLMYecEe2691zgDyKBZoekpyU3T9iYa5ficqAZL9UzxEXnaC7DXzPpKAzvaDhqd7vVywLNjiy37gAGMsrGDPYnxK9/1/2/*)", RANGE, {{"0014326b2249e3a25d5dc60935f044ee835d090ba859"},{"0014af0bd98abc2f2cae66e36896a39ffe2d32984fb7"},{"00141fa798efd1cbf95cebf912c031b8a4a6e9fb9f27"}}, OutputType::BECH32, /*op_desc_id=*/std::nullopt, {{0x8000000DUL, 1, 2, 0}, {0x8000000DUL, 1, 2, 1}, {0x8000000DUL, 1, 2, 2}});
 // Too long key fingerprint
    CheckUnparsable("pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/2147483648)", "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/2147483648)", "pkh(): Key path value 2147483648 is out of range"); // BIP 32 path element overflow
    CheckUnparsable("pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/1aa)", "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/1aa)", "pkh(): Key path value '1aa' is not a valid uint32"); // Path is not valid uint
    Check("pkh([01234567/10/20]qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/2147483647'/0)", "pkh([01234567/10/20]qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/2147483647'/0)", "pkh([01234567/10/20/2147483647h]qpub3sTG7QvzwzhG6r45VpPF4hLC9TP4PZHEDzsW4sgVELEVEqNgefjDoxb7d5kn5HJUHxBLVM3ownPJJGCY56jSce1cnEGxqCRfepQ1FF1R2XS/0)", HARDENED, {{"76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"}}, OutputType::BASE58, /*op_desc_id=*/std::nullopt, {{10, 20, 0xFFFFFFFFUL, 0}});
    CheckMultipath("pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<2147483647h;0>/0)",
            "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<2147483647h;0>/0)",
            {
                "pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/2147483647h/0)",
                "pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/0/0)",
            },
            {
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/2147483647h/0)",
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/0/0)",
            },
            {
                "pkh([bd16bee5/2147483647h]qpub3sTG7QvzwzhG6r45VpPF4hLC9TP4PZHEDzsW4sgVELEVEqNgefjDoxb7d5kn5HJUHxBLVM3ownPJJGCY56jSce1cnEGxqCRfepQ1FF1R2XS/0)",
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/0/0)",
            },
            HARDENED,
            {
                {{"76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"}},
                {{"76a914f103317b9f0b758a62cb3879281d23e3b1deb90d88ac"}},
            },
            OutputType::BASE58,
            {
                {{0xFFFFFFFFUL,0}},
                {{0,0}},
            }
    );
    CheckMultipath("wpkh([ffffffff/13h]qprv7eTuhuPpSJ52cDD1jVHKzQhsgcBbjZGprkPamRF9Gdw4aMPQ2YMU52r5Usqgkb9FBVUZuSawaykiLnihvFN2RzAEGdnyk966rZzYCCKTA5X/<1;3>/2/*)",
            "wpkh([ffffffff/13h]qpub3sTG7QviGfdKphHUqWpLMYecEe2691zgDyKBZoekpyU3T9iYa5ficqAZL9UzxEXnaC7DXzPpKAzvaDhqd7vVywLNjiy37gAGMsrGDPYnxK9/<1;3>/2/*)",
            {
                "wpkh([ffffffff/13h]qprv7eTuhuPpSJ52cDD1jVHKzQhsgcBbjZGprkPamRF9Gdw4aMPQ2YMU52r5Usqgkb9FBVUZuSawaykiLnihvFN2RzAEGdnyk966rZzYCCKTA5X/1/2/*)",
                "wpkh([ffffffff/13h]qprv7eTuhuPpSJ52cDD1jVHKzQhsgcBbjZGprkPamRF9Gdw4aMPQ2YMU52r5Usqgkb9FBVUZuSawaykiLnihvFN2RzAEGdnyk966rZzYCCKTA5X/3/2/*)",
            },
            {
                "wpkh([ffffffff/13h]qpub3sTG7QviGfdKphHUqWpLMYecEe2691zgDyKBZoekpyU3T9iYa5ficqAZL9UzxEXnaC7DXzPpKAzvaDhqd7vVywLNjiy37gAGMsrGDPYnxK9/1/2/*)",
                "wpkh([ffffffff/13h]qpub3sTG7QviGfdKphHUqWpLMYecEe2691zgDyKBZoekpyU3T9iYa5ficqAZL9UzxEXnaC7DXzPpKAzvaDhqd7vVywLNjiy37gAGMsrGDPYnxK9/3/2/*)",
            },
            {
                "wpkh([ffffffff/13h]qpub3sTG7QviGfdKphHUqWpLMYecEe2691zgDyKBZoekpyU3T9iYa5ficqAZL9UzxEXnaC7DXzPpKAzvaDhqd7vVywLNjiy37gAGMsrGDPYnxK9/1/2/*)",
                "wpkh([ffffffff/13h]qpub3sTG7QviGfdKphHUqWpLMYecEe2691zgDyKBZoekpyU3T9iYa5ficqAZL9UzxEXnaC7DXzPpKAzvaDhqd7vVywLNjiy37gAGMsrGDPYnxK9/3/2/*)",
            },
            RANGE,
            {
                {{"0014326b2249e3a25d5dc60935f044ee835d090ba859"},{"0014af0bd98abc2f2cae66e36896a39ffe2d32984fb7"},{"00141fa798efd1cbf95cebf912c031b8a4a6e9fb9f27"}},
                {{"001426183882ef9c76b9a44386e9b387f33cee7c3a2d"},{"001447c1b9dc215c3f8b47e572981eb97528768cde4e"},{"00146e92cbaa397f9caeccf9a049460258af6ccd67e2"}},
            },
            OutputType::BECH32,
            {
                {{0x8000000DUL, 1, 2, 0}, {0x8000000DUL, 1, 2, 1}, {0x8000000DUL, 1, 2, 2}},
                {{0x8000000DUL, 3, 2, 0}, {0x8000000DUL, 3, 2, 1}, {0x8000000DUL, 3, 2, 2}},
            }
    );
    CheckMultipath("pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<0;1;2>)",
            "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<0;1;2>)",
            {
                "pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/0)",
                "pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/1)",
                "pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/2)",
            },
            {
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/0)",
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/1)",
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/2)",
            },
            {
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/0)",
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/1)",
                "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/2)",
            },
            DEFAULT,
            {
                {{"76a9145a61ff8eb7aaca3010db97ebda76121610b7809688ac"}},
                {{"76a9142f792a782cf4adbb321fe646c8e220563649b8fa88ac"}},
                {{"76a914dcc5b93b52177d78f97b3f2d259b9a86ee1403b188ac"}},
            },
            OutputType::BASE58,
            {
                {{0}},
                {{1}},
                {{2}},
            }
    );
    CheckUnparsable("pkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<0;1>/<2;3>)", "pkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<0;1>/<2;3>)", "pkh(): Multiple multipath key path specifiers found");
    CheckUnparsable("pkh([deadbeef/<0;1>]qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/0)", "pkh([deadbeef/<0;1>]qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/0)", "pkh(): Key path value \'<0;1>\' specifies multipath in a section where multipath is not allowed");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<0>/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<0>/*)", "wpkh(): Multipath key path specifiers must have at least two items");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<>/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<>/*)", "wpkh(): Multipath key path specifiers must have at least two items");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<0/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<0/*)", "wpkh(): Key path value '<0' is not a valid uint32");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/0>/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/0>/*)", "wpkh(): Key path value '0>' is not a valid uint32");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<0;>/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<0;>/*)", "wpkh(): Key path value '' is not a valid uint32");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<;1>/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<;1>/*)", "wpkh(): Key path value '' is not a valid uint32");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<0;1;>/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<0;1;>/*)", "wpkh(): Key path value '' is not a valid uint32");
    CheckUnparsable("wpkh(qprv7bCASBhrxHEx5wcibhuSvcJMKeSM2anYJaeDbcDhCE56tNwRTH1PvCGpuNZt7XJQmqEk1SBD9pLazH5tMxryVkzqGTNvMevMjA5ypsLY4zb/<1;1>/*)", "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/<1;1>/*)", "wpkh(): Duplicated key path value 1 in multipath specifier");
 // Error in checksum

    // Addr and raw tests
    CheckUnparsable("", "addr(asdf)", "Address is not valid"); // Invalid address
    CheckUnparsable("", "raw(asdf)", "Raw script is not hex"); // Invalid script
    CheckUnparsable("", "raw(Ü)#00000000", "Invalid characters in payload");
    // A 2of4 but using a direct push rather than OP_2
    CScript nonminimalmultisig;
    CKey keys[4];
    nonminimalmultisig << std::vector<unsigned char>{2};
    for (int i = 0; i < 4; i++) {
        keys[i].MakeNewKey(true);
        nonminimalmultisig << ToByteVector(keys[i].GetPubKey());
    }
    nonminimalmultisig << 4 << OP_CHECKMULTISIG;
    CheckInferRaw(nonminimalmultisig);

    // A 2of4 but using a direct push rather than OP_4
    nonminimalmultisig.clear();
    nonminimalmultisig << 2;
    for (int i = 0; i < 4; i++) {
        keys[i].MakeNewKey(true);
        nonminimalmultisig << ToByteVector(keys[i].GetPubKey());
    }
    nonminimalmultisig << std::vector<unsigned char>{4} << OP_CHECKMULTISIG;
    CheckInferRaw(nonminimalmultisig);
    // p2pk script with hybrid key must infer as raw()
    CheckInferDescriptor("41069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4ac", "raw(41069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4ac)", {{"069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4", ""}});
    // p2pkh script with hybrid key must infer as addr()
    CheckInferDescriptor("76a91445ff7c2327866472639d507334a9a00119dfd32688ac", "addr(QSz6nwMoRVHS4S3yqWtWWFnQ9zCPsLXy3K)", {{"069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4", ""}});
    // p2wpkh script with uncompressed key must infer as addr()
    CheckInferDescriptor("001422e363a523947a110d9a9eb114820de183aca313", "addr(hg1qyt3k8ffrj3apzrv6n6c3fqsduxp6egcnhj5ydv)", {{"049228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4", ""}});
    // Infer pkh() from p2pkh with uncompressed key
    CheckInferDescriptor("76a914a31725c74421fadc50d35520ab8751ed120af80588ac", "pkh(04c56fe4a92d401bcbf1b3dfbe4ac3dac5602ca155a3681497f02c1b9a733b92d704e2da6ec4162e4846af9236ef4171069ac8b7f8234a8405b6cadd96f34f5a31)", {{"04c56fe4a92d401bcbf1b3dfbe4ac3dac5602ca155a3681497f02c1b9a733b92d704e2da6ec4162e4846af9236ef4171069ac8b7f8234a8405b6cadd96f34f5a31", ""}});
}


// F-726: the descriptor functions for script types Quicksilver does not have are gone. Each is
// refused as an unknown function, the way any name the parser does not know is.
BOOST_AUTO_TEST_CASE(removed_descriptor_functions_are_refused)
{
    const std::string KEY{"03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
    const std::string XONLY{"a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"};
    for (const std::string& desc : {
             "pk(" + KEY + ")",
             "combo(" + KEY + ")",
             "sh(wpkh(" + KEY + "))",
             "sh(multi(1," + KEY + "))",
             "wsh(pkh(" + KEY + "))",
             "wsh(multi(1," + KEY + "))",
             "multi(1," + KEY + ")",
             "sortedmulti(1," + KEY + ")",
             "tr(" + XONLY + ")",
             "tr(" + XONLY + ",multi_a(1," + XONLY + "))",
             "rawtr(" + XONLY + ")",
             "wsh(and_v(v:pk(" + KEY + "),older(42)))",
         }) {
        FlatSigningProvider provider;
        std::string error;
        BOOST_CHECK_MESSAGE(Parse(desc, provider, error, /*require_checksum=*/false).empty(), desc);
        BOOST_CHECK_EQUAL(error, "'" + desc + "' is not a valid descriptor function");
    }
}

BOOST_AUTO_TEST_SUITE_END()
