// Copyright (c) 2017-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <vault/vaultutil.h>

#include <chainparams.h>
#include <common/args.h>
#include <key_io.h>
#include <logging.h>
#include <slhdsakey.h>
#include <tinyformat.h>
#include <util/time.h>

#include <stdexcept>
#include <string>

namespace vault {
fs::path GetVaultDir()
{
    fs::path path;

    if (gArgs.IsArgSet("-vaultdir")) {
        path = gArgs.GetPathArg("-vaultdir");
        if (!fs::is_directory(path)) {
            // If the path specified doesn't exist, we return the deliberately
            // invalid empty string.
            path = "";
        }
    } else {
        path = gArgs.GetDataDirNet() / "vaults";
    }

    return path;
}

VaultDescriptor GenerateVaultDescriptor(const CExtPubKey& master_key, const OutputType& addr_type, bool internal)
{
    int64_t creation_time = TicksSinceEpoch<std::chrono::seconds>(NodeClock::now());

    std::string xpub = EncodeExtPubKey(master_key);

    // Build descriptor string
    std::string desc_prefix;
    std::string desc_suffix = "/*)";
    switch (addr_type) {
    case OutputType::BASE58: {
        desc_prefix = "pkh(" + xpub + "/44h";
        break;
    }
    case OutputType::BECH32: {
        desc_prefix = "wpkh(" + xpub + "/84h";
        break;
    }
    case OutputType::BECH32M: {
        // F-677: the vault makes no Taproot descriptor (CVault::RefuseBech32m refuses before this).
        throw std::runtime_error("GenerateVaultDescriptor: bech32m descriptors are not created");
    }
    case OutputType::SLHDSA: {
        // F-724: SLH-DSA keys are derived only through hardened steps (m/360h/<coin>h/0h/<0|1>h/<index>h),
        // because each key is made from the BIP32 child's private key and chain code.
        desc_prefix = "slh(" + xpub + strprintf("/%uh", SLHDSA_BIP32_PURPOSE);
        desc_suffix = "h/*h)";
        break;
    }
    case OutputType::UNKNOWN: {
        // We should never have a DescriptorScriptPubKeyMan for an UNKNOWN OutputType,
        // so if we get to this point something is wrong
        assert(false);
    }
    } // no default case, so the compiler can warn about missing cases
    assert(!desc_prefix.empty());

    desc_prefix += strprintf("/%uh", Params().Slip44CoinType());

    std::string internal_path = internal ? "/1" : "/0";
    // The SLH-DSA suffix ("h/*h") hardens the chain step as well as the index.
    std::string desc_str = desc_prefix + "/0h" + internal_path + desc_suffix;

    // Make the descriptor
    FlatSigningProvider keys;
    std::string error;
    std::vector<std::unique_ptr<Descriptor>> desc = Parse(desc_str, keys, error, false);
    // Only a key that cannot be encoded fails here; say why instead of throwing out_of_range (S0198-C-03).
    if (desc.empty()) throw std::runtime_error(std::string(__func__) + ": " + error);
    VaultDescriptor w_desc(std::move(desc.at(0)), creation_time, 0, 0, 0);
    return w_desc;
}

} // namespace vault
