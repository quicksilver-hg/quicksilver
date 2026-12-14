// Copyright (c) 2019-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <key_io.h>
#include <logging.h>
#include <node/types.h>
#include <outputtype.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/solver.h>
#include <util/bip32.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <vault/scriptpubkeyman.h>

#include <optional>

using common::PSQTError;

namespace vault {
util::Result<CTxDestination> DescriptorScriptPubKeyMan::GetNewDestination(const OutputType type, const NewDestinationWrite& also_write)
{
    // Returns true if this descriptor supports getting new addresses. Conditions where we may be unable to fetch them (e.g. locked) are caught later
    if (!CanGetAddresses()) {
        return util::Error{_("No addresses available")};
    }
    LOCK(cs_desc_man);
    // F-723: the top-up, the new index and the caller's records used to be four separate
    // commits, each a full set of disk syncs. One transaction holds them now, so a new
    // address costs one commit and is saved whole or not at all.
    // What to put back if the transaction does not commit. The per-index cache is not copied:
    // it grows with the vault (one xpub per index for hardened derivation), and is filtered
    // by index on failure instead.
    const int32_t saved_next_index{m_vault_descriptor.next_index};
    const int32_t saved_range_start{m_vault_descriptor.range_start};
    const int32_t saved_range_end{m_vault_descriptor.range_end};
    const int32_t saved_max_cached_index{m_max_cached_index};
    const ExtPubKeyMap saved_parent_xpubs{m_vault_descriptor.cache.GetCachedParentExtPubKeys()};
    const ExtPubKeyMap saved_last_hardened_xpubs{m_vault_descriptor.cache.GetCachedLastHardenedExtPubKeys()};
    std::optional<util::Result<CTxDestination>> result;
    const bool saved{RunWithinTxn(m_storage.GetDatabase(), /*process_desc=*/"new address", [&](VaultBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_desc_man) {
        result.emplace(GetNewDestinationWithDB(batch, type));
        if (!*result) return false;
        return !also_write || also_write(batch, **result);
    })};
    if (!saved) {
        // Nothing of the transaction reached the vault file, so the range it would have saved
        // is put back: the index is handed out again next time, and a top-up re-derives and
        // re-writes any cache items the transaction held. Scripts already derived stay known,
        // as they are this descriptor's.
        DescriptorCache cache;
        for (const auto& [pos, xpub] : saved_parent_xpubs) cache.CacheParentExtPubKey(pos, xpub);
        for (const auto& [pos, xpub] : saved_last_hardened_xpubs) cache.CacheLastHardenedExtPubKey(pos, xpub);
        for (const auto& [pos, by_index] : m_vault_descriptor.cache.GetCachedDerivedExtPubKeys()) {
            for (const auto& [index, xpub] : by_index) {
                if (int64_t{index} <= saved_max_cached_index) cache.CacheDerivedExtPubKey(pos, index, xpub);
            }
        }
        for (const auto& [pos, by_index] : m_vault_descriptor.cache.GetCachedDerivedSLHDSAPubKeys()) {
            for (const auto& [index, pubkey] : by_index) {
                if (int64_t{index} <= saved_max_cached_index) cache.CacheDerivedSLHDSAPubKey(pos, index, pubkey);
            }
        }
        m_vault_descriptor.cache = std::move(cache);
        m_vault_descriptor.next_index = saved_next_index;
        m_vault_descriptor.range_start = saved_range_start;
        m_vault_descriptor.range_end = saved_range_end;
        m_max_cached_index = saved_max_cached_index;
        // An error from the work itself is kept; a failed save of a found address is reported as such.
        if (!result || *result) result.emplace(util::Error{_("Error: Could not save the next vault address index.")});
    }
    return std::move(*result);
}

util::Result<CTxDestination> DescriptorScriptPubKeyMan::GetNewDestinationWithDB(VaultBatch& batch, const OutputType type)
{
    AssertLockHeld(cs_desc_man);
    assert(m_vault_descriptor.descriptor->IsSingleType()); // This is a combo descriptor which should not be an active descriptor
    std::optional<OutputType> desc_addr_type = m_vault_descriptor.descriptor->GetOutputType();
    assert(desc_addr_type);
    if (type != *desc_addr_type) {
        // Reported, not thrown. This fires when a vault files a descriptor
        // under one address type and the descriptor produces another, which
        // is what a renumbered OutputType does to an existing vault file --
        // see the note on the enum. Throwing took the desktop's whole vault
        // wiring down at startup with a sentence naming neither type.
        return util::Error{strprintf(_("Error: This vault files its %s addresses under a descriptor that produces %s. It was written by a build that numbered address types differently, and cannot be read by this one."),
                                     FormatOutputType(type), FormatOutputType(*desc_addr_type))};
    }

    TopUpWithDB(batch);

    // Get the scriptPubKey from the descriptor
    FlatSigningProvider out_keys;
    std::vector<CScript> scripts_temp;
    if (m_vault_descriptor.range_end <= m_max_cached_index && !TopUpWithDB(batch, 1)) {
        // We can't generate anymore keys
        return util::Error{_("Error: Keypool ran out, please call keypoolrefill first")};
    }
    if (!m_vault_descriptor.descriptor->ExpandFromCache(m_vault_descriptor.next_index, m_vault_descriptor.cache, scripts_temp, out_keys)) {
        // We can't generate anymore keys
        return util::Error{_("Error: Keypool ran out, please call keypoolrefill first")};
    }

    CTxDestination dest;
    if (!ExtractDestination(scripts_temp[0], dest)) {
        return util::Error{_("Error: Cannot extract destination from the generated scriptpubkey")}; // shouldn't happen
    }
    m_vault_descriptor.next_index++;
    if (!batch.WriteDescriptor(GetID(), m_vault_descriptor)) {
        return util::Error{_("Error: Could not save the next vault address index.")};
    }
    return dest;
}

std::optional<CScript> DescriptorScriptPubKeyMan::GetNextScript(const OutputType type) const
{
    LOCK(cs_desc_man);
    if (m_vault_descriptor.descriptor->GetOutputType() != type) return std::nullopt;
    std::vector<CScript> scripts;
    FlatSigningProvider out_keys;
    if (!m_vault_descriptor.descriptor->ExpandFromCache(m_vault_descriptor.next_index, m_vault_descriptor.cache, scripts, out_keys) || scripts.empty()) {
        return std::nullopt;
    }
    return scripts[0];
}

isminetype DescriptorScriptPubKeyMan::IsMine(const CScript& script) const
{
    LOCK(cs_desc_man);
    if (m_map_script_pub_keys.count(script) > 0) {
        return ISMINE_SPENDABLE;
    }
    return ISMINE_NO;
}

bool DescriptorScriptPubKeyMan::CheckDecryptionKey(const CKeyingMaterial& master_key)
{
    LOCK(cs_desc_man);
    if (!m_map_keys.empty() || !m_map_slh_keys.empty()) {
        return false;
    }

    bool keyPass = m_map_crypted_keys.empty() && m_map_crypted_slh_keys.empty(); // Always pass when there are no encrypted keys
    bool keyFail = false;
    // F-724: a single SLH-DSA key is checked by remaking it from its decrypted seed (about 94 ms).
    for (const auto& [pubkey, crypted_seed] : m_map_crypted_slh_keys) {
        CKeyingMaterial seed;
        if (!DecryptSecret(master_key, crypted_seed, Hash(pubkey), seed) || seed.size() != slhdsa::SEED_SIZE ||
            SLHDSAKey::FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed.data(), slhdsa::SEED_SIZE}).GetPubKey() != pubkey) {
            keyFail = true;
            break;
        }
        keyPass = true;
        if (m_decryption_thoroughly_checked) break;
    }
    for (const auto& mi : m_map_crypted_keys) {
        if (keyFail) break;
        const CPubKey& pubkey = mi.second.first;
        const std::vector<unsigned char>& crypted_secret = mi.second.second;
        CKey key;
        if (!DecryptKey(master_key, crypted_secret, pubkey, key)) {
            keyFail = true;
            break;
        }
        keyPass = true;
        if (m_decryption_thoroughly_checked)
            break;
    }
    if (keyPass && keyFail) {
        LogInfo(HgLog::VAULT, "The vault is probably corrupted: Some keys decrypt but not all.\n");
        throw std::runtime_error("Error unlocking vault: some keys decrypt but not all. Your vault file may be corrupt.");
    }
    if (keyFail || !keyPass) {
        return false;
    }
    m_decryption_thoroughly_checked = true;
    return true;
}

bool DescriptorScriptPubKeyMan::Encrypt(const CKeyingMaterial& master_key, VaultBatch* batch)
{
    LOCK(cs_desc_man);
    if (!m_map_crypted_keys.empty() || !m_map_crypted_slh_keys.empty()) {
        return false;
    }

    // Build the encrypted keys in a local map and move them into the members
    // only once every key is encrypted and written. A failure part way leaves
    // m_map_crypted_keys empty and m_map_keys intact, so a retry can succeed;
    // the caller aborts its DB transaction, which undoes the writes already
    // made (S0191-A-05).
    CryptedKeyMap crypted_keys;
    for (const KeyMap::value_type& key_in : m_map_keys) {
        const CKey& key = key_in.second;
        CPubKey pubkey = key.GetPubKey();
        CKeyingMaterial secret{UCharCast(key.begin()), UCharCast(key.end())};
        std::vector<unsigned char> crypted_secret;
        if (!EncryptSecret(master_key, secret, pubkey.GetHash(), crypted_secret)) {
            return false;
        }
        crypted_keys[pubkey.GetID()] = make_pair(pubkey, crypted_secret);
        if (!batch->WriteCryptedDescriptorKey(GetID(), pubkey, crypted_secret)) return false;
    }
    CryptedSLHDSAKeyMap crypted_slh_keys;
    for (const auto& [pubkey, key] : m_map_slh_keys) {
        const auto seed{key.GetSeed()};
        const CKeyingMaterial secret{seed.begin(), seed.end()};
        std::vector<unsigned char> crypted_seed;
        if (!EncryptSecret(master_key, secret, Hash(pubkey), crypted_seed)) return false;
        if (!batch->WriteCryptedSLHDSADescriptorKey(GetID(), pubkey, crypted_seed)) return false;
        crypted_slh_keys.emplace(pubkey, std::move(crypted_seed));
    }
    m_map_crypted_keys = std::move(crypted_keys);
    m_map_keys.clear();
    m_map_crypted_slh_keys = std::move(crypted_slh_keys);
    m_map_slh_keys.clear();
    return true;
}

util::Result<CTxDestination> DescriptorScriptPubKeyMan::GetReservedDestination(const OutputType type, bool internal, int64_t& index)
{
    LOCK(cs_desc_man);
    auto op_dest = GetNewDestination(type);
    index = m_vault_descriptor.next_index - 1;
    return op_dest;
}

void DescriptorScriptPubKeyMan::ReturnDestination(int64_t index, bool internal, const CTxDestination& addr)
{
    LOCK(cs_desc_man);
    // Only return when the index was the most recent
    if (m_vault_descriptor.next_index - 1 == index) {
        m_vault_descriptor.next_index--;
    }
    if (!VaultBatch(m_storage.GetDatabase()).WriteDescriptor(GetID(), m_vault_descriptor)) {
        VaultLogPrintf("%s: failed to save returned destination index", __func__);
    }
    NotifyCanGetAddressesChanged();
}

std::map<CKeyID, CKey> DescriptorScriptPubKeyMan::GetKeys() const
{
    AssertLockHeld(cs_desc_man);
    if (m_storage.HasEncryptionKeys() && !m_storage.IsLocked()) {
        KeyMap keys;
        for (const auto& key_pair : m_map_crypted_keys) {
            const CPubKey& pubkey = key_pair.second.first;
            const std::vector<unsigned char>& crypted_secret = key_pair.second.second;
            CKey key;
            if (!m_storage.WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
                return DecryptKey(encryption_key, crypted_secret, pubkey, key);
            })) {
                // Leave the key out, so signing reports it missing, rather than hand back an
                // invalid key (the base did) or throw into a GUI caller.
                LogInfo(HgLog::VAULT, "GetKeys: could not decrypt key %s\n", pubkey.GetID().ToString());
                continue;
            }
            keys[pubkey.GetID()] = key;
        }
        return keys;
    }
    return m_map_keys;
}

DescriptorScriptPubKeyMan::SLHDSAKeyMap DescriptorScriptPubKeyMan::GetSLHDSAKeys() const
{
    AssertLockHeld(cs_desc_man);
    if (m_storage.HasEncryptionKeys() && !m_storage.IsLocked()) {
        SLHDSAKeyMap keys;
        for (const auto& [pubkey, crypted_seed] : m_map_crypted_slh_keys) {
            CKeyingMaterial seed;
            if (!m_storage.WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
                    return DecryptSecret(encryption_key, crypted_seed, Hash(pubkey), seed);
                }) || seed.size() != slhdsa::SEED_SIZE) {
                LogInfo(HgLog::VAULT, "GetSLHDSAKeys: could not decrypt the SLH-DSA key %s\n", pubkey.ToString());
                continue;
            }
            SLHDSAKey key{SLHDSAKey::FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed.data(), slhdsa::SEED_SIZE})};
            if (key.GetPubKey() != pubkey) {
                LogInfo(HgLog::VAULT, "GetSLHDSAKeys: the SLH-DSA key %s does not match its seed\n", pubkey.ToString());
                continue;
            }
            keys.emplace(pubkey, std::move(key));
        }
        return keys;
    }
    return m_map_slh_keys;
}

bool DescriptorScriptPubKeyMan::HasPrivKey(const CKeyID& keyid) const
{
    AssertLockHeld(cs_desc_man);
    return m_map_keys.contains(keyid) || m_map_crypted_keys.contains(keyid);
}

std::optional<CKey> DescriptorScriptPubKeyMan::GetKey(const CKeyID& keyid) const
{
    AssertLockHeld(cs_desc_man);
    if (m_storage.HasEncryptionKeys() && !m_storage.IsLocked()) {
        const auto& it = m_map_crypted_keys.find(keyid);
        if (it == m_map_crypted_keys.end()) {
            return std::nullopt;
        }
        const std::vector<unsigned char>& crypted_secret = it->second.second;
        CKey key;
        if (!Assume(m_storage.WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
                return DecryptKey(encryption_key, crypted_secret, it->second.first, key);
            }))) {
            return std::nullopt;
        }
        return key;
    }
    const auto& it = m_map_keys.find(keyid);
    if (it == m_map_keys.end()) {
        return std::nullopt;
    }
    return it->second;
}

int64_t DescriptorScriptPubKeyMan::KeypoolTarget() const
{
    AssertLockHeld(cs_desc_man);
    if (m_vault_descriptor.descriptor && m_vault_descriptor.descriptor->GetOutputType() == OutputType::SLHDSA) {
        if (!m_storage.IsPQActive()) return 0;
        return std::min(m_keypool_size, SLHDSA_KEYPOOL_SIZE);
    }
    return m_keypool_size;
}

bool DescriptorScriptPubKeyMan::TopUp(unsigned int size)
{
    VaultBatch batch(m_storage.GetDatabase());
    if (!batch.TxnBegin()) return false;
    bool res = TopUpWithDB(batch, size);
    if (!batch.TxnCommit()) throw std::runtime_error(strprintf("Error during descriptors keypool top up. Cannot commit changes for vault %s", m_storage.GetDisplayName()));
    return res;
}

bool DescriptorScriptPubKeyMan::TopUpWithDB(VaultBatch& batch, unsigned int size)
{
    LOCK(cs_desc_man);
    std::set<CScript> new_spks;
    unsigned int target_size;
    // F-724: before the post-quantum fork an slh() descriptor derives no key, even when a refill size
    // is asked for: nothing can be paid to it yet, and each key costs about 94 ms.
    const bool slhdsa_before_fork{m_vault_descriptor.descriptor && m_vault_descriptor.descriptor->GetOutputType() == OutputType::SLHDSA &&
                                  !m_storage.IsPQActive()};
    if (size > 0 && !slhdsa_before_fork) {
        target_size = size;
    } else {
        target_size = KeypoolTarget();
    }

    // Calculate the new range_end
    int32_t new_range_end = std::max(m_vault_descriptor.next_index + (int32_t)target_size, m_vault_descriptor.range_end);

    // If the descriptor is not ranged, we actually just want to fill the first cache item
    if (!m_vault_descriptor.descriptor->IsRange()) {
        new_range_end = 1;
        m_vault_descriptor.range_end = 1;
        m_vault_descriptor.range_start = 0;
    }

    FlatSigningProvider provider;
    provider.keys = GetKeys();

    uint256 id = GetID();
    for (int32_t i = m_max_cached_index + 1; i < new_range_end; ++i) {
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts_temp;
        DescriptorCache temp_cache;
        // Maybe we have a cached xpub and we can expand from the cache first
        if (!m_vault_descriptor.descriptor->ExpandFromCache(i, m_vault_descriptor.cache, scripts_temp, out_keys)) {
            if (!m_vault_descriptor.descriptor->Expand(i, provider, scripts_temp, out_keys, &temp_cache)) return false;
        }
        // Add all of the scriptPubKeys to the scriptPubKey set
        new_spks.insert(scripts_temp.begin(), scripts_temp.end());
        for (const CScript& script : scripts_temp) {
            m_map_script_pub_keys[script] = i;
        }
        for (const auto& pk_pair : out_keys.pubkeys) {
            const CPubKey& pubkey = pk_pair.second;
            if (m_map_pubkeys.count(pubkey) != 0) {
                // We don't need to give an error here.
                // It doesn't matter which of many valid indexes the pubkey has, we just need an index where we can derive it and it's private key
                continue;
            }
            m_map_pubkeys[pubkey] = i;
        }
        // Merge and write the cache
        DescriptorCache new_items = m_vault_descriptor.cache.MergeAndDiff(temp_cache);
        if (!batch.WriteDescriptorCacheItems(id, new_items)) {
            throw std::runtime_error(std::string(__func__) + ": writing cache items failed");
        }
        m_max_cached_index++;
    }
    m_vault_descriptor.range_end = new_range_end;
    if (!batch.WriteDescriptor(GetID(), m_vault_descriptor)) return false;

    // By this point, the cache size should be the size of the entire range
    assert(m_vault_descriptor.range_end - 1 == m_max_cached_index);

    m_storage.TopUpCallback(new_spks, this);
    NotifyCanGetAddressesChanged();
    return true;
}

std::vector<VaultDestination> DescriptorScriptPubKeyMan::MarkUnusedAddresses(VaultBatch& batch, const CScript& script)
{
    LOCK(cs_desc_man);
    std::vector<VaultDestination> result;
    if (IsMine(script)) {
        int32_t index = m_map_script_pub_keys[script];
        if (index >= m_vault_descriptor.next_index) {
            VaultLogPrintf("%s: Detected a used keypool item at index %d, mark all keypool items up to this item as used\n", __func__, index);
            auto out_keys = std::make_unique<FlatSigningProvider>();
            std::vector<CScript> scripts_temp;
            while (index >= m_vault_descriptor.next_index) {
                if (!m_vault_descriptor.descriptor->ExpandFromCache(m_vault_descriptor.next_index, m_vault_descriptor.cache, scripts_temp, *out_keys)) {
                    throw std::runtime_error(std::string(__func__) + ": Unable to expand descriptor from cache");
                }
                CTxDestination dest;
                ExtractDestination(scripts_temp[0], dest);
                result.push_back({dest, std::nullopt});
                m_vault_descriptor.next_index++;
            }
        }
        // F-721: top up only when it changes something: the next index moved (it must be
        // written) or the look-ahead window is short of the keypool size. A payment to an
        // address handed out earlier changes neither, and rewriting the unchanged descriptor
        // for each of hundreds of such outputs held block connection for over a minute. The
        // top-up still follows each output that moves the window, so a later output of the
        // same transaction that the move brings into the window is found.
        const bool window_short{m_vault_descriptor.descriptor->IsRange() &&
                                m_vault_descriptor.range_end < m_vault_descriptor.next_index + KeypoolTarget()};
        if ((!result.empty() || window_short) && !TopUpWithDB(batch)) {
            VaultLogPrintf("%s: Topping up keypool failed (locked vault)\n", __func__);
        }
    }

    return result;
}

void DescriptorScriptPubKeyMan::AddDescriptorKey(const CKey& key, const CPubKey& pubkey)
{
    LOCK(cs_desc_man);
    VaultBatch batch(m_storage.GetDatabase());
    if (!AddDescriptorKeyWithDB(batch, key, pubkey)) {
        throw std::runtime_error(std::string(__func__) + ": writing descriptor private key failed");
    }
}

bool DescriptorScriptPubKeyMan::AddDescriptorKeyWithDB(VaultBatch& batch, const CKey& key, const CPubKey& pubkey)
{
    AssertLockHeld(cs_desc_man);
    assert(!m_storage.IsVaultFlagSet(VAULT_FLAG_DISABLE_PRIVATE_KEYS));

    // Check if provided key already exists
    if (m_map_keys.find(pubkey.GetID()) != m_map_keys.end() ||
        m_map_crypted_keys.find(pubkey.GetID()) != m_map_crypted_keys.end()) {
        return true;
    }

    if (m_storage.HasEncryptionKeys()) {
        if (m_storage.IsLocked()) {
            return false;
        }

        std::vector<unsigned char> crypted_secret;
        CKeyingMaterial secret{UCharCast(key.begin()), UCharCast(key.end())};
        if (!m_storage.WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
                return EncryptSecret(encryption_key, secret, pubkey.GetHash(), crypted_secret);
            })) {
            return false;
        }

        m_map_crypted_keys[pubkey.GetID()] = make_pair(pubkey, crypted_secret);
        return batch.WriteCryptedDescriptorKey(GetID(), pubkey, crypted_secret);
    } else {
        m_map_keys[pubkey.GetID()] = key;
        return batch.WriteDescriptorKey(GetID(), pubkey, key.GetPrivKey());
    }
}

void DescriptorScriptPubKeyMan::AddSLHDSADescriptorKey(const SLHDSAKey& key)
{
    LOCK(cs_desc_man);
    VaultBatch batch(m_storage.GetDatabase());
    if (!AddSLHDSAKeyWithDB(batch, key)) {
        throw std::runtime_error(std::string(__func__) + ": writing SLH-DSA private key failed");
    }
}

bool DescriptorScriptPubKeyMan::AddSLHDSAKeyWithDB(VaultBatch& batch, const SLHDSAKey& key)
{
    AssertLockHeld(cs_desc_man);
    assert(!m_storage.IsVaultFlagSet(VAULT_FLAG_DISABLE_PRIVATE_KEYS));
    const uint256 pubkey{key.GetPubKey()};
    if (m_map_slh_keys.contains(pubkey) || m_map_crypted_slh_keys.contains(pubkey)) return true;

    const auto seed{key.GetSeed()};
    const CKeyingMaterial secret{seed.begin(), seed.end()};
    if (m_storage.HasEncryptionKeys()) {
        if (m_storage.IsLocked()) return false;
        std::vector<unsigned char> crypted_seed;
        if (!m_storage.WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
                return EncryptSecret(encryption_key, secret, Hash(pubkey), crypted_seed);
            })) {
            return false;
        }
        m_map_crypted_slh_keys[pubkey] = crypted_seed;
        return batch.WriteCryptedSLHDSADescriptorKey(GetID(), pubkey, crypted_seed);
    }
    m_map_slh_keys[pubkey] = key;
    return batch.WriteSLHDSADescriptorKey(GetID(), pubkey, secret);
}

bool DescriptorScriptPubKeyMan::SetupDescriptorGeneration(VaultBatch& batch, const CExtKey& master_key, OutputType addr_type, bool internal)
{
    LOCK(cs_desc_man);
    assert(m_storage.IsVaultFlagSet(VAULT_FLAG_DESCRIPTORS));

    // Ignore when there is already a descriptor
    if (m_vault_descriptor.descriptor) {
        return false;
    }

    m_vault_descriptor = GenerateVaultDescriptor(master_key.Neuter(), addr_type, internal);

    // Store the master private key, and descriptor
    if (!AddDescriptorKeyWithDB(batch, master_key.key, master_key.key.GetPubKey())) {
        throw std::runtime_error(std::string(__func__) + ": writing descriptor master private key failed");
    }
    if (!batch.WriteDescriptor(GetID(), m_vault_descriptor)) {
        throw std::runtime_error(std::string(__func__) + ": writing descriptor failed");
    }

    // TopUp
    if (!TopUpWithDB(batch)) return false;

    m_storage.UnsetBlankVaultFlag(batch);
    return true;
}

bool DescriptorScriptPubKeyMan::IsHDEnabled() const
{
    LOCK(cs_desc_man);
    return m_vault_descriptor.descriptor->IsRange();
}

bool DescriptorScriptPubKeyMan::CanGetAddresses(bool internal) const
{
    // We can only give out addresses from descriptors that are single type (not combo), ranged,
    // and either have cached keys or can generate more keys (ignoring encryption)
    LOCK(cs_desc_man);
    return m_vault_descriptor.descriptor->IsSingleType() &&
           m_vault_descriptor.descriptor->IsRange() &&
           (HavePrivateKeys() || m_vault_descriptor.next_index < m_vault_descriptor.range_end);
}

bool DescriptorScriptPubKeyMan::HavePrivateKeys() const
{
    LOCK(cs_desc_man);
    return m_map_keys.size() > 0 || m_map_crypted_keys.size() > 0 || m_map_slh_keys.size() > 0 || m_map_crypted_slh_keys.size() > 0;
}


unsigned int DescriptorScriptPubKeyMan::GetKeyPoolSize() const
{
    LOCK(cs_desc_man);
    return m_vault_descriptor.range_end - m_vault_descriptor.next_index;
}

int64_t DescriptorScriptPubKeyMan::GetTimeFirstKey() const
{
    LOCK(cs_desc_man);
    return m_vault_descriptor.creation_time;
}

std::unique_ptr<FlatSigningProvider> DescriptorScriptPubKeyMan::GetSigningProvider(const CScript& script, bool include_private) const
{
    LOCK(cs_desc_man);

    // Find the index of the script
    auto it = m_map_script_pub_keys.find(script);
    if (it == m_map_script_pub_keys.end()) {
        return nullptr;
    }
    int32_t index = it->second;

    return GetSigningProvider(index, include_private);
}

std::unique_ptr<FlatSigningProvider> DescriptorScriptPubKeyMan::GetSigningProvider(const CPubKey& pubkey) const
{
    LOCK(cs_desc_man);

    // Find index of the pubkey
    auto it = m_map_pubkeys.find(pubkey);
    if (it == m_map_pubkeys.end()) {
        return nullptr;
    }
    int32_t index = it->second;

    // Always try to get the signing provider with private keys. This function should only be called during signing anyways
    std::unique_ptr<FlatSigningProvider> out = GetSigningProvider(index, true);
    if (!out || !out->HaveKey(pubkey.GetID())) {
        return nullptr;
    }
    return out;
}

std::unique_ptr<FlatSigningProvider> DescriptorScriptPubKeyMan::GetPrivateSigningProvider(const CScript& script) const
{
    return GetSigningProvider(script, true);
}

std::unique_ptr<FlatSigningProvider> DescriptorScriptPubKeyMan::GetSigningProvider(int32_t index, bool include_private) const
{
    AssertLockHeld(cs_desc_man);

    std::unique_ptr<FlatSigningProvider> out_keys = std::make_unique<FlatSigningProvider>();

    // Fetch SigningProvider from cache to avoid re-deriving
    auto it = m_map_signing_providers.find(index);
    if (it != m_map_signing_providers.end()) {
        out_keys->Merge(FlatSigningProvider{it->second});
    } else {
        // Get the scripts, keys, and key origins for this script
        std::vector<CScript> scripts_temp;
        if (!m_vault_descriptor.descriptor->ExpandFromCache(index, m_vault_descriptor.cache, scripts_temp, *out_keys)) return nullptr;

        // Cache SigningProvider so we don't need to re-derive if we need this SigningProvider again
        m_map_signing_providers[index] = *out_keys;
    }

    if (HavePrivateKeys() && include_private) {
        FlatSigningProvider master_provider;
        master_provider.keys = GetKeys();
        master_provider.slh_keys = GetSLHDSAKeys();
        m_vault_descriptor.descriptor->ExpandPrivate(index, master_provider, *out_keys);
    }

    return out_keys;
}

std::unique_ptr<SigningProvider> DescriptorScriptPubKeyMan::GetSolvingProvider(const CScript& script) const
{
    return GetSigningProvider(script, false);
}

bool DescriptorScriptPubKeyMan::CanProvide(const CScript& script, SignatureData& sigdata)
{
    return IsMine(script);
}

bool DescriptorScriptPubKeyMan::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const
{
    std::unique_ptr<FlatSigningProvider> keys = std::make_unique<FlatSigningProvider>();
    for (const auto& coin_pair : coins) {
        std::unique_ptr<FlatSigningProvider> coin_keys = GetSigningProvider(coin_pair.second.out.scriptPubKey, true);
        if (!coin_keys) {
            continue;
        }
        keys->Merge(std::move(*coin_keys));
    }

    return ::SignTransaction(tx, keys.get(), coins, sighash, input_errors);
}

SigningResult DescriptorScriptPubKeyMan::SignMessage(const std::string& message, const PKHash& pkhash, std::string& str_sig) const
{
    std::unique_ptr<FlatSigningProvider> keys = GetSigningProvider(GetScriptForDestination(pkhash), true);
    if (!keys) {
        return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
    }

    CKey key;
    if (!keys->GetKey(ToKeyID(pkhash), key)) {
        return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
    }

    if (!MessageSign(key, message, str_sig)) {
        return SigningResult::SIGNING_FAILED;
    }
    return SigningResult::OK;
}

std::optional<PSQTError> DescriptorScriptPubKeyMan::FillPSQT(PartiallySignedQuicksilverTransaction& psqtx, const PrecomputedTransactionData& txdata, int sighash_type, bool sign, bool bip32derivs, int* n_signed, bool finalize) const
{
    if (n_signed) {
        *n_signed = 0;
    }
    for (unsigned int i = 0; i < psqtx.tx->vin.size(); ++i) {
        const CTxIn& txin = psqtx.tx->vin[i];
        PSQTInput& input = psqtx.inputs.at(i);

        if (PSQTInputSigned(input)) {
            continue;
        }

        // Get the Sighash type
        if (sign && input.sighash_type != std::nullopt && *input.sighash_type != sighash_type) {
            return PSQTError::SIGHASH_MISMATCH;
        }

        // Get the scriptPubKey to know which SigningProvider to use
        CScript script;
        if (!input.witness_utxo.IsNull()) {
            script = input.witness_utxo.scriptPubKey;
        } else if (input.non_witness_utxo) {
            if (txin.prevout.n >= input.non_witness_utxo->vout.size()) {
                return PSQTError::MISSING_INPUTS;
            }
            script = input.non_witness_utxo->vout[txin.prevout.n].scriptPubKey;
        } else {
            // There's no UTXO so we can just skip this now
            continue;
        }

        std::unique_ptr<FlatSigningProvider> keys = std::make_unique<FlatSigningProvider>();
        std::unique_ptr<FlatSigningProvider> script_keys = GetSigningProvider(script, /*include_private=*/sign);
        if (script_keys) {
            keys->Merge(std::move(*script_keys));
        } else {
            // Maybe there are pubkeys listed that we can sign for
            std::vector<CPubKey> pubkeys;
            pubkeys.reserve(input.hd_keypaths.size() + 2);

            // ECDSA Pubkeys
            for (const auto& [pk, _] : input.hd_keypaths) {
                pubkeys.push_back(pk);
            }

            // Taproot output pubkey
            std::vector<std::vector<unsigned char>> sols;
            if (Solver(script, sols) == TxoutType::WITNESS_V1_TAPROOT) {
                sols[0].insert(sols[0].begin(), 0x02);
                pubkeys.emplace_back(sols[0]);
                sols[0][0] = 0x03;
                pubkeys.emplace_back(sols[0]);
            }

            // Taproot pubkeys
            for (const auto& pk_pair : input.m_tap_bip32_paths) {
                const XOnlyPubKey& pubkey = pk_pair.first;
                for (unsigned char prefix : {0x02, 0x03}) {
                    unsigned char b[33] = {prefix};
                    std::copy(pubkey.begin(), pubkey.end(), b + 1);
                    CPubKey fullpubkey;
                    fullpubkey.Set(b, b + 33);
                    pubkeys.push_back(fullpubkey);
                }
            }

            for (const auto& pubkey : pubkeys) {
                std::unique_ptr<FlatSigningProvider> pk_keys = GetSigningProvider(pubkey);
                if (pk_keys) {
                    keys->Merge(std::move(*pk_keys));
                }
            }
        }

        SignPSQTInput(HidingSigningProvider(keys.get(), /*hide_secret=*/!sign, /*hide_origin=*/!bip32derivs), psqtx, i, &txdata, sighash_type, nullptr, finalize);

        bool signed_one = PSQTInputSigned(input);
        if (n_signed && (signed_one || !sign)) {
            // If sign is false, we assume that we _could_ sign if we get here. This
            // will never have false negatives; it is hard to tell under what i
            // circumstances it could have false positives.
            (*n_signed)++;
        }
    }

    // Fill in the bip32 keypaths and redeemscripts for the outputs so that hardware vaults can identify change
    for (unsigned int i = 0; i < psqtx.tx->vout.size(); ++i) {
        std::unique_ptr<SigningProvider> keys = GetSolvingProvider(psqtx.tx->vout.at(i).scriptPubKey);
        if (!keys) {
            continue;
        }
        UpdatePSQTOutput(HidingSigningProvider(keys.get(), /*hide_secret=*/true, /*hide_origin=*/!bip32derivs), psqtx, i);
    }

    return {};
}

std::unique_ptr<CKeyMetadata> DescriptorScriptPubKeyMan::GetMetadata(const CTxDestination& dest) const
{
    std::unique_ptr<SigningProvider> provider = GetSigningProvider(GetScriptForDestination(dest));
    if (provider) {
        KeyOriginInfo orig;
        const auto* slh_dest{std::get_if<WitnessV2SLHDSA>(&dest)};
        CKeyID key_id = GetKeyForDestination(*provider, dest);
        if (slh_dest ? provider->GetSLHDSAKeyOrigin(slh_dest->GetPubKey(), orig) : provider->GetKeyOrigin(key_id, orig)) {
            LOCK(cs_desc_man);
            std::unique_ptr<CKeyMetadata> meta = std::make_unique<CKeyMetadata>();
            meta->key_origin = orig;
            meta->has_key_origin = true;
            meta->nCreateTime = m_vault_descriptor.creation_time;
            return meta;
        }
    }
    return nullptr;
}

uint256 DescriptorScriptPubKeyMan::GetID() const
{
    LOCK(cs_desc_man);
    return m_vault_descriptor.id;
}

void DescriptorScriptPubKeyMan::SetCache(const DescriptorCache& cache)
{
    LOCK(cs_desc_man);
    std::set<CScript> new_spks;
    m_vault_descriptor.cache = cache;
    for (int32_t i = m_vault_descriptor.range_start; i < m_vault_descriptor.range_end; ++i) {
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts_temp;
        if (!m_vault_descriptor.descriptor->ExpandFromCache(i, m_vault_descriptor.cache, scripts_temp, out_keys)) {
            throw std::runtime_error("Error: Unable to expand vault descriptor from cache");
        }
        // Add all of the scriptPubKeys to the scriptPubKey set
        new_spks.insert(scripts_temp.begin(), scripts_temp.end());
        for (const CScript& script : scripts_temp) {
            if (m_map_script_pub_keys.count(script) != 0) {
                throw std::runtime_error(strprintf("Error: Already loaded script at index %d as being at index %d", i, m_map_script_pub_keys[script]));
            }
            m_map_script_pub_keys[script] = i;
        }
        for (const auto& pk_pair : out_keys.pubkeys) {
            const CPubKey& pubkey = pk_pair.second;
            if (m_map_pubkeys.count(pubkey) != 0) {
                // We don't need to give an error here.
                // It doesn't matter which of many valid indexes the pubkey has, we just need an index where we can derive it and it's private key
                continue;
            }
            m_map_pubkeys[pubkey] = i;
        }
        m_max_cached_index++;
    }
    // Make sure the vault knows about our new spks
    m_storage.TopUpCallback(new_spks, this);
}

bool DescriptorScriptPubKeyMan::AddKey(const CKeyID& key_id, const CKey& key)
{
    LOCK(cs_desc_man);
    m_map_keys[key_id] = key;
    return true;
}

bool DescriptorScriptPubKeyMan::AddSLHDSAKey(const SLHDSAKey& key)
{
    LOCK(cs_desc_man);
    m_map_slh_keys[key.GetPubKey()] = key;
    return true;
}

bool DescriptorScriptPubKeyMan::AddCryptedSLHDSAKey(const uint256& pubkey, const std::vector<unsigned char>& crypted_seed)
{
    LOCK(cs_desc_man);
    if (!m_map_slh_keys.empty()) return false;
    m_map_crypted_slh_keys[pubkey] = crypted_seed;
    return true;
}

bool DescriptorScriptPubKeyMan::AddCryptedKey(const CKeyID& key_id, const CPubKey& pubkey, const std::vector<unsigned char>& crypted_key)
{
    LOCK(cs_desc_man);
    if (!m_map_keys.empty()) {
        return false;
    }

    m_map_crypted_keys[key_id] = make_pair(pubkey, crypted_key);
    return true;
}

bool DescriptorScriptPubKeyMan::HasVaultDescriptor(const VaultDescriptor& desc) const
{
    LOCK(cs_desc_man);
    return !m_vault_descriptor.id.IsNull() && !desc.id.IsNull() && m_vault_descriptor.id == desc.id;
}

void DescriptorScriptPubKeyMan::WriteDescriptor()
{
    LOCK(cs_desc_man);
    VaultBatch batch(m_storage.GetDatabase());
    if (!batch.WriteDescriptor(GetID(), m_vault_descriptor)) {
        throw std::runtime_error(std::string(__func__) + ": writing descriptor failed");
    }
}

VaultDescriptor DescriptorScriptPubKeyMan::GetVaultDescriptor() const
{
    AssertLockHeld(cs_desc_man);
    return m_vault_descriptor;
}

std::unordered_set<CScript, SaltedSipHasher> DescriptorScriptPubKeyMan::GetScriptPubKeys() const
{
    return GetScriptPubKeys(0);
}

std::unordered_set<CScript, SaltedSipHasher> DescriptorScriptPubKeyMan::GetScriptPubKeys(int32_t minimum_index) const
{
    LOCK(cs_desc_man);
    std::unordered_set<CScript, SaltedSipHasher> script_pub_keys;
    script_pub_keys.reserve(m_map_script_pub_keys.size());

    for (auto const& [script_pub_key, index] : m_map_script_pub_keys) {
        if (index >= minimum_index) script_pub_keys.insert(script_pub_key);
    }
    return script_pub_keys;
}

int32_t DescriptorScriptPubKeyMan::GetEndRange() const
{
    LOCK(cs_desc_man);
    return m_max_cached_index + 1;
}

bool DescriptorScriptPubKeyMan::GetDescriptorString(std::string& out, const bool priv) const
{
    LOCK(cs_desc_man);

    FlatSigningProvider provider;
    provider.keys = GetKeys();
    provider.slh_keys = GetSLHDSAKeys();

    if (priv) {
        // For the private version, always return the master key to avoid
        // exposing child private keys. The risk implications of exposing child
        // private keys together with the parent xpub may be non-obvious for users.
        return m_vault_descriptor.descriptor->ToPrivateString(provider, out);
    }

    return m_vault_descriptor.descriptor->ToNormalizedString(provider, out, &m_vault_descriptor.cache);
}

void DescriptorScriptPubKeyMan::UpdateVaultDescriptor(VaultDescriptor& descriptor)
{
    LOCK(cs_desc_man);
    std::string error;
    if (!CanUpdateToVaultDescriptor(descriptor, error)) {
        throw std::runtime_error(std::string(__func__) + ": " + error);
    }

    m_map_pubkeys.clear();
    m_map_script_pub_keys.clear();
    m_max_cached_index = -1;
    m_vault_descriptor = descriptor;

    NotifyFirstKeyTimeChanged(this, m_vault_descriptor.creation_time);
}

bool DescriptorScriptPubKeyMan::CanUpdateToVaultDescriptor(const VaultDescriptor& descriptor, std::string& error)
{
    LOCK(cs_desc_man);
    if (!HasVaultDescriptor(descriptor)) {
        error = "can only update matching descriptor";
        return false;
    }

    if (descriptor.range_start > m_vault_descriptor.range_start ||
        descriptor.range_end < m_vault_descriptor.range_end) {
        // Use inclusive range for error
        error = strprintf("new range must include current range = [%d,%d]",
                          m_vault_descriptor.range_start,
                          m_vault_descriptor.range_end - 1);
        return false;
    }

    return true;
}
} // namespace vault
