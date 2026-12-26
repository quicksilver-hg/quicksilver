// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_PSQT_H
#define QUICKSILVER_PSQT_H

#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/keyorigin.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <span.h>
#include <streams.h>

#include <optional>

// Magic bytes
static constexpr uint8_t PSQT_MAGIC_BYTES[5] = {'p', 's', 'q', 't', 0xff};

// Global types
static constexpr uint8_t PSQT_GLOBAL_UNSIGNED_TX = 0x00;
static constexpr uint8_t PSQT_GLOBAL_QPUB = 0x01;
static constexpr uint8_t PSQT_GLOBAL_VERSION = 0xFB;
static constexpr uint8_t PSQT_GLOBAL_PROPRIETARY = 0xFC;

// Input types
static constexpr uint8_t PSQT_IN_NON_WITNESS_UTXO = 0x00;
static constexpr uint8_t PSQT_IN_WITNESS_UTXO = 0x01;
static constexpr uint8_t PSQT_IN_SIGHASH = 0x03;
static constexpr uint8_t PSQT_IN_SCRIPTSIG = 0x07;
static constexpr uint8_t PSQT_IN_SCRIPTWITNESS = 0x08;
//! F-724: the witness v2 (SLH-DSA) signature, with its hash-type byte if any. Quicksilver's own field:
//! the signer that holds the key writes it, and the finalizer moves it into the witness.
static constexpr uint8_t PSQT_IN_SLHDSA_SIG = 0x30;
static constexpr uint8_t PSQT_IN_PROPRIETARY = 0xFC;

// Output types
static constexpr uint8_t PSQT_OUT_PROPRIETARY = 0xFC;

// The separator is 0x00. Reading this in means that the unserializer can interpret it
// as a 0 length key which indicates that this is the separator. The separator has no value.
static constexpr uint8_t PSQT_SEPARATOR = 0x00;

// BIP 174 does not specify a maximum file size, but we set a limit anyway
// to prevent reading a stream indefinitely and running out of memory.
const std::streamsize MAX_FILE_SIZE_PSQT = 100000000; // 100 MB

// PSQT version number
static constexpr uint32_t PSQT_HIGHEST_VERSION = 0;

/** A structure for PSQT proprietary types */
struct PSQTProprietary
{
    uint64_t subtype;
    std::vector<unsigned char> identifier;
    std::vector<unsigned char> key;
    std::vector<unsigned char> value;

    bool operator<(const PSQTProprietary &b) const {
        return key < b.key;
    }
    bool operator==(const PSQTProprietary &b) const {
        return key == b.key;
    }
};

// Takes a stream and multiple arguments and serializes them as if first serialized into a vector and then into the stream
// The resulting output into the stream has the total serialized length of all of the objects followed by all objects concatenated with each other.
template<typename Stream, typename... X>
void SerializeToVector(Stream& s, const X&... args)
{
    SizeComputer sizecomp;
    SerializeMany(sizecomp, args...);
    WriteCompactSize(s, sizecomp.size());
    SerializeMany(s, args...);
}

// Takes a stream and multiple arguments and unserializes them first as a vector then each object individually in the order provided in the arguments
template<typename Stream, typename... X>
void UnserializeFromVector(Stream& s, X&&... args)
{
    size_t expected_size = ReadCompactSize(s);
    size_t remaining_before = s.size();
    UnserializeMany(s, args...);
    size_t remaining_after = s.size();
    if (remaining_after + expected_size != remaining_before) {
        throw std::ios_base::failure("Size of value was not the stated size");
    }
}

// Deserialize bytes of given length from the stream as a KeyOriginInfo
template<typename Stream>
KeyOriginInfo DeserializeKeyOrigin(Stream& s, uint64_t length)
{
    // Read in key path
    if (length % 4 || length == 0) {
        throw std::ios_base::failure("Invalid length for HD key path");
    }

    KeyOriginInfo hd_keypath;
    s >> hd_keypath.fingerprint;
    for (unsigned int i = 4; i < length; i += sizeof(uint32_t)) {
        uint32_t index;
        s >> index;
        hd_keypath.path.push_back(index);
    }
    return hd_keypath;
}

// Deserialize a length prefixed KeyOriginInfo from a stream
template<typename Stream>
void DeserializeHDKeypath(Stream& s, KeyOriginInfo& hd_keypath)
{
    hd_keypath = DeserializeKeyOrigin(s, ReadCompactSize(s));
}

// Serialize a KeyOriginInfo to a stream
template<typename Stream>
void SerializeKeyOrigin(Stream& s, KeyOriginInfo hd_keypath)
{
    s << hd_keypath.fingerprint;
    for (const auto& path : hd_keypath.path) {
        s << path;
    }
}

// Serialize a length prefixed KeyOriginInfo to a stream
template<typename Stream>
void SerializeHDKeypath(Stream& s, KeyOriginInfo hd_keypath)
{
    WriteCompactSize(s, (hd_keypath.path.size() + 1) * sizeof(uint32_t));
    SerializeKeyOrigin(s, hd_keypath);
}

/** A structure for PSQTs which contain per-input information */
struct PSQTInput
{
    CTransactionRef non_witness_utxo;
    CTxOut witness_utxo;
    CScript final_script_sig;
    CScriptWitness final_script_witness;

    //! Witness v2 (SLH-DSA) signature (F-724)
    std::vector<unsigned char> m_slhdsa_sig;

    std::map<std::vector<unsigned char>, std::vector<unsigned char>> unknown;
    std::set<PSQTProprietary> m_proprietary;
    std::optional<int> sighash_type;

    bool IsNull() const;
    void FillSignatureData(SignatureData& sigdata) const;
    void FromSignatureData(const SignatureData& sigdata);
    void Merge(const PSQTInput& input);
    PSQTInput() = default;

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        // Write the utxo
        if (non_witness_utxo) {
            SerializeToVector(s, CompactSizeWriter(PSQT_IN_NON_WITNESS_UTXO));
            SerializeToVector(s, TX_NO_WITNESS(non_witness_utxo));
        }
        if (!witness_utxo.IsNull()) {
            SerializeToVector(s, CompactSizeWriter(PSQT_IN_WITNESS_UTXO));
            SerializeToVector(s, witness_utxo);
        }

        if (final_script_sig.empty() && final_script_witness.IsNull()) {
            // Write the sighash type
            if (sighash_type != std::nullopt) {
                SerializeToVector(s, CompactSizeWriter(PSQT_IN_SIGHASH));
                SerializeToVector(s, *sighash_type);
            }

            // Write the witness v2 (SLH-DSA) signature
            if (!m_slhdsa_sig.empty()) {
                SerializeToVector(s, PSQT_IN_SLHDSA_SIG);
                s << m_slhdsa_sig;
            }
        }

        // Write script sig
        if (!final_script_sig.empty()) {
            SerializeToVector(s, CompactSizeWriter(PSQT_IN_SCRIPTSIG));
            s << final_script_sig;
        }
        // write script witness
        if (!final_script_witness.IsNull()) {
            SerializeToVector(s, CompactSizeWriter(PSQT_IN_SCRIPTWITNESS));
            SerializeToVector(s, final_script_witness.stack);
        }

        // Write proprietary things
        for (const auto& entry : m_proprietary) {
            s << entry.key;
            s << entry.value;
        }

        // Write unknown things
        for (auto& entry : unknown) {
            s << entry.first;
            s << entry.second;
        }

        s << PSQT_SEPARATOR;
    }


    template <typename Stream>
    inline void Unserialize(Stream& s) {
        // Used for duplicate key detection
        std::set<std::vector<unsigned char>> key_lookup;

        // Read loop
        bool found_sep = false;
        while(!s.empty()) {
            // Read
            std::vector<unsigned char> key;
            s >> key;

            // the key is empty if that was actually a separator byte
            // This is a special case for key lengths 0 as those are not allowed (except for separator)
            if (key.empty()) {
                found_sep = true;
                break;
            }

            // Type is compact size uint at beginning of key
            SpanReader skey{key};
            uint64_t type = ReadCompactSize(skey);

            // Do stuff based on type
            switch(type) {
                case PSQT_IN_NON_WITNESS_UTXO:
                {
                    if (!key_lookup.emplace(key).second) {
                        throw std::ios_base::failure("Duplicate Key, input non-witness utxo already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Non-witness utxo key is more than one byte type");
                    }
                    // Set the stream to unserialize with witness since this is always a valid network transaction
                    UnserializeFromVector(s, TX_WITH_WITNESS(non_witness_utxo));
                    break;
                }
                case PSQT_IN_WITNESS_UTXO:
                    if (!key_lookup.emplace(key).second) {
                        throw std::ios_base::failure("Duplicate Key, input witness utxo already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Witness utxo key is more than one byte type");
                    }
                    UnserializeFromVector(s, witness_utxo);
                    break;
                case PSQT_IN_SIGHASH:
                    if (!key_lookup.emplace(key).second) {
                        throw std::ios_base::failure("Duplicate Key, input sighash type already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Sighash type key is more than one byte type");
                    }
                    int sighash;
                    UnserializeFromVector(s, sighash);
                    sighash_type = sighash;
                    break;
                case PSQT_IN_SCRIPTSIG:
                {
                    if (!key_lookup.emplace(key).second) {
                        throw std::ios_base::failure("Duplicate Key, input final scriptSig already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Final scriptSig key is more than one byte type");
                    }
                    s >> final_script_sig;
                    break;
                }
                case PSQT_IN_SCRIPTWITNESS:
                {
                    if (!key_lookup.emplace(key).second) {
                        throw std::ios_base::failure("Duplicate Key, input final scriptWitness already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Final scriptWitness key is more than one byte type");
                    }
                    UnserializeFromVector(s, final_script_witness.stack);
                    break;
                }
                case PSQT_IN_SLHDSA_SIG:
                {
                    if (!key_lookup.emplace(key).second) {
                        throw std::ios_base::failure("Duplicate Key, input SLH-DSA signature already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Input SLH-DSA signature key is more than one byte type");
                    }
                    s >> m_slhdsa_sig;
                    if (m_slhdsa_sig.size() != SLHDSA_SIGNATURE_SIZE && m_slhdsa_sig.size() != SLHDSA_SIGNATURE_SIZE + 1) {
                        throw std::ios_base::failure("Input SLH-DSA signature is neither 7856 nor 7857 bytes");
                    }
                    break;
                }
                case PSQT_IN_PROPRIETARY:
                {
                    PSQTProprietary this_prop;
                    skey >> this_prop.identifier;
                    this_prop.subtype = ReadCompactSize(skey);
                    this_prop.key = key;

                    if (m_proprietary.count(this_prop) > 0) {
                        throw std::ios_base::failure("Duplicate Key, proprietary key already found");
                    }
                    s >> this_prop.value;
                    m_proprietary.insert(this_prop);
                    break;
                }
                // Unknown stuff
                default:
                    if (unknown.count(key) > 0) {
                        throw std::ios_base::failure("Duplicate Key, key for unknown value already provided");
                    }
                    // Read in the value
                    std::vector<unsigned char> val_bytes;
                    s >> val_bytes;
                    unknown.emplace(std::move(key), std::move(val_bytes));
                    break;
            }
        }

        if (!found_sep) {
            throw std::ios_base::failure("Separator is missing at the end of an input map");
        }
    }

    template <typename Stream>
    PSQTInput(deserialize_type, Stream& s) {
        Unserialize(s);
    }
};

/** A structure for PSQTs which contains per output information */
struct PSQTOutput
{
    std::map<std::vector<unsigned char>, std::vector<unsigned char>> unknown;
    std::set<PSQTProprietary> m_proprietary;

    bool IsNull() const;
    void Merge(const PSQTOutput& output);
    PSQTOutput() = default;

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        // Write proprietary things
        for (const auto& entry : m_proprietary) {
            s << entry.key;
            s << entry.value;
        }

        // Write unknown things
        for (auto& entry : unknown) {
            s << entry.first;
            s << entry.second;
        }

        s << PSQT_SEPARATOR;
    }


    template <typename Stream>
    inline void Unserialize(Stream& s) {
        // Read loop
        bool found_sep = false;
        while(!s.empty()) {
            // Read
            std::vector<unsigned char> key;
            s >> key;

            // the key is empty if that was actually a separator byte
            // This is a special case for key lengths 0 as those are not allowed (except for separator)
            if (key.empty()) {
                found_sep = true;
                break;
            }

            // Type is compact size uint at beginning of key
            SpanReader skey{key};
            uint64_t type = ReadCompactSize(skey);

            // Do stuff based on type
            switch(type) {
                case PSQT_OUT_PROPRIETARY:
                {
                    PSQTProprietary this_prop;
                    skey >> this_prop.identifier;
                    this_prop.subtype = ReadCompactSize(skey);
                    this_prop.key = key;

                    if (m_proprietary.count(this_prop) > 0) {
                        throw std::ios_base::failure("Duplicate Key, proprietary key already found");
                    }
                    s >> this_prop.value;
                    m_proprietary.insert(this_prop);
                    break;
                }
                // Unknown stuff
                default: {
                    if (unknown.count(key) > 0) {
                        throw std::ios_base::failure("Duplicate Key, key for unknown value already provided");
                    }
                    // Read in the value
                    std::vector<unsigned char> val_bytes;
                    s >> val_bytes;
                    unknown.emplace(std::move(key), std::move(val_bytes));
                    break;
                }
            }
        }

        if (!found_sep) {
            throw std::ios_base::failure("Separator is missing at the end of an output map");
        }
    }

    template <typename Stream>
    PSQTOutput(deserialize_type, Stream& s) {
        Unserialize(s);
    }
};

/** A version of CTransaction with the PSQT format*/
struct PartiallySignedQuicksilverTransaction
{
    std::optional<CMutableTransaction> tx;
    // We use a vector of CExtPubKey in the event that there happens to be the same KeyOriginInfos for different CExtPubKeys
    // Note that this map swaps the key and values from the serialization
    std::map<KeyOriginInfo, std::set<CExtPubKey>> m_qpubs;
    std::vector<PSQTInput> inputs;
    std::vector<PSQTOutput> outputs;
    std::map<std::vector<unsigned char>, std::vector<unsigned char>> unknown;
    std::optional<uint32_t> m_version;
    std::set<PSQTProprietary> m_proprietary;

    bool IsNull() const;
    uint32_t GetVersion() const;

    /** Merge psqt into this. The two psqts must have the same underlying CTransaction (i.e. the
      * same actual Quicksilver transaction.) Returns true if the merge succeeded, false otherwise. */
    [[nodiscard]] bool Merge(const PartiallySignedQuicksilverTransaction& psqt);
    bool AddInput(const CTxIn& txin, PSQTInput& psqtin);
    bool AddOutput(const CTxOut& txout, const PSQTOutput& psqtout);
    PartiallySignedQuicksilverTransaction() = default;
    explicit PartiallySignedQuicksilverTransaction(const CMutableTransaction& tx);
    /**
     * Finds the UTXO for a given input index
     *
     * @param[out] utxo The UTXO of the input if found
     * @param[in] input_index Index of the input to retrieve the UTXO of
     * @return Whether the UTXO for the specified input was found
     */
    bool GetInputUTXO(CTxOut& utxo, int input_index) const;

    template <typename Stream>
    inline void Serialize(Stream& s) const {

        // magic bytes
        s << PSQT_MAGIC_BYTES;

        // unsigned tx flag
        SerializeToVector(s, CompactSizeWriter(PSQT_GLOBAL_UNSIGNED_TX));

        // Write serialized tx to a stream
        SerializeToVector(s, TX_NO_WITNESS(*tx));

        // Write qpubs
        for (const auto& qpub_pair : m_qpubs) {
            for (const auto& qpub : qpub_pair.second) {
                unsigned char ser_qpub[BIP32_EXTKEY_WITH_VERSION_SIZE];
                qpub.EncodeWithVersion(ser_qpub);
                // Note that the serialization swaps the key and value
                // The qpub is the key (for uniqueness) while the path is the value
                SerializeToVector(s, PSQT_GLOBAL_QPUB, ser_qpub);
                SerializeHDKeypath(s, qpub_pair.first);
            }
        }

        // PSQT version
        if (GetVersion() > 0) {
            SerializeToVector(s, CompactSizeWriter(PSQT_GLOBAL_VERSION));
            SerializeToVector(s, *m_version);
        }

        // Write proprietary things
        for (const auto& entry : m_proprietary) {
            s << entry.key;
            s << entry.value;
        }

        // Write the unknown things
        for (auto& entry : unknown) {
            s << entry.first;
            s << entry.second;
        }

        // Separator
        s << PSQT_SEPARATOR;

        // Write inputs
        for (const PSQTInput& input : inputs) {
            s << input;
        }
        // Write outputs
        for (const PSQTOutput& output : outputs) {
            s << output;
        }
    }


    template <typename Stream>
    inline void Unserialize(Stream& s) {
        // Read the magic bytes
        uint8_t magic[5];
        s >> magic;
        if (!std::equal(magic, magic + 5, PSQT_MAGIC_BYTES)) {
            throw std::ios_base::failure("Invalid PSQT magic bytes");
        }

        // Used for duplicate key detection
        std::set<std::vector<unsigned char>> key_lookup;

        // Track the global qpubs we have already seen. Just for sanity checking
        std::set<CExtPubKey> global_qpubs;

        // Read global data
        bool found_sep = false;
        while(!s.empty()) {
            // Read
            std::vector<unsigned char> key;
            s >> key;

            // the key is empty if that was actually a separator byte
            // This is a special case for key lengths 0 as those are not allowed (except for separator)
            if (key.empty()) {
                found_sep = true;
                break;
            }

            // Type is compact size uint at beginning of key
            SpanReader skey{key};
            uint64_t type = ReadCompactSize(skey);

            // Do stuff based on type
            switch(type) {
                case PSQT_GLOBAL_UNSIGNED_TX:
                {
                    if (!key_lookup.emplace(key).second) {
                        throw std::ios_base::failure("Duplicate Key, unsigned tx already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Global unsigned tx key is more than one byte type");
                    }
                    CMutableTransaction mtx;
                    // Set the stream to serialize with non-witness since this should always be non-witness
                    UnserializeFromVector(s, TX_NO_WITNESS(mtx));
                    tx = std::move(mtx);
                    // Make sure that all scriptSigs and scriptWitnesses are empty
                    for (const CTxIn& txin : tx->vin) {
                        if (!txin.scriptSig.empty() || !txin.scriptWitness.IsNull()) {
                            throw std::ios_base::failure("Unsigned tx does not have empty scriptSigs and scriptWitnesses.");
                        }
                    }
                    break;
                }
                case PSQT_GLOBAL_QPUB:
                {
                    if (key.size() != BIP32_EXTKEY_WITH_VERSION_SIZE + 1) {
                        throw std::ios_base::failure("Size of key was not the expected size for the type global qpub");
                    }
                    // Read in the qpub from key
                    CExtPubKey qpub;
                    qpub.DecodeWithVersion(&key.data()[1]);
                    if (!qpub.pubkey.IsFullyValid()) {
                       throw std::ios_base::failure("Invalid pubkey");
                    }
                    if (global_qpubs.count(qpub) > 0) {
                       throw std::ios_base::failure("Duplicate key, global qpub already provided");
                    }
                    global_qpubs.insert(qpub);
                    // Read in the keypath from stream
                    KeyOriginInfo keypath;
                    DeserializeHDKeypath(s, keypath);

                    // Note that we store these swapped to make searches faster.
                    // Serialization uses qpub -> keypath to ensure key uniqueness
                    if (m_qpubs.count(keypath) == 0) {
                        // Make a new set to put the qpub in
                        m_qpubs[keypath] = {qpub};
                    } else {
                        // Insert qpub into existing set
                        m_qpubs[keypath].insert(qpub);
                    }
                    break;
                }
                case PSQT_GLOBAL_VERSION:
                {
                    if (m_version) {
                        throw std::ios_base::failure("Duplicate Key, version already provided");
                    } else if (key.size() != 1) {
                        throw std::ios_base::failure("Global version key is more than one byte type");
                    }
                    uint32_t v;
                    UnserializeFromVector(s, v);
                    m_version = v;
                    if (*m_version > PSQT_HIGHEST_VERSION) {
                        throw std::ios_base::failure("Unsupported version number");
                    }
                    break;
                }
                case PSQT_GLOBAL_PROPRIETARY:
                {
                    PSQTProprietary this_prop;
                    skey >> this_prop.identifier;
                    this_prop.subtype = ReadCompactSize(skey);
                    this_prop.key = key;

                    if (m_proprietary.count(this_prop) > 0) {
                        throw std::ios_base::failure("Duplicate Key, proprietary key already found");
                    }
                    s >> this_prop.value;
                    m_proprietary.insert(this_prop);
                    break;
                }
                // Unknown stuff
                default: {
                    if (unknown.count(key) > 0) {
                        throw std::ios_base::failure("Duplicate Key, key for unknown value already provided");
                    }
                    // Read in the value
                    std::vector<unsigned char> val_bytes;
                    s >> val_bytes;
                    unknown.emplace(std::move(key), std::move(val_bytes));
                }
            }
        }

        if (!found_sep) {
            throw std::ios_base::failure("Separator is missing at the end of the global map");
        }

        // Make sure that we got an unsigned tx
        if (!tx) {
            throw std::ios_base::failure("No unsigned transaction was provided");
        }

        // Read input data
        unsigned int i = 0;
        while (!s.empty() && i < tx->vin.size()) {
            PSQTInput input;
            s >> input;
            inputs.push_back(input);

            // Make sure the non-witness utxo matches the outpoint
            if (input.non_witness_utxo) {
                if (input.non_witness_utxo->GetHash() != tx->vin[i].prevout.hash) {
                    throw std::ios_base::failure("Non-witness UTXO does not match outpoint hash");
                }
                if (tx->vin[i].prevout.n >= input.non_witness_utxo->vout.size()) {
                    throw std::ios_base::failure("Input specifies output index that does not exist");
                }
            }
            ++i;
        }
        // Make sure that the number of inputs matches the number of inputs in the transaction
        if (inputs.size() != tx->vin.size()) {
            throw std::ios_base::failure("Inputs provided does not match the number of inputs in transaction.");
        }

        // Read output data
        i = 0;
        while (!s.empty() && i < tx->vout.size()) {
            PSQTOutput output;
            s >> output;
            outputs.push_back(output);
            ++i;
        }
        // Make sure that the number of outputs matches the number of outputs in the transaction
        if (outputs.size() != tx->vout.size()) {
            throw std::ios_base::failure("Outputs provided does not match the number of outputs in transaction.");
        }
    }

    template <typename Stream>
    PartiallySignedQuicksilverTransaction(deserialize_type, Stream& s) {
        Unserialize(s);
    }
};

enum class PSQTRole {
    CREATOR,
    UPDATER,
    SIGNER,
    FINALIZER,
    EXTRACTOR
};

std::string PSQTRoleName(PSQTRole role);

/** Compute a PrecomputedTransactionData object from a psqt. */
PrecomputedTransactionData PrecomputePSQTData(const PartiallySignedQuicksilverTransaction& psqt);

/** Checks whether a PSQTInput is already signed by checking for non-null finalized fields. */
bool PSQTInputSigned(const PSQTInput& input);

/** Checks whether a PSQTInput is already signed by doing script verification using final fields. */
bool PSQTInputSignedAndVerified(const PartiallySignedQuicksilverTransaction psqt, unsigned int input_index, const PrecomputedTransactionData* txdata);

/** Signs a PSQTInput, verifying that all provided data matches what is being signed.
 *
 * txdata should be the output of PrecomputePSQTData (which can be shared across
 * multiple SignPSQTInput calls). If it is nullptr, a dummy signature will be created.
 **/
bool SignPSQTInput(const SigningProvider& provider, PartiallySignedQuicksilverTransaction& psqt, int index, const PrecomputedTransactionData* txdata, int sighash = SIGHASH_ALL, SignatureData* out_sigdata = nullptr, bool finalize = true);

/**  Reduces the size of the PSQT by dropping unnecessary `non_witness_utxos` (i.e. complete previous transactions) from a psqt when all inputs are segwit v1. */
void RemoveUnnecessaryTransactions(PartiallySignedQuicksilverTransaction& psqtx, const int& sighash_type);

/** Counts the unsigned inputs of a PSQT. */
size_t CountPSQTUnsignedInputs(const PartiallySignedQuicksilverTransaction& psqt);

/**
 * Finalizes a PSQT if possible, combining partial signatures.
 *
 * @param[in,out] psqtx PartiallySignedQuicksilverTransaction to finalize
 * return True if the PSQT is now complete, false otherwise
 */
bool FinalizePSQT(PartiallySignedQuicksilverTransaction& psqtx);

/**
 * Finalizes a PSQT if possible, and extracts it to a CMutableTransaction if it could be finalized.
 *
 * @param[in]  psqtx PartiallySignedQuicksilverTransaction
 * @param[out] result CMutableTransaction representing the complete transaction, if successful
 * @return True if we successfully extracted the transaction, false otherwise
 */
bool FinalizeAndExtractPSQT(PartiallySignedQuicksilverTransaction& psqtx, CMutableTransaction& result);

/**
 * Combines PSQTs with the same underlying transaction, resulting in a single PSQT with all partial signatures from each input.
 *
 * @param[out] out   the combined PSQT, if successful
 * @param[in]  psqtxs the PSQTs to combine
 * @return True if we successfully combined the transactions, false if they were not compatible or psqtxs is empty
 */
[[nodiscard]] bool CombinePSQTs(PartiallySignedQuicksilverTransaction& out, const std::vector<PartiallySignedQuicksilverTransaction>& psqtxs);

//! Decode a base64ed PSQT into a PartiallySignedQuicksilverTransaction
[[nodiscard]] bool DecodeBase64PSQT(PartiallySignedQuicksilverTransaction& decoded_psqt, const std::string& base64_psqt, std::string& error);
//! Decode a raw (binary blob) PSQT into a PartiallySignedQuicksilverTransaction
[[nodiscard]] bool DecodeRawPSQT(PartiallySignedQuicksilverTransaction& decoded_psqt, Span<const std::byte> raw_psqt, std::string& error);

#endif // QUICKSILVER_PSQT_H
