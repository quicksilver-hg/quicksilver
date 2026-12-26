// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <psqt.h>

#include <node/types.h>
#include <policy/policy.h>
#include <script/signingprovider.h>
#include <util/check.h>
#include <util/strencodings.h>

PartiallySignedQuicksilverTransaction::PartiallySignedQuicksilverTransaction(const CMutableTransaction& tx) : tx(tx)
{
    inputs.resize(tx.vin.size());
    outputs.resize(tx.vout.size());
}

bool PartiallySignedQuicksilverTransaction::IsNull() const
{
    return !tx && inputs.empty() && outputs.empty() && unknown.empty();
}

bool PartiallySignedQuicksilverTransaction::Merge(const PartiallySignedQuicksilverTransaction& psqt)
{
    // Prohibited to merge two PSQTs over different transactions
    if (tx->GetHash() != psqt.tx->GetHash()) {
        return false;
    }

    for (unsigned int i = 0; i < inputs.size(); ++i) {
        inputs[i].Merge(psqt.inputs[i]);
    }
    for (unsigned int i = 0; i < outputs.size(); ++i) {
        outputs[i].Merge(psqt.outputs[i]);
    }
    for (auto& qpub_pair : psqt.m_qpubs) {
        if (m_qpubs.count(qpub_pair.first) == 0) {
            m_qpubs[qpub_pair.first] = qpub_pair.second;
        } else {
            m_qpubs[qpub_pair.first].insert(qpub_pair.second.begin(), qpub_pair.second.end());
        }
    }
    unknown.insert(psqt.unknown.begin(), psqt.unknown.end());
    m_proprietary.insert(psqt.m_proprietary.begin(), psqt.m_proprietary.end());

    return true;
}

bool PartiallySignedQuicksilverTransaction::AddInput(const CTxIn& txin, PSQTInput& psqtin)
{
    if (std::find(tx->vin.begin(), tx->vin.end(), txin) != tx->vin.end()) {
        return false;
    }
    tx->vin.push_back(txin);
    psqtin.final_script_sig.clear();
    psqtin.final_script_witness.SetNull();
    inputs.push_back(psqtin);
    return true;
}

bool PartiallySignedQuicksilverTransaction::AddOutput(const CTxOut& txout, const PSQTOutput& psqtout)
{
    tx->vout.push_back(txout);
    outputs.push_back(psqtout);
    return true;
}

bool PartiallySignedQuicksilverTransaction::GetInputUTXO(CTxOut& utxo, int input_index) const
{
    const PSQTInput& input = inputs[input_index];
    uint32_t prevout_index = tx->vin[input_index].prevout.n;
    if (input.non_witness_utxo) {
        if (prevout_index >= input.non_witness_utxo->vout.size()) {
            return false;
        }
        if (input.non_witness_utxo->GetHash() != tx->vin[input_index].prevout.hash) {
            return false;
        }
        utxo = input.non_witness_utxo->vout[prevout_index];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
    } else {
        return false;
    }
    return true;
}

bool PSQTInput::IsNull() const
{
    return !non_witness_utxo && witness_utxo.IsNull() && unknown.empty();
}

void PSQTInput::FillSignatureData(SignatureData& sigdata) const
{
    if (!final_script_sig.empty()) {
        sigdata.scriptSig = final_script_sig;
        sigdata.complete = true;
    }
    if (!final_script_witness.IsNull()) {
        sigdata.scriptWitness = final_script_witness;
        sigdata.complete = true;
    }
    if (sigdata.complete) {
        return;
    }

    if (!m_slhdsa_sig.empty()) {
        sigdata.slhdsa_sig = m_slhdsa_sig;
    }
}

void PSQTInput::FromSignatureData(const SignatureData& sigdata)
{
    if (sigdata.complete) {
        if (!sigdata.scriptSig.empty()) {
            final_script_sig = sigdata.scriptSig;
        }
        if (!sigdata.scriptWitness.IsNull()) {
            final_script_witness = sigdata.scriptWitness;
        }
        return;
    }

    if (!sigdata.slhdsa_sig.empty()) {
        m_slhdsa_sig = sigdata.slhdsa_sig;
    }
}

void PSQTInput::Merge(const PSQTInput& input)
{
    if (!non_witness_utxo && input.non_witness_utxo) non_witness_utxo = input.non_witness_utxo;
    if (witness_utxo.IsNull() && !input.witness_utxo.IsNull()) {
        witness_utxo = input.witness_utxo;
    }

    unknown.insert(input.unknown.begin(), input.unknown.end());
    m_proprietary.insert(input.m_proprietary.begin(), input.m_proprietary.end());

    if (final_script_sig.empty() && !input.final_script_sig.empty()) final_script_sig = input.final_script_sig;
    if (final_script_witness.IsNull() && !input.final_script_witness.IsNull()) final_script_witness = input.final_script_witness;
    if (m_slhdsa_sig.empty() && !input.m_slhdsa_sig.empty()) m_slhdsa_sig = input.m_slhdsa_sig;
    // First one set wins, as for every other single-valued field above.
    if (!sighash_type && input.sighash_type) sighash_type = input.sighash_type;
}

bool PSQTOutput::IsNull() const
{
    return unknown.empty();
}

void PSQTOutput::Merge(const PSQTOutput& output)
{
    unknown.insert(output.unknown.begin(), output.unknown.end());
    m_proprietary.insert(output.m_proprietary.begin(), output.m_proprietary.end());
}

bool PSQTInputSigned(const PSQTInput& input)
{
    return !input.final_script_sig.empty() || !input.final_script_witness.IsNull();
}

bool PSQTInputSignedAndVerified(const PartiallySignedQuicksilverTransaction psqt, unsigned int input_index, const PrecomputedTransactionData* txdata)
{
    CTxOut utxo;
    assert(input_index < psqt.inputs.size());
    const PSQTInput& input = psqt.inputs[input_index];

    if (input.non_witness_utxo) {
        // If we're taking our information from a non-witness UTXO, verify that it matches the prevout.
        COutPoint prevout = psqt.tx->vin[input_index].prevout;
        if (prevout.n >= input.non_witness_utxo->vout.size()) {
            return false;
        }
        if (input.non_witness_utxo->GetHash() != prevout.hash) {
            return false;
        }
        utxo = input.non_witness_utxo->vout[prevout.n];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
    } else {
        return false;
    }

    if (txdata) {
        return VerifyScript(input.final_script_sig, utxo.scriptPubKey, &input.final_script_witness, STANDARD_SCRIPT_VERIFY_FLAGS, MutableTransactionSignatureChecker{&(*psqt.tx), input_index, utxo.nValue, *txdata, MissingDataBehavior::FAIL});
    } else {
        return VerifyScript(input.final_script_sig, utxo.scriptPubKey, &input.final_script_witness, STANDARD_SCRIPT_VERIFY_FLAGS, MutableTransactionSignatureChecker{&(*psqt.tx), input_index, utxo.nValue, MissingDataBehavior::FAIL});
    }
}

size_t CountPSQTUnsignedInputs(const PartiallySignedQuicksilverTransaction& psqt) {
    size_t count = 0;
    for (const auto& input : psqt.inputs) {
        if (!PSQTInputSigned(input)) {
            count++;
        }
    }

    return count;
}

PrecomputedTransactionData PrecomputePSQTData(const PartiallySignedQuicksilverTransaction& psqt)
{
    const CMutableTransaction& tx = *psqt.tx;
    bool have_all_spent_outputs = true;
    std::vector<CTxOut> utxos(tx.vin.size());
    for (size_t idx = 0; idx < tx.vin.size(); ++idx) {
        if (!psqt.GetInputUTXO(utxos[idx], idx)) have_all_spent_outputs = false;
    }
    PrecomputedTransactionData txdata;
    if (have_all_spent_outputs) {
        txdata.Init(tx, std::move(utxos), true);
    } else {
        txdata.Init(tx, {}, true);
    }
    return txdata;
}

bool SignPSQTInput(const SigningProvider& provider, PartiallySignedQuicksilverTransaction& psqt, int index, const PrecomputedTransactionData* txdata, int sighash,  SignatureData* out_sigdata, bool finalize)
{
    PSQTInput& input = psqt.inputs.at(index);
    const CMutableTransaction& tx = *psqt.tx;

    if (PSQTInputSignedAndVerified(psqt, index, txdata)) {
        return true;
    }

    // Fill SignatureData with input info
    SignatureData sigdata;
    input.FillSignatureData(sigdata);

    // Get UTXO
    bool require_witness_sig = false;
    CTxOut utxo;

    if (input.non_witness_utxo) {
        // If we're taking our information from a non-witness UTXO, verify that it matches the prevout.
        COutPoint prevout = tx.vin[index].prevout;
        if (prevout.n >= input.non_witness_utxo->vout.size()) {
            return false;
        }
        if (input.non_witness_utxo->GetHash() != prevout.hash) {
            return false;
        }
        utxo = input.non_witness_utxo->vout[prevout.n];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
        // When we're taking our information from a witness UTXO, we can't verify it is actually data from
        // the output being spent. This is safe in case a witness signature is produced (which includes this
        // information directly in the hash), but not for non-witness signatures. Remember that we require
        // a witness signature in this situation.
        require_witness_sig = true;
    } else {
        return false;
    }

    sigdata.witness = false;
    bool sig_complete;
    if (txdata == nullptr) {
        sig_complete = ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, utxo.scriptPubKey, sigdata);
    } else {
        MutableTransactionSignatureCreator creator(tx, index, utxo.nValue, txdata, sighash);
        sig_complete = ProduceSignature(provider, creator, utxo.scriptPubKey, sigdata);
    }
    // Verify that a witness signature was produced in case one was required.
    if (require_witness_sig && !sigdata.witness) return false;

    // If we are not finalizing, set sigdata.complete to false to not set the scriptWitness
    if (!finalize && sigdata.complete) sigdata.complete = false;

    input.FromSignatureData(sigdata);

    // If we have a witness signature, put a witness UTXO.
    if (sigdata.witness) {
        input.witness_utxo = utxo;
        // We can remove the non_witness_utxo if and only if there are no non-segwit or segwit v0
        // inputs in this transaction. Since this requires inspecting the entire transaction, this
        // is something for the caller to deal with (i.e. FillPSQT).
    }

    // Fill in the missing info
    if (out_sigdata) {
        out_sigdata->missing_pubkeys = sigdata.missing_pubkeys;
        out_sigdata->missing_sigs = sigdata.missing_sigs;
        out_sigdata->missing_slhdsa_sigs = sigdata.missing_slhdsa_sigs;
    }

    return sig_complete;
}

void RemoveUnnecessaryTransactions(PartiallySignedQuicksilverTransaction& psqtx, const int& sighash_type)
{
    // Only drop non_witness_utxos if sighash_type != SIGHASH_ANYONECANPAY
    if ((sighash_type & 0x80) != SIGHASH_ANYONECANPAY) {
        // Figure out if any non_witness_utxos should be dropped
        std::vector<unsigned int> to_drop;
        for (unsigned int i = 0; i < psqtx.inputs.size(); ++i) {
            const auto& input = psqtx.inputs.at(i);
            int wit_ver;
            std::vector<unsigned char> wit_prog;
            if (input.witness_utxo.IsNull() || !input.witness_utxo.scriptPubKey.IsWitnessProgram(wit_ver, wit_prog)) {
                // Keep all non_witness_utxos if this input lacks a witness UTXO with a witness program.
                to_drop.clear();
                break;
            }
            if (wit_ver == 0) {
                // Segwit v0, so we cannot drop any non_witness_utxos
                to_drop.clear();
                break;
            }
            if (input.non_witness_utxo) {
                to_drop.push_back(i);
            }
        }

        // Drop the non_witness_utxos that we can drop
        for (unsigned int i : to_drop) {
            psqtx.inputs.at(i).non_witness_utxo = nullptr;
        }
    }
}

bool FinalizePSQT(PartiallySignedQuicksilverTransaction& psqtx)
{
    // Finalize input signatures -- in case we have partial signatures that add up to a complete
    //   signature, but have not combined them yet (e.g. because the combiner that created this
    //   PartiallySignedQuicksilverTransaction did not understand them), this will combine them into a final
    //   script.
    bool complete = true;
    const PrecomputedTransactionData txdata = PrecomputePSQTData(psqtx);
    for (unsigned int i = 0; i < psqtx.tx->vin.size(); ++i) {
        complete &= SignPSQTInput(DUMMY_SIGNING_PROVIDER, psqtx, i, &txdata, SIGHASH_ALL, nullptr, true);
    }

    return complete;
}

bool FinalizeAndExtractPSQT(PartiallySignedQuicksilverTransaction& psqtx, CMutableTransaction& result)
{
    // It's not safe to extract a PSQT that isn't finalized, and there's no easy way to check
    //   whether a PSQT is finalized without finalizing it, so we just do this.
    if (!FinalizePSQT(psqtx)) {
        return false;
    }

    result = *psqtx.tx;
    for (unsigned int i = 0; i < result.vin.size(); ++i) {
        result.vin[i].scriptSig = psqtx.inputs[i].final_script_sig;
        result.vin[i].scriptWitness = psqtx.inputs[i].final_script_witness;
    }
    return true;
}

bool CombinePSQTs(PartiallySignedQuicksilverTransaction& out, const std::vector<PartiallySignedQuicksilverTransaction>& psqtxs)
{
    if (psqtxs.empty()) return false;
    out = psqtxs[0]; // Copy the first one

    // Merge
    for (auto it = std::next(psqtxs.begin()); it != psqtxs.end(); ++it) {
        if (!out.Merge(*it)) {
            return false;
        }
    }
    return true;
}

std::string PSQTRoleName(PSQTRole role) {
    switch (role) {
    case PSQTRole::CREATOR: return "creator";
    case PSQTRole::UPDATER: return "updater";
    case PSQTRole::SIGNER: return "signer";
    case PSQTRole::FINALIZER: return "finalizer";
    case PSQTRole::EXTRACTOR: return "extractor";
        // no default case, so the compiler can warn about missing cases
    }
    assert(false);
}

bool DecodeBase64PSQT(PartiallySignedQuicksilverTransaction& psqt, const std::string& base64_tx, std::string& error)
{
    auto tx_data = DecodeBase64(base64_tx);
    if (!tx_data) {
        error = "invalid base64";
        return false;
    }
    return DecodeRawPSQT(psqt, MakeByteSpan(*tx_data), error);
}

bool DecodeRawPSQT(PartiallySignedQuicksilverTransaction& psqt, Span<const std::byte> tx_data, std::string& error)
{
    DataStream ss_data{tx_data};
    try {
        ss_data >> psqt;
        if (!ss_data.empty()) {
            error = "extra data after PSQT";
            return false;
        }
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
    return true;
}

uint32_t PartiallySignedQuicksilverTransaction::GetVersion() const
{
    if (m_version != std::nullopt) {
        return *m_version;
    }
    return 0;
}
