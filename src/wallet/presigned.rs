//! Pre-signed sales ("instant offers") of RGB assets
//!
//! A seller signs a sale once and can go offline; any buyer completes the transaction with its
//! own coins and broadcasts it. The asset and the payment move in that one transaction.
//!
//! Transaction layout (shared with UniSat and Masked Wallet):
//!
//! | position | template (signed by the seller)      | final (completed by the buyer) |
//! |----------|--------------------------------------|--------------------------------|
//! | input 0  | placeholder                          | a buyer coin                   |
//! | input 1  | seller output, signed 0x83           | unchanged                      |
//! | inputs 2…| -                                    | more buyer coins               |
//! | output 0 | OP_RETURN RGB commitment             | unchanged                      |
//! | output 1 | payout = seller output sats + price  | unchanged                      |
//! | output 2 | P2TR placeholder, 330 sats           | buyer's witness seal, 330 sats |
//! | outputs 3…| -                                   | buyer outputs (fee, change)    |
//!
//! The seller's input is signed `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY`: the signature covers
//! only that input and the payout at the same index. RGB anchors to the first OP_RETURN, so the
//! seller is at index 1 and the commitment at output 0. The consignment is made against the
//! template transaction: the buyer re-binds it to the final one, whose txid differs.
//!
//! Parts of this module are ported from the Masked Wallet engine patch (`engine/masked-b5.patch`
//! in <https://github.com/buildOrDie/masked-wallet> by buildOrDie), Copyright (c) 2026 MASKED
//! contributors, released under the MIT License. See the NOTICE file.

use super::*;

use bdk_wallet::bitcoin::{
    Sequence, TxIn, Witness,
    absolute::LockTime,
    consensus::{deserialize, encode::serialize_hex},
    hashes::Hash as _,
    hex::FromHex,
    key::XOnlyPublicKey,
    psbt::PsbtSighashType,
    secp256k1::{Message, schnorr},
    sighash::{Prevouts, SighashCache, TapSighashType},
    transaction::Version,
};

/// Input of the buyer's first coin (a placeholder in the template).
pub const PRESIGNED_PLACEHOLDER_INDEX: usize = 0;
/// Input of the seller's output, and output of its payout (`SIGHASH_SINGLE` pairs them).
pub const PRESIGNED_SELLER_INDEX: usize = 1;
/// Output of the buyer's witness seal.
pub const PRESIGNED_SEAL_VOUT: u32 = 2;
/// Sats on the seal output: the dust limit of a taproot output.
pub const PRESIGNED_SEAL_SATS: u64 = 330;

/// x-only key with no known discrete log (BIP-341), for the outputs of the template that the buyer
/// replaces. Nobody can spend them.
const NUMS_X_ONLY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// The state of a pre-signed sale.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum PresignedOfferStatus {
    /// Signed and live: any buyer can take it
    Open,
    /// The seller asked to cancel it: the next send of the asset may spend the output. A buyer can
    /// still take it until that send confirms.
    Cancelling,
    /// Taken by a buyer: a confirmed TX spent the output and paid the signed payout
    Sold,
    /// A confirmed TX spent the output without paying the payout
    Cancelled,
}

impl PresignedOfferStatus {
    /// Whether the offer still holds its output.
    pub fn live(&self) -> bool {
        matches!(self, Self::Open | Self::Cancelling)
    }
}

/// A pre-signed sale listed by this wallet: the listing package and its state.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresignedOffer {
    /// The seller's output, "txid:vout"
    pub seller_outpoint: String,
    /// The asset sold
    pub asset_id: String,
    /// The amount sold, all the output holds
    pub amount: u64,
    /// The price in sats
    pub price_sats: u64,
    /// Sats on the seller's output, returned to the seller in the payout
    pub seller_sats: u64,
    /// The payout output script, hex
    pub payout_script: String,
    /// Sats of the payout: `price_sats + seller_sats`
    pub payout_sats: u64,
    /// TXID of the template TX, the witness the consignment names
    pub template_txid: String,
    /// The template PSBT (base64), the seller's input signed
    pub psbt: String,
    /// The consignment of the template TX, base64
    pub consignment: String,
    /// When the offer was signed (UTC unix seconds)
    pub created_at: i64,
    /// The state of the offer
    pub status: PresignedOfferStatus,
    /// TXID of the TX that spent the seller's output, once confirmed
    #[serde(default)]
    pub spending_txid: Option<String>,
    /// The asset's media files, base64 by hex SHA-256 digest: a buyer has no proxy to fetch
    /// them from
    #[serde(default)]
    pub media: BTreeMap<String, String>,
}

/// What a pre-signed listing's template says, after its checks.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresignedInfo {
    /// The seller's output, "txid:vout"
    pub seller_outpoint: String,
    /// Sats on the seller's output
    pub seller_sats: u64,
    /// The seller's output script, hex (P2TR)
    pub seller_script: String,
    /// The payout output script, hex
    pub payout_script: String,
    /// Sats of the payout
    pub payout_sats: u64,
    /// The price: what the payout adds to the seller's output
    pub price_sats: u64,
    /// The RGB commitment output script, hex
    pub commitment_script: String,
    /// TXID of the template TX
    pub template_txid: String,
}

/// The media files of a listing (base64 by hex SHA-256 digest) that the asset's contract names
/// in `expected`, checked against their digest. A file the contract does not name is refused.
pub fn check_presigned_media(
    media: &BTreeMap<String, String>,
    expected: &BTreeSet<String>,
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut files = vec![];
    for (digest, b64) in media {
        let digest = digest.to_lowercase();
        if !expected.contains(&digest) {
            return Err(invalid_listing(format!(
                "media file {digest} is not the asset's"
            )));
        }
        let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.trim())
            .map_err(|_| invalid_listing("a media file is not base64"))?;
        if hex::encode(sha256_digest(&bytes)) != digest {
            return Err(invalid_listing(format!(
                "media file {digest} does not match its digest"
            )));
        }
        files.push((digest, bytes));
    }
    Ok(files)
}

/// A coin the buyer pays with.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresignedInput {
    /// "txid:vout"
    pub outpoint: String,
    /// Value in sats
    pub sats: u64,
    /// Output script, hex
    pub script: String,
    /// The previous TX, hex (needed to sign a non-taproot input)
    #[serde(default)]
    pub tx: Option<String>,
}

/// An output the buyer adds after the seal (a market fee, its change).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresignedOutput {
    /// Output script, hex
    pub script: String,
    /// Value in sats
    pub sats: u64,
}

/// What a valid consignment of a pre-signed purchase gives the buyer.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresignedConsignmentInfo {
    /// The asset
    pub asset_id: String,
    /// The amount the final TX assigns to the seal output
    pub amount: u64,
    /// TXID of the final TX
    pub txid: String,
    /// Validation warnings
    pub warnings: Vec<String>,
}

pub(crate) fn invalid_listing(what: impl fmt::Display) -> Error {
    Error::InvalidPresignedListing {
        details: what.to_string(),
    }
}

pub(crate) fn refused(what: impl fmt::Display) -> Error {
    Error::PresignedSaleRefused {
        details: what.to_string(),
    }
}

pub(crate) fn parse_outpoint(s: &str) -> Result<Outpoint, Error> {
    let op = OutPoint::from_str(s.trim())
        .map_err(|_| refused(format!("not an outpoint (txid:vout): {s}")))?;
    Ok(Outpoint::from(op))
}

fn script_from_hex(h: &str) -> Result<ScriptBuf, Error> {
    ScriptBuf::from_hex(h.trim()).map_err(|_| invalid_listing("bad output script hex"))
}

fn tx_from_hex(h: &str) -> Result<BdkTransaction, Error> {
    let bytes = Vec::<u8>::from_hex(h.trim()).map_err(|_| invalid_listing("bad TX hex"))?;
    deserialize(&bytes).map_err(|_| invalid_listing("bad TX"))
}

fn nums_p2tr() -> ScriptBuf {
    script_from_hex(&format!("5120{NUMS_X_ONLY}")).expect("valid script")
}

/// Outpoint of the template's placeholder input.
fn placeholder_outpoint() -> OutPoint {
    let mut txid = [0u8; 32];
    txid[0] = 1;
    OutPoint::new(Txid::from_byte_array(txid), 0)
}

fn txin(previous_output: OutPoint) -> TxIn {
    TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        // no RBF: a replacement would change the TXID the buyer's receive waits for
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

/// The unsigned template of a sale of the output `seller_outpoint` (holding `seller_txout`), its
/// commitment output still empty.
pub(crate) fn build_template(
    seller_outpoint: OutPoint,
    seller_txout: TxOut,
    payout: ScriptBuf,
    price_sats: u64,
) -> Result<Psbt, Error> {
    let payout_sats = price_sats
        .checked_add(seller_txout.value.to_sat())
        .ok_or_else(|| refused("price too high"))?;
    let tx = BdkTransaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![txin(placeholder_outpoint()), txin(seller_outpoint)],
        output: vec![
            TxOut {
                value: BdkAmount::ZERO,
                script_pubkey: ScriptBuf::new_op_return([]),
            },
            TxOut {
                value: BdkAmount::from_sat(payout_sats),
                script_pubkey: payout,
            },
            TxOut {
                value: BdkAmount::from_sat(PRESIGNED_SEAL_SATS),
                script_pubkey: nums_p2tr(),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| Error::Internal {
        details: e.to_string(),
    })?;
    psbt.inputs[PRESIGNED_SELLER_INDEX].witness_utxo = Some(seller_txout);
    Ok(psbt)
}

/// Check the seller's input of `tx` at `index`: a key-path signature with
/// `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY` valid for `prev`, the output it spends. With that sighash
/// the signature covers only that input and the output of the same index, so the same check holds
/// for the template and for the final TX.
fn check_seller_signature(
    tx: &BdkTransaction,
    index: usize,
    prev: &TxOut,
    witness: &Witness,
) -> Result<(), Error> {
    if !prev.script_pubkey.is_p2tr() {
        return Err(invalid_listing(
            "the seller's output is not a taproot output",
        ));
    }
    if witness.len() != 1 {
        return Err(invalid_listing(
            "the seller's input is not a key-path signature",
        ));
    }
    let sig = witness.nth(0).unwrap_or_default();
    if sig.len() != 65 || sig[64] != TapSighashType::SinglePlusAnyoneCanPay as u8 {
        return Err(invalid_listing(
            "the seller's signature must be SIGHASH_SINGLE|ANYONECANPAY",
        ));
    }
    let key = XOnlyPublicKey::from_slice(&prev.script_pubkey.as_bytes()[2..34])
        .map_err(|_| invalid_listing("bad seller key"))?;
    let hash = SighashCache::new(tx)
        .taproot_key_spend_signature_hash(
            index,
            &Prevouts::One(index, prev),
            TapSighashType::SinglePlusAnyoneCanPay,
        )
        .map_err(invalid_listing)?;
    let sig =
        schnorr::Signature::from_slice(&sig[..64]).map_err(|_| invalid_listing("bad signature"))?;
    let msg = Message::from_digest(hash.to_byte_array());
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &msg, &key)
        .map_err(|_| invalid_listing("the seller's signature is not valid"))
}

/// Read and check a pre-signed listing's template PSBT: the placeholder input 0 and the seller's
/// signed input 1, the commitment (output 0), the payout (output 1, more than the seller's output)
/// and the 330-sat seal (output 2), version 2, no lock time, and a valid seller signature.
pub fn presigned_listing_info(psbt: &str) -> Result<PresignedInfo, Error> {
    let psbt = Psbt::from_str(psbt.trim())?;
    let tx = &psbt.unsigned_tx;
    if tx.input.len() != 2 || psbt.inputs.len() != 2 {
        return Err(invalid_listing(
            "the template must have a placeholder and the seller's input",
        ));
    }
    if tx.output.len() != 3 {
        return Err(invalid_listing("the template must have three outputs"));
    }
    if tx.version != Version::TWO || tx.lock_time != LockTime::ZERO {
        return Err(invalid_listing(
            "the template must be version 2 with no lock time",
        ));
    }
    let o = &tx.output;
    // OP_RETURN, push 32 bytes: the MPC commitment of an opret anchor
    if !o[0].script_pubkey.is_op_return()
        || o[0].value.to_sat() != 0
        || o[0].script_pubkey.len() != 34
    {
        return Err(invalid_listing("output 0 must be the RGB commitment"));
    }
    if o.iter().skip(1).any(|out| out.script_pubkey.is_op_return()) {
        return Err(invalid_listing("only output 0 can be an OP_RETURN"));
    }
    if o[PRESIGNED_SEAL_VOUT as usize].value.to_sat() != PRESIGNED_SEAL_SATS {
        return Err(invalid_listing("output 2 must be the 330-sat seal"));
    }
    let seller_in = &tx.input[PRESIGNED_SELLER_INDEX];
    if seller_in.previous_output == tx.input[PRESIGNED_PLACEHOLDER_INDEX].previous_output {
        return Err(invalid_listing(
            "the placeholder spends the seller's output",
        ));
    }
    let prev = psbt.inputs[PRESIGNED_SELLER_INDEX]
        .witness_utxo
        .clone()
        .ok_or_else(|| invalid_listing("the seller's input has no amount"))?;
    let witness = psbt.inputs[PRESIGNED_SELLER_INDEX]
        .final_script_witness
        .clone()
        .ok_or_else(|| invalid_listing("the seller's input is not signed"))?;
    check_seller_signature(tx, PRESIGNED_SELLER_INDEX, &prev, &witness)?;
    let payout = &o[PRESIGNED_SELLER_INDEX];
    let price_sats = payout
        .value
        .to_sat()
        .checked_sub(prev.value.to_sat())
        .filter(|p| *p > 0)
        .ok_or_else(|| invalid_listing("the payout must be more than the seller's output"))?;
    Ok(PresignedInfo {
        seller_outpoint: seller_in.previous_output.to_string(),
        seller_sats: prev.value.to_sat(),
        seller_script: prev.script_pubkey.to_hex_string(),
        payout_script: payout.script_pubkey.to_hex_string(),
        payout_sats: payout.value.to_sat(),
        price_sats,
        commitment_script: o[0].script_pubkey.to_hex_string(),
        template_txid: tx.compute_txid().to_string(),
    })
}

/// The buyer's unsigned PSBT for a pre-signed listing: `buyer_inputs[0]` in place of the
/// placeholder, the seller's signed input 1 and outputs 0-1 unchanged, the seal (output 2) paid to
/// `seal_script`, then the buyer's other inputs and `outputs` (a market fee, the change) in order.
/// `seller_tx`: the TX of the seller's output, hex, needed for signing when a buyer input is not
/// taproot; it must match the signed amount and script.
pub fn presigned_buy_psbt(
    template: &str,
    buyer_inputs: Vec<PresignedInput>,
    seal_script: &str,
    outputs: Vec<PresignedOutput>,
    seller_tx: Option<String>,
) -> Result<String, Error> {
    presigned_listing_info(template)?;
    if buyer_inputs.is_empty() {
        return Err(invalid_listing("the buyer pays with at least one input"));
    }
    let seal = script_from_hex(seal_script)?;
    if !seal.is_p2tr() {
        return Err(invalid_listing("the seal must be a taproot output"));
    }
    let t = Psbt::from_str(template.trim())?;
    let mut tx = t.unsigned_tx.clone();
    tx.output[PRESIGNED_SEAL_VOUT as usize].script_pubkey = seal;
    let seller_in = tx.input[PRESIGNED_SELLER_INDEX].clone();
    let mut buyer_ops = vec![];
    for i in &buyer_inputs {
        let op = OutPoint::from(parse_outpoint(&i.outpoint)?);
        if op == seller_in.previous_output || buyer_ops.contains(&op) {
            return Err(invalid_listing("a buyer input is repeated or the seller's"));
        }
        buyer_ops.push(op);
    }
    // the seller's index must stay 1
    tx.input = vec![txin(buyer_ops[0]), seller_in];
    tx.input
        .extend(buyer_ops.iter().skip(1).map(|op| txin(*op)));
    for o in &outputs {
        let script = script_from_hex(&o.script)?;
        if script.is_op_return() {
            return Err(invalid_listing("only output 0 can be an OP_RETURN"));
        }
        tx.output.push(TxOut {
            value: BdkAmount::from_sat(o.sats),
            script_pubkey: script,
        });
    }
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| Error::Internal {
        details: e.to_string(),
    })?;
    psbt.inputs[PRESIGNED_SELLER_INDEX] = t.inputs[PRESIGNED_SELLER_INDEX].clone();
    if let Some(h) = seller_tx.as_deref().filter(|h| !h.trim().is_empty()) {
        let prev = tx_from_hex(h)?;
        let seller_op = psbt.unsigned_tx.input[PRESIGNED_SELLER_INDEX].previous_output;
        if prev.compute_txid() != seller_op.txid
            || prev.output.get(seller_op.vout as usize)
                != psbt.inputs[PRESIGNED_SELLER_INDEX].witness_utxo.as_ref()
        {
            return Err(invalid_listing(
                "the seller's TX does not match its signed output",
            ));
        }
        psbt.inputs[PRESIGNED_SELLER_INDEX].non_witness_utxo = Some(prev);
    }
    let slots = std::iter::once(PRESIGNED_PLACEHOLDER_INDEX).chain(2..psbt.inputs.len());
    for (slot, i) in slots.zip(&buyer_inputs) {
        psbt.inputs[slot].witness_utxo = Some(TxOut {
            value: BdkAmount::from_sat(i.sats),
            script_pubkey: script_from_hex(&i.script)?,
        });
        if let Some(h) = i.tx.as_deref().filter(|h| !h.trim().is_empty()) {
            let prev = tx_from_hex(h)?;
            let op = psbt.unsigned_tx.input[slot].previous_output;
            if prev.compute_txid() != op.txid
                || prev.output.get(op.vout as usize) != psbt.inputs[slot].witness_utxo.as_ref()
            {
                return Err(invalid_listing("a previous TX does not match its input"));
            }
            psbt.inputs[slot].non_witness_utxo = Some(prev);
        }
    }
    let ins = psbt
        .inputs
        .iter()
        .try_fold(0u64, |t, i| {
            t.checked_add(i.witness_utxo.as_ref().map_or(0, |o| o.value.to_sat()))
        })
        .ok_or_else(|| invalid_listing("input amounts overflow"))?;
    let outs = psbt
        .unsigned_tx
        .output
        .iter()
        .try_fold(0u64, |t, o| t.checked_add(o.value.to_sat()))
        .ok_or_else(|| invalid_listing("output amounts overflow"))?;
    if ins < outs {
        return Err(invalid_listing(
            "the buyer's inputs don't cover the outputs",
        ));
    }
    Ok(psbt.to_string())
}

/// Check a final TX (hex, signed or not) against its listing's template: same version and lock
/// time, the seller's input at index 1 with its sequence, the commitment and the payout unchanged,
/// the seal at output 2 paying `seal_script` with 330 sats, no other OP_RETURN, and the seller's
/// signature valid for it when `seller_signed`. Return the TXID.
fn check_final(
    template: &str,
    final_tx: &str,
    seal_script: &str,
    seller_signed: bool,
) -> Result<String, Error> {
    let t = Psbt::from_str(template.trim())?;
    let tx = tx_from_hex(final_tx)?;
    let tt = &t.unsigned_tx;
    let s = PRESIGNED_SELLER_INDEX;
    if tx.version != tt.version
        || tx.lock_time != tt.lock_time
        || tx.input.len() < 2
        || tx.output.len() < 3
    {
        return Err(invalid_listing("the TX does not follow the template"));
    }
    if tx.input[s].previous_output != tt.input[s].previous_output
        || tx.input[s].sequence != tt.input[s].sequence
    {
        return Err(invalid_listing("input 1 must be the seller's output"));
    }
    if tx
        .input
        .iter()
        .enumerate()
        .any(|(i, x)| i != s && x.previous_output == tt.input[s].previous_output)
    {
        return Err(invalid_listing("the seller's output is spent twice"));
    }
    if tx.output[0] != tt.output[0] || tx.output[s] != tt.output[s] {
        return Err(invalid_listing("the commitment or the payout changed"));
    }
    let seal = &tx.output[PRESIGNED_SEAL_VOUT as usize];
    if seal.script_pubkey != script_from_hex(seal_script)?
        || seal.value.to_sat() != PRESIGNED_SEAL_SATS
    {
        return Err(invalid_listing("the seal does not pay the buyer"));
    }
    if tx
        .output
        .iter()
        .filter(|o| o.script_pubkey.is_op_return())
        .count()
        != 1
    {
        return Err(invalid_listing("only output 0 can be an OP_RETURN"));
    }
    if seller_signed {
        let prev = t.inputs[s]
            .witness_utxo
            .clone()
            .ok_or_else(|| invalid_listing("the seller's input has no amount"))?;
        check_seller_signature(&tx, s, &prev, &tx.input[s].witness)?;
    }
    Ok(tx.compute_txid().to_string())
}

/// The buyer's check of its signed TX (hex) before broadcasting it: same version and lock time as
/// the template, the seller's input at index 1 with its sequence, the commitment and the payout
/// unchanged, the seal at output 2 paying `seal_script` with 330 sats, no other OP_RETURN, and the
/// seller's signature valid for it. Return its TXID.
pub fn check_presigned_final(
    template: &str,
    final_tx: &str,
    seal_script: &str,
) -> Result<String, Error> {
    check_final(template, final_tx, seal_script, true)
}

/// The listing's consignment re-bound to the buyer's final TX (hex): the transition, its anchor
/// and the commitment stay, only the witness TX of the template (and so its TXID) changes.
pub fn complete_presigned_consignment(
    consignment: &[u8],
    template_txid: &str,
    final_tx: &str,
) -> Result<Vec<u8>, Error> {
    let tx = tx_from_hex(final_tx)?;
    let template = RgbTxid::from_str(template_txid.trim())
        .map_err(|_| invalid_listing("bad template TXID"))?;
    let mut consignment = RgbTransfer::load(consignment)
        .map_err(|e| invalid_listing(format!("cannot read the consignment: {e}")))?;
    let mut found = 0;
    for wb in consignment.bundles.iter_mut() {
        if wb.witness_id() == template {
            if wb.tx.output.first() != tx.output.first() {
                return Err(invalid_listing(
                    "the final TX has another commitment than the template",
                ));
            }
            wb.tx = tx.clone();
            wb.spv_proof = None;
            found += 1;
        }
    }
    if found != 1 {
        return Err(invalid_listing(
            "the consignment has no single transfer for the template",
        ));
    }
    let mut out = Vec::new();
    consignment
        .save(&mut out)
        .map_err(|e| invalid_listing(e.to_string()))?;
    Ok(out)
}

/// The unsigned TX of a PSBT, hex: what [`complete_presigned_consignment`] and
/// [`check_presigned_consignment`] take before the buyer signs.
pub fn psbt_unsigned_tx_hex(psbt: &str) -> Result<String, Error> {
    Ok(serialize_hex(&Psbt::from_str(psbt.trim())?.unsigned_tx))
}

/// The signed TX of a PSBT whose inputs are all finalized, hex.
pub fn psbt_extract_tx_hex(psbt: &str) -> Result<String, Error> {
    let psbt = Psbt::from_str(psbt.trim())?;
    if psbt
        .inputs
        .iter()
        .any(|i| i.final_script_witness.is_none() && i.final_script_sig.is_none())
    {
        return Err(invalid_listing("an input of the PSBT is not signed"));
    }
    Ok(serialize_hex(&psbt.extract_tx_unchecked_fee_rate()))
}

/// The asset amount that the bundles of the TX `witness_id` assign to its output `vout`, and
/// whether they assign it anything but the asset.
fn assigned_to_vout(consignment: &RgbTransfer, witness_id: RgbTxid, vout: u32) -> (u128, bool) {
    let mut total = 0u128;
    let mut other = false;
    for wb in consignment
        .bundles
        .iter()
        .filter(|b| b.witness_id() == witness_id)
    {
        for KnownTransition { transition, .. } in wb.bundle.known_transitions.iter() {
            for (ty, assigns) in transition.assignments.iter() {
                for seal in assigns.seals() {
                    let BuilderSeal::Revealed(seal) = seal else {
                        continue;
                    };
                    if seal.txid == TxPtr::WitnessTx
                        && seal.vout.into_u32() == vout
                        && *ty != OS_ASSET
                    {
                        other = true;
                    }
                }
                if *ty != OS_ASSET {
                    continue;
                }
                for a in assigns.as_fungible().iter() {
                    if let rgbstd::Assign {
                        seal: BuilderSeal::Revealed(seal),
                        state,
                    } = a
                        && seal.txid == TxPtr::WitnessTx
                        && seal.vout.into_u32() == vout
                    {
                        total += u128::from(state.as_u64());
                    }
                }
            }
        }
    }
    (total, other)
}

/// Check the consignment of a pre-signed purchase against the buyer's final TX (hex, signed or
/// not) before the buyer signs or broadcasts: it validates offline (genesis, history, the anchor
/// committed by output 0 of the final TX, the seller's output spent by it), its asset is
/// `asset_id` (NIA), and the final TX assigns exactly `amount` of it, and nothing else, to the
/// seal output. The history is checked against the chain later, when the receive settles.
#[cfg(feature = "esplora")]
pub fn check_presigned_consignment(
    consignment: &[u8],
    final_tx: &str,
    asset_id: &str,
    amount: u64,
    bitcoin_network: BitcoinNetwork,
) -> Result<PresignedConsignmentInfo, Error> {
    let tx = tx_from_hex(final_tx)?;
    let consignment = RgbTransfer::load(consignment)
        .map_err(|e| invalid_listing(format!("cannot read the consignment: {e}")))?;
    let contract_id = consignment.contract_id().to_string();
    if contract_id != asset_id {
        return Err(invalid_listing(format!(
            "the consignment is for asset {contract_id}, not {asset_id}"
        )));
    }
    let schema: AssetSchema = consignment
        .schema_id()
        .try_into()
        .map_err(|_| invalid_listing("unknown asset schema"))?;
    if schema != AssetSchema::Nia {
        return Err(invalid_listing("only NIA assets can be bought this way"));
    }
    let txid = tx.compute_txid().to_string();
    let witness_id = RgbTxid::from_str(&txid).map_err(|_| Error::InvalidTxid)?;
    let paying: Vec<&WitnessBundle> = consignment
        .bundles
        .iter()
        .filter(|b| b.witness_id() == witness_id)
        .collect();
    if paying.len() != 1
        || paying[0].tx.output != tx.output
        || paying[0].tx.input.len() != tx.input.len()
    {
        return Err(invalid_listing(
            "the consignment does not carry the final TX",
        ));
    }
    let (assigned, other) = assigned_to_vout(&consignment, witness_id, PRESIGNED_SEAL_VOUT);
    if other {
        return Err(invalid_listing("the seal gets other rights than the asset"));
    }
    if assigned != u128::from(amount) {
        return Err(invalid_listing(format!(
            "the seal gets {assigned} of the asset, not {amount}"
        )));
    }

    let chain_net: ChainNet = bitcoin_network.into();
    let mut cache = HashMap::new();
    for bw in consignment.bundled_witnesses() {
        cache.insert(
            bw.witness_id(),
            WitnessStatus::Resolved(bw.tx.clone(), WitnessOrd::Tentative),
        );
    }
    let fallback = PreFetchResolver::new(cache, chain_net);
    let resolver = OffchainResolverWasm {
        witness_id: Some(witness_id),
        consignment: &consignment,
        fallback: &fallback,
    };
    let validation_config = ValidationConfig {
        chain_net,
        ..Default::default()
    };
    let valid = consignment
        .clone()
        .validate(&schema.schema_rules(), &resolver, &validation_config)
        .map_err(|e| invalid_listing(format!("the consignment is not valid: {e}")))?;
    Ok(PresignedConsignmentInfo {
        asset_id: contract_id,
        amount,
        txid,
        warnings: valid
            .validation_status()
            .warnings
            .iter()
            .map(|w| w.to_string())
            .collect(),
    })
}

/// Whether an output can be listed for `amount` of `asset_id`, from what the database knows of it
/// (`allocations`) and what the RGB state assigns to it (`contracts` assigning anything to it,
/// `states` of `asset_id` on it): exactly `amount` of the asset and nothing else, settled. Anything
/// else on the output (another asset, another right of the asset, a pending transfer) would go to
/// the buyer with the sale.
pub(crate) fn check_listable(
    asset_id: &str,
    amount: u64,
    allocations: &[LocalRgbAllocation],
    contracts: &BTreeSet<ContractId>,
    states: &[(Opout, AllocatedState)],
) -> Result<(), Error> {
    if allocations.is_empty()
        || allocations
            .iter()
            .any(|a| a.asset_id.as_deref() != Some(asset_id) || !a.settled() || a.txo_spent)
    {
        return Err(refused(
            "that output also holds other assets or pending transfers: move the tokens to their own output first",
        ));
    }
    if contracts.len() != 1 || contracts.iter().any(|c| c.to_string() != asset_id) {
        return Err(refused(
            "that output also holds other assets: move the tokens to their own output first",
        ));
    }
    let mut held = 0u128;
    for (opout, state) in states {
        if opout.ty != OS_ASSET {
            return Err(refused(
                "that output also holds another right of the asset: move the tokens to their own output first",
            ));
        }
        match state {
            AllocatedState::Amount(a) => held += u128::from(a.as_u64()),
            _ => {
                return Err(refused(
                    "that output holds state of another kind than the asset's",
                ));
            }
        }
    }
    if held != u128::from(amount) {
        return Err(refused(format!(
            "that output holds {held}, not {amount}: move exactly the amount to sell to its own output first"
        )));
    }
    Ok(())
}

impl Wallet {
    /// Sign the seller's input of a listing template `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY`.
    /// Input 0 is only a placeholder: it is left out of the signing (its details cleared) and put
    /// back after. The seller's input is signed from its witness UTXO, which a taproot signature
    /// commits to.
    pub(crate) fn sign_presigned_template(
        &self,
        psbt: &mut Psbt,
        seller_utxo: TxOut,
    ) -> Result<(), Error> {
        if !seller_utxo.script_pubkey.is_p2tr() {
            return Err(refused(
                "that output is not a taproot output: move the tokens to a new output first",
            ));
        }
        let s = PRESIGNED_SELLER_INDEX;
        psbt.inputs[PRESIGNED_PLACEHOLDER_INDEX] = Default::default();
        psbt.inputs[s].non_witness_utxo = None;
        psbt.inputs[s].witness_utxo = Some(seller_utxo.clone());
        psbt.inputs[s].sighash_type = Some(PsbtSighashType::from(
            TapSighashType::SinglePlusAnyoneCanPay,
        ));
        let sign_options = SignOptions {
            allow_all_sighashes: true,
            trust_witness_utxo: true,
            ..Default::default()
        };
        self._sign_psbt(psbt, Some(sign_options))?;
        let witness = psbt.inputs[s]
            .final_script_witness
            .clone()
            .ok_or_else(|| refused("the wallet could not sign its output"))?;
        // the placeholder carries a zero-value unspendable UTXO, as the shared layout expects
        psbt.inputs[PRESIGNED_PLACEHOLDER_INDEX].witness_utxo = Some(TxOut {
            value: BdkAmount::ZERO,
            script_pubkey: nums_p2tr(),
        });
        check_seller_signature(&psbt.unsigned_tx, s, &seller_utxo, &witness)
            .map_err(|e| refused(format!("own signature check failed: {e}")))
    }

    /// The pre-signed sales this wallet listed, newest first.
    pub fn list_presigned_offers(&self) -> Vec<PresignedOffer> {
        let mut offers = self.database.iter_presigned_offers();
        offers.sort_by_key(|o| std::cmp::Reverse(o.created_at));
        offers
    }

    /// The pre-signed sale of the output `seller_outpoint` ("txid:vout"), if this wallet listed
    /// one.
    pub fn get_presigned_offer(&self, seller_outpoint: String) -> Option<PresignedOffer> {
        let op = parse_outpoint(&seller_outpoint).ok()?.to_string();
        self.database
            .iter_presigned_offers()
            .into_iter()
            .find(|o| o.seller_outpoint == op)
    }

    /// Outputs no send, change or receive may use: the outputs of live offers and those set with
    /// [`Wallet::set_reserved_outpoints`].
    pub fn reserved_outpoints(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = self.database.presigned_reserved().into_iter().collect();
        out.extend(
            self.database
                .iter_presigned_offers()
                .into_iter()
                .filter(|o| o.status.live())
                .map(|o| o.seller_outpoint),
        );
        out.into_iter().collect()
    }

    /// Reserve these outputs ("txid:vout") besides those of live offers, replacing the outputs set
    /// before: no send, change or receive uses them. The list is saved with the wallet.
    pub fn set_reserved_outpoints(&self, outpoints: Vec<String>) -> Result<(), Error> {
        let mut set = BTreeSet::new();
        for o in &outpoints {
            set.insert(parse_outpoint(o)?.to_string());
        }
        let cp = self.shared_checkpoint("set_reserved_outpoints");
        self.database
            .set_presigned_reserved(set.into_iter().collect());
        let res = self.update_backup_info(false).map(|_| ());
        self.commit_shared(cp, res)
    }

    /// The outputs reserved for pre-signed sales and by the caller. With `spendable_cancelling`,
    /// those of offers being cancelled are left out (a send may spend them).
    pub(crate) fn presigned_reserved_outpoints(&self, spendable_cancelling: bool) -> Vec<Outpoint> {
        let mut out: Vec<Outpoint> = self
            .database
            .presigned_reserved()
            .iter()
            .filter_map(|o| parse_outpoint(o).ok())
            .collect();
        out.extend(
            self.database
                .iter_presigned_offers()
                .into_iter()
                .filter(|o| match o.status {
                    PresignedOfferStatus::Open => true,
                    PresignedOfferStatus::Cancelling => !spendable_cancelling,
                    _ => false,
                })
                .filter_map(|o| parse_outpoint(&o.seller_outpoint).ok()),
        );
        out
    }

    /// Ask to cancel the open offer of `seller_outpoint`: its output stays out of change and
    /// receives, and the next send of the asset may spend it (send the tokens to this wallet to
    /// cancel the offer). A buyer can still take the offer until that send confirms.
    pub fn cancel_presigned_offer(&self, seller_outpoint: String) -> Result<PresignedOffer, Error> {
        let mut offer = self
            .get_presigned_offer(seller_outpoint)
            .ok_or_else(|| refused("no offer of this wallet on that output"))?;
        if offer.status != PresignedOfferStatus::Open {
            return Err(refused(format!("the offer is {:?}", offer.status)));
        }
        let cp = self.shared_checkpoint("cancel_presigned_offer");
        offer.status = PresignedOfferStatus::Cancelling;
        self.database.upsert_presigned_offer(offer.clone());
        let res = self.update_backup_info(false).map(|_| offer);
        self.commit_shared(cp, res)
    }

    /// The witness receives of pre-signed purchases (their recipient IDs).
    pub fn presigned_receives(&self) -> Vec<String> {
        self.database.presigned_receives()
    }

    /// Mark these witness receives (recipient IDs) as the receives of pre-signed purchases,
    /// replacing the list set before. The seal of such a purchase was made by the seller before
    /// the buyer existed, so its blinding is not the one derived from the keys of both parties: the
    /// receive accepts the seal paying its script whatever its blinding, takes its consignment
    /// only from [`Wallet::accept_presigned_receive`] (never from a proxy), and must get exactly
    /// the amount it requests. The list is saved with the wallet.
    pub fn set_presigned_receives(&self, recipient_ids: Vec<String>) -> Result<(), Error> {
        let mut set = BTreeSet::new();
        for r in recipient_ids {
            script_buf_from_recipient_id(r.clone())?
                .ok_or_else(|| refused("a pre-signed purchase is received on a witness seal"))?;
            set.insert(r);
        }
        let cp = self.shared_checkpoint("set_presigned_receives");
        self.database
            .set_presigned_receives(set.into_iter().collect());
        let res = self.update_backup_info(false).map(|_| ());
        self.commit_shared(cp, res)
    }

    pub(crate) fn is_presigned_receive(&self, recipient_id: &str) -> bool {
        self.database
            .presigned_receives()
            .iter()
            .any(|r| r == recipient_id)
    }

    /// [`presigned_listing_info`], also refusing a listing whose seller output is this wallet's: a
    /// market could otherwise make the buyer sign its own coin as the seller's.
    pub fn check_presigned_listing(&self, psbt: String) -> Result<PresignedInfo, Error> {
        let info = presigned_listing_info(&psbt)?;
        let seller_script = script_from_hex(&info.seller_script)?;
        let seller_op = parse_outpoint(&info.seller_outpoint)?;
        if self.bdk_wallet.is_mine(seller_script) || self.database.get_txo(&seller_op)?.is_some() {
            return Err(invalid_listing("the seller's output is this wallet's"));
        }
        Ok(info)
    }
}

#[cfg(all(test, feature = "esplora", not(target_arch = "wasm32")))]
pub(crate) mod tests {
    use super::*;
    use crate::keys::generate_keys;
    use crate::wallet::offline::test_wallet::make_test_wallet_with_keys;
    use amplify::confinement::NonEmptyOrdMap;
    use bdk_wallet::bitcoin::key::{Keypair, TapTweak};
    use bdk_wallet::bitcoin::secp256k1::SecretKey;
    use rgbstd::RevealedValue;
    use rgbstd::rgbcore::commit_verify::mpc;
    use rgbstd::rgbcore::dbc::Anchor;
    use rgbstd::rgbcore::dbc::opret::OpretProof;
    use rgbstd::txout::BlindSeal;

    pub(crate) fn p2tr(byte: u8) -> ScriptBuf {
        script_from_hex(&format!("5120{}", format!("{byte:02x}").repeat(32))).unwrap()
    }

    fn hex(tx: &BdkTransaction) -> String {
        serialize_hex(tx)
    }

    /// A listing the way `presign_sale` makes one, from a seller key of its own: a NIA token whose
    /// genesis puts `amount` on the seller's output `{tag}…:1`, moved to output 2 by the template.
    pub(crate) struct Listing {
        pub(crate) template: String,
        pub(crate) consignment: Vec<u8>,
        pub(crate) asset_id: String,
        // read by the browser tests only
        #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
        pub(crate) amount: u64,
        pub(crate) seller_prev: TxOut,
        pub(crate) payout: ScriptBuf,
    }

    fn commit(contract_id: ContractId, bundle: &TransitionBundle) -> (ScriptBuf, Anchor<DbcProof>) {
        let protocol: mpc::ProtocolId = contract_id.into();
        let tree = mpc::MerkleTree::try_commit(&mpc::MultiSource {
            min_depth: mpc::MPC_MINIMAL_DEPTH,
            messages: Confined::from_checked(
                bmap! { protocol => mpc::Message::from(bundle.bundle_id()) },
            ),
            static_entropy: None,
        })
        .unwrap();
        let script = ScriptBuf::new_op_return(tree.commit_id().to_byte_array());
        let mpc_proof = mpc::MerkleBlock::from(tree)
            .to_merkle_proof(protocol)
            .unwrap();
        (
            script,
            Anchor {
                mpc_proof,
                dbc_proof: DbcProof::Opret(OpretProof::default()),
            },
        )
    }

    /// `to_vout`: where the transition puts the tokens (the seal is output 2).
    pub(crate) fn listing_with(amount: u64, price: u64, tag: u8, to_vout: u32) -> Listing {
        let secp = Secp256k1::new();
        let mut stock = crate::utils::MemStock::default();
        stock
            .import_schema_definition(NonInflatableAsset::schema_definition())
            .unwrap();
        let spec = AssetSpec {
            ticker: Ticker::try_from("PSGT".to_string()).unwrap(),
            name: Name::try_from("Presigned Test".to_string()).unwrap(),
            details: None,
            precision: Precision::try_from(0u8).unwrap(),
        };
        let terms = ContractTerms {
            text: RicardianContract::default(),
            media: None,
        };
        let total = amount;
        let seller_op =
            OutPoint::from_str(&format!("{}:1", format!("{tag:02x}").repeat(32))).unwrap();
        let seal_txid = RgbTxid::from_str(&seller_op.txid.to_string()).unwrap();
        let builder = ContractBuilder::with(
            Identity::default(),
            NonInflatableAsset::schema_rules(),
            ChainNet::from(BitcoinNetwork::Regtest),
        )
        .add_global_state("spec", spec)
        .unwrap()
        .add_global_state("terms", terms)
        .unwrap()
        .add_global_state("issuedSupply", Amount::from(total))
        .unwrap()
        .add_fungible_state(
            "assetOwner",
            BlindSeal::new_random(seal_txid, seller_op.vout),
            amount,
        )
        .unwrap();
        let contract = builder.issue_contract().unwrap();
        let contract_id = contract.contract_id();
        let genesis = contract.genesis.clone();
        let version = contract.version;
        stock.import_contract(contract, &DumbResolver).unwrap();
        let genesis_id = genesis.id();

        let mut tb = stock.transition_builder(contract_id, "transfer").unwrap();
        let mut input_map = vec![];
        for (no, a) in genesis
            .assignments
            .get(&OS_ASSET)
            .unwrap()
            .as_fungible()
            .iter()
            .enumerate()
        {
            let opout = Opout::new(genesis_id, OS_ASSET, no as u16);
            tb = tb
                .add_input(
                    opout,
                    AllocatedState::Amount(RevealedValue::new(Amount::from(a.state.as_u64()))),
                )
                .unwrap();
            input_map.push(opout);
        }
        let transition = tb
            .add_fungible_state("assetOwner", GraphSeal::new_random_vout(to_vout), total)
            .unwrap()
            .complete_transition()
            .unwrap();
        let opid = transition.id();
        let bundle = TransitionBundle {
            input_map: NonEmptyOrdMap::try_from(
                input_map
                    .into_iter()
                    .map(|o| (o, opid))
                    .collect::<BTreeMap<_, _>>(),
            )
            .unwrap(),
            known_transitions: NonEmptyVec::with(KnownTransition { opid, transition }),
        };
        let (opret, anchor) = commit(contract_id, &bundle);

        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[tag; 32]).unwrap());
        let (xonly, _) = kp.x_only_public_key();
        let seller_prev = TxOut {
            value: BdkAmount::from_sat(1000),
            script_pubkey: ScriptBuf::new_p2tr(&secp, xonly, None),
        };
        let payout = p2tr(tag.wrapping_add(1));
        let mut psbt =
            build_template(seller_op, seller_prev.clone(), payout.clone(), price).unwrap();
        psbt.unsigned_tx.output[0].script_pubkey = opret;
        let tx = psbt.unsigned_tx.clone();
        let hash = SighashCache::new(&tx)
            .taproot_key_spend_signature_hash(
                1,
                &Prevouts::One(1, &seller_prev),
                TapSighashType::SinglePlusAnyoneCanPay,
            )
            .unwrap();
        let sig = secp.sign_schnorr_no_aux_rand(
            &Message::from_digest(hash.to_byte_array()),
            &kp.tap_tweak(&secp, None).to_keypair(),
        );
        let mut s = sig.as_ref().to_vec();
        s.push(TapSighashType::SinglePlusAnyoneCanPay as u8);
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: BdkAmount::ZERO,
            script_pubkey: nums_p2tr(),
        });
        psbt.inputs[1].final_script_witness = Some(Witness::from_slice(&[s]));

        let consignment = RgbTransfer {
            version,
            transfer: true,
            genesis,
            bundles: Confined::try_from(vec![WitnessBundle {
                tx,
                spv_proof: None,
                anchor,
                bundle,
            }])
            .unwrap(),
        };
        let mut bytes = vec![];
        consignment.save(&mut bytes).unwrap();
        Listing {
            template: psbt.to_string(),
            consignment: bytes,
            asset_id: contract_id.to_string(),
            amount: total,
            seller_prev,
            payout,
        }
    }

    pub(crate) fn listing(amount: u64, price: u64, tag: u8) -> Listing {
        listing_with(amount, price, tag, PRESIGNED_SEAL_VOUT)
    }

    fn buyer_inputs() -> Vec<PresignedInput> {
        let script = p2tr(0x22).to_hex_string();
        vec![
            PresignedInput {
                outpoint: format!("{}:0", "cd".repeat(32)),
                sats: 60_000,
                script: script.clone(),
                tx: None,
            },
            PresignedInput {
                outpoint: format!("{}:3", "ce".repeat(32)),
                sats: 40_000,
                script,
                tx: None,
            },
        ]
    }

    fn seal() -> String {
        p2tr(0x33).to_hex_string()
    }

    /// The buyer's PSBT with a dummy witness on its inputs, as a TX.
    fn signed_buy(l: &Listing) -> (Psbt, BdkTransaction) {
        let change = PresignedOutput {
            script: p2tr(0x22).to_hex_string(),
            sats: 100_000 + 1000 - (1000 + 20_000) - PRESIGNED_SEAL_SATS - 500,
        };
        let psbt = Psbt::from_str(
            &presigned_buy_psbt(&l.template, buyer_inputs(), &seal(), vec![change], None).unwrap(),
        )
        .unwrap();
        let mut tx = psbt.unsigned_tx.clone();
        for (i, inp) in psbt.inputs.iter().enumerate() {
            tx.input[i].witness = inp
                .final_script_witness
                .clone()
                .unwrap_or_else(|| Witness::from_slice(&[vec![1u8; 64]]));
        }
        (psbt, tx)
    }

    #[test]
    fn listing_info_reads_the_template() {
        let l = listing(700, 20_000, 0xa0);
        let info = presigned_listing_info(&l.template).unwrap();
        assert_eq!(info.price_sats, 20_000);
        assert_eq!(info.seller_sats, 1000);
        assert_eq!(info.payout_sats, 21_000);
        assert_eq!(info.payout_script, l.payout.to_hex_string());
        assert_eq!(info.seller_outpoint, format!("{}:1", "a0".repeat(32)));
    }

    #[test]
    fn listing_info_refuses_tampered_templates() {
        let l = listing(700, 20_000, 0xa1);
        let p = Psbt::from_str(&l.template).unwrap();
        let tamper = |f: &dyn Fn(&mut Psbt)| {
            let mut q = p.clone();
            f(&mut q);
            presigned_listing_info(&q.to_string()).unwrap_err()
        };
        // changed price (payout value): the signature breaks
        tamper(&|q| q.unsigned_tx.output[1].value = BdkAmount::from_sat(30_000));
        // changed payout address
        tamper(&|q| q.unsigned_tx.output[1].script_pubkey = p2tr(0x77));
        // another seller input
        tamper(&|q| {
            q.unsigned_tx.input[1].previous_output.vout = 7;
        });
        // the seller's amount differs from the signed one
        tamper(&|q| q.inputs[1].witness_utxo.as_mut().unwrap().value = BdkAmount::from_sat(999));
        // no signature
        tamper(&|q| q.inputs[1].final_script_witness = None);
        // the seal is not 330 sats
        tamper(&|q| q.unsigned_tx.output[2].value = BdkAmount::from_sat(1000));
        // a second OP_RETURN
        tamper(&|q| q.unsigned_tx.output[2].script_pubkey = ScriptBuf::new_op_return([1u8; 32]));
        // a lock time
        tamper(&|q| q.unsigned_tx.lock_time = LockTime::from_height(100).unwrap());
        // a signature with another sighash type
        tamper(&|q| {
            let w = q.inputs[1].final_script_witness.clone().unwrap();
            let mut sig = w.nth(0).unwrap().to_vec();
            sig[64] = TapSighashType::AllPlusAnyoneCanPay as u8;
            q.inputs[1].final_script_witness = Some(Witness::from_slice(&[sig]));
        });
        // the buyer's seal changed in the template is fine for the signature (SIGHASH_SINGLE), but
        // a fourth output isn't a template
        tamper(&|q| {
            q.unsigned_tx.output.push(TxOut {
                value: BdkAmount::from_sat(1000),
                script_pubkey: p2tr(0x55),
            });
            q.outputs.push(Default::default());
        });
    }

    #[test]
    fn buy_psbt_keeps_the_seller_part() {
        let l = listing(700, 20_000, 0xa2);
        let (psbt, tx) = signed_buy(&l);
        let t = Psbt::from_str(&l.template).unwrap();
        assert_eq!(psbt.unsigned_tx.input.len(), 3);
        assert_eq!(
            psbt.unsigned_tx.input[0].previous_output.to_string(),
            buyer_inputs()[0].outpoint
        );
        assert_eq!(
            psbt.unsigned_tx.input[1].previous_output,
            t.unsigned_tx.input[1].previous_output
        );
        assert_eq!(
            psbt.unsigned_tx.input[2].previous_output.to_string(),
            buyer_inputs()[1].outpoint
        );
        assert_eq!(psbt.unsigned_tx.output[0], t.unsigned_tx.output[0]);
        assert_eq!(psbt.unsigned_tx.output[1], t.unsigned_tx.output[1]);
        assert_eq!(
            psbt.unsigned_tx.output[2].script_pubkey,
            script_from_hex(&seal()).unwrap()
        );
        assert!(
            psbt.unsigned_tx
                .input
                .iter()
                .all(|i| i.sequence == Sequence::MAX)
        );
        let txid = check_presigned_final(&l.template, &hex(&tx), &seal()).unwrap();
        assert_eq!(txid, psbt.unsigned_tx.compute_txid().to_string());
    }

    #[test]
    fn buy_psbt_refusals() {
        let l = listing(700, 20_000, 0xa3);
        // paying with the seller's own output
        let mut ins = buyer_inputs();
        ins[1].outpoint = format!("{}:1", "a3".repeat(32));
        assert!(presigned_buy_psbt(&l.template, ins, &seal(), vec![], None).is_err());
        // not enough to pay
        let mut ins = buyer_inputs();
        ins.truncate(1);
        ins[0].sats = 10_000;
        assert!(presigned_buy_psbt(&l.template, ins, &seal(), vec![], None).is_err());
        // a seal that isn't taproot
        let wpkh = format!("0014{}", "44".repeat(20));
        assert!(presigned_buy_psbt(&l.template, buyer_inputs(), &wpkh, vec![], None).is_err());
        // a seller TX that doesn't match the signed output
        let other = BdkTransaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![txin(placeholder_outpoint())],
            output: vec![l.seller_prev.clone()],
        };
        assert!(
            presigned_buy_psbt(
                &l.template,
                buyer_inputs(),
                &seal(),
                vec![],
                Some(hex(&other))
            )
            .is_err()
        );
    }

    #[test]
    fn final_check_refuses_tampered_txs() {
        let l = listing(700, 20_000, 0xa4);
        let (_, tx) = signed_buy(&l);
        let check = |t: &BdkTransaction| check_presigned_final(&l.template, &hex(t), &seal());
        assert!(check(&tx).is_ok());
        let tamper = |f: &dyn Fn(&mut BdkTransaction)| {
            let mut t = tx.clone();
            f(&mut t);
            check(&t).unwrap_err()
        };
        tamper(&|t| t.output[1].value = BdkAmount::from_sat(20_999));
        tamper(&|t| t.output[1].script_pubkey = p2tr(0x99));
        tamper(&|t| t.output[0].script_pubkey = ScriptBuf::new_op_return([7u8; 32]));
        tamper(&|t| t.output[2].script_pubkey = p2tr(0x98));
        tamper(&|t| t.output[2].value = BdkAmount::from_sat(331));
        tamper(&|t| t.input.swap(1, 2));
        tamper(&|t| t.input[1].sequence = Sequence::ENABLE_RBF_NO_LOCKTIME);
        tamper(&|t| t.input[1].witness = Witness::from_slice(&[vec![2u8; 65]]));
        tamper(&|t| {
            t.output.push(TxOut {
                value: BdkAmount::ZERO,
                script_pubkey: ScriptBuf::new_op_return([1u8; 32]),
            })
        });
        tamper(&|t| t.lock_time = LockTime::from_height(1).unwrap());
        // the seal must pay the buyer's script
        assert!(
            check_presigned_final(&l.template, &hex(&tx), &p2tr(0x22).to_hex_string()).is_err()
        );
    }

    #[test]
    fn consignment_rebinds_to_the_final_tx() {
        let l = listing(700, 20_000, 0xa5);
        let info = presigned_listing_info(&l.template).unwrap();
        let t = Psbt::from_str(&l.template).unwrap();
        // the listing's own consignment is valid for its template
        let own = check_presigned_consignment(
            &l.consignment,
            &hex(&t.unsigned_tx),
            &l.asset_id,
            700,
            BitcoinNetwork::Regtest,
        )
        .unwrap();
        assert_eq!(own.amount, 700);

        let (psbt, tx) = signed_buy(&l);
        // re-bound to the unsigned final TX (before signing) and to the signed one
        for final_tx in [psbt.unsigned_tx.clone(), tx.clone()] {
            let done = complete_presigned_consignment(
                &l.consignment,
                &info.template_txid,
                &hex(&final_tx),
            )
            .unwrap();
            let v = check_presigned_consignment(
                &done,
                &hex(&final_tx),
                &l.asset_id,
                700,
                BitcoinNetwork::Regtest,
            )
            .unwrap();
            assert_eq!(v.txid, tx.compute_txid().to_string());
        }
        // the template's consignment is not valid for the final TX
        assert!(
            check_presigned_consignment(
                &l.consignment,
                &hex(&tx),
                &l.asset_id,
                700,
                BitcoinNetwork::Regtest
            )
            .is_err()
        );
    }

    #[test]
    fn consignment_tamper_cases() {
        let l = listing(700, 20_000, 0xa6);
        let info = presigned_listing_info(&l.template).unwrap();
        let (_, tx) = signed_buy(&l);
        let done =
            complete_presigned_consignment(&l.consignment, &info.template_txid, &hex(&tx)).unwrap();
        let check = |c: &[u8], t: &BdkTransaction, asset: &str, amount: u64| {
            check_presigned_consignment(c, &hex(t), asset, amount, BitcoinNetwork::Regtest)
        };
        assert!(check(&done, &tx, &l.asset_id, 700).is_ok());
        // another amount than the page showed
        assert!(check(&done, &tx, &l.asset_id, 701).is_err());
        assert!(check(&done, &tx, &l.asset_id, 699).is_err());
        // another asset than the page showed
        let other = listing(700, 20_000, 0xb6);
        assert!(check(&done, &tx, &other.asset_id, 700).is_err());
        // another listing's consignment
        assert!(check(&other.consignment, &tx, &other.asset_id, 700).is_err());
        // a final TX whose commitment differs cannot take the consignment
        let mut bad = tx.clone();
        bad.output[0].script_pubkey = ScriptBuf::new_op_return([7u8; 32]);
        assert!(
            complete_presigned_consignment(&l.consignment, &info.template_txid, &hex(&bad))
                .is_err()
        );
        // a consignment edited to carry that TX is invalid
        let mut c = RgbTransfer::load(&done[..]).unwrap();
        for wb in c.bundles.iter_mut() {
            wb.tx = bad.clone();
        }
        let mut edited = vec![];
        c.save(&mut edited).unwrap();
        assert!(check(&edited, &bad, &l.asset_id, 700).is_err());
        // a final TX that doesn't spend the seller's output: the seal isn't closed
        let mut unspent = tx.clone();
        unspent.input[1].previous_output.vout = 9;
        let c2 =
            complete_presigned_consignment(&l.consignment, &info.template_txid, &hex(&unspent))
                .unwrap();
        assert!(check(&c2, &unspent, &l.asset_id, 700).is_err());
        // garbage
        assert!(check(b"not a consignment", &tx, &l.asset_id, 700).is_err());
    }

    #[test]
    fn consignment_paying_another_output_is_refused() {
        // the transition gives the tokens to output 1 (the seller's payout), not to the seal
        let l = listing_with(700, 20_000, 0xa7, 1);
        let info = presigned_listing_info(&l.template).unwrap();
        let (_, tx) = signed_buy(&l);
        let done =
            complete_presigned_consignment(&l.consignment, &info.template_txid, &hex(&tx)).unwrap();
        let err = check_presigned_consignment(
            &done,
            &hex(&tx),
            &l.asset_id,
            700,
            BitcoinNetwork::Regtest,
        )
        .unwrap_err();
        assert!(err.to_string().contains("the seal gets 0"), "{err}");
    }

    #[test]
    fn seller_signs_the_template_and_the_buyer_reads_it() {
        let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
        let mut wallet = make_test_wallet_with_keys(keys);
        let script = wallet
            ._get_new_address(KeychainKind::External)
            .unwrap()
            .script_pubkey();
        let funding = BdkTransaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![txin(OutPoint::new(Txid::from_byte_array([9; 32]), 0))],
            output: vec![TxOut {
                value: BdkAmount::from_sat(1000),
                script_pubkey: script,
            }],
        };
        wallet
            .bdk_wallet
            .apply_unconfirmed_txs([(funding.clone(), 1)]);
        let op = OutPoint::new(funding.compute_txid(), 0);
        let payout = wallet
            ._get_new_address(KeychainKind::Internal)
            .unwrap()
            .script_pubkey();
        let mut psbt =
            build_template(op, funding.output[0].clone(), payout.clone(), 5_000).unwrap();
        psbt.unsigned_tx.output[0].script_pubkey = ScriptBuf::new_op_return([3u8; 32]);
        wallet
            .sign_presigned_template(&mut psbt, funding.output[0].clone())
            .unwrap();
        let info = presigned_listing_info(&psbt.to_string()).unwrap();
        assert_eq!(info.price_sats, 5_000);
        assert_eq!(info.payout_script, payout.to_hex_string());
        // the buyer must not be the seller
        assert!(wallet.check_presigned_listing(psbt.to_string()).is_err());
        let other = make_test_wallet_with_keys(generate_keys(
            BitcoinNetwork::Regtest,
            WitnessVersion::Taproot,
        ));
        assert!(other.check_presigned_listing(psbt.to_string()).is_ok());
        // a non-taproot seller output is refused
        let wpkh = TxOut {
            value: BdkAmount::from_sat(1000),
            script_pubkey: script_from_hex(&format!("0014{}", "44".repeat(20))).unwrap(),
        };
        let mut p2 = build_template(op, wpkh.clone(), payout, 5_000).unwrap();
        assert!(wallet.sign_presigned_template(&mut p2, wpkh).is_err());
    }

    #[test]
    fn offers_and_reservations_are_saved_with_the_db() {
        let wallet = make_test_wallet_with_keys(generate_keys(
            BitcoinNetwork::Regtest,
            WitnessVersion::Taproot,
        ));
        let open = format!("{}:1", "aa".repeat(32));
        let manual = format!("{}:2", "bb".repeat(32));
        let offer = PresignedOffer {
            seller_outpoint: open.clone(),
            asset_id: s!("rgb:asset"),
            amount: 5,
            price_sats: 1000,
            seller_sats: 1000,
            payout_script: p2tr(1).to_hex_string(),
            payout_sats: 2000,
            template_txid: "cc".repeat(32),
            psbt: s!("psbt"),
            consignment: s!("Y29uc2lnbm1lbnQ="),
            created_at: 1,
            status: PresignedOfferStatus::Open,
            spending_txid: None,
            media: BTreeMap::new(),
        };
        wallet.database.upsert_presigned_offer(offer.clone());
        wallet.set_reserved_outpoints(vec![manual.clone()]).unwrap();
        assert!(wallet.set_reserved_outpoints(vec![s!("nope")]).is_err());
        assert_eq!(
            wallet.reserved_outpoints(),
            vec![open.clone(), manual.clone()]
        );
        let blocked: Vec<String> = wallet
            .presigned_reserved_outpoints(true)
            .iter()
            .map(|o| o.to_string())
            .collect();
        assert_eq!(blocked.len(), 2);

        // cancelling: a send may spend it, change and receives still may not
        wallet.cancel_presigned_offer(open.clone()).unwrap();
        assert!(wallet.cancel_presigned_offer(open.clone()).is_err());
        assert_eq!(wallet.presigned_reserved_outpoints(true).len(), 1);
        assert_eq!(wallet.presigned_reserved_outpoints(false).len(), 2);
        assert!(
            wallet
                .get_reserved_outpoints()
                .unwrap()
                .contains(&parse_outpoint(&open).unwrap())
        );

        // the DB, as snapshots and backups save it, keeps everything
        let json = serde_json::to_string(wallet.database.as_ref()).unwrap();
        let db: crate::database::memory_db::InMemoryDb = serde_json::from_str(&json).unwrap();
        assert_eq!(db.presigned_reserved(), vec![manual]);
        let offers = db.iter_presigned_offers();
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].status, PresignedOfferStatus::Cancelling);

        // a DB saved before offers existed loads with none
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("presigned_offers");
        obj.remove("presigned_reserved");
        obj.remove("presigned_receives");
        let old: crate::database::memory_db::InMemoryDb = serde_json::from_value(value).unwrap();
        assert!(old.iter_presigned_offers().is_empty());
        assert!(old.presigned_reserved().is_empty());
    }

    #[test]
    fn listable_outputs_hold_exactly_the_amount_of_one_asset() {
        let asset = listing(10, 1000, 0xc1).asset_id;
        let other = listing(10, 1000, 0xc2).asset_id;
        let cid = |a: &str| ContractId::from_str(a).unwrap();
        let alloc = |a: &str, status| LocalRgbAllocation {
            asset_id: Some(a.to_string()),
            assignment: Assignment::Fungible(10),
            status,
            incoming: true,
            txo_spent: false,
        };
        let opout = |ty, no| Opout::new(OpId::from([1u8; 32]), ty, no);
        let amount = |v: u64| AllocatedState::Amount(RevealedValue::new(Amount::from(v)));
        let one = BTreeSet::from([cid(&asset)]);
        let settled = [alloc(&asset, TransferStatus::Settled)];
        // exactly the amount, one allocation
        check_listable(
            &asset,
            10,
            &settled,
            &one,
            &[(opout(OS_ASSET, 0), amount(10))],
        )
        .unwrap();
        // two allocations of the asset making the amount are fine
        check_listable(
            &asset,
            10,
            &[
                alloc(&asset, TransferStatus::Settled),
                alloc(&asset, TransferStatus::Settled),
            ],
            &one,
            &[
                (opout(OS_ASSET, 0), amount(4)),
                (opout(OS_ASSET, 1), amount(6)),
            ],
        )
        .unwrap();
        // more or less than the amount
        assert!(
            check_listable(
                &asset,
                9,
                &settled,
                &one,
                &[(opout(OS_ASSET, 0), amount(10))]
            )
            .is_err()
        );
        assert!(
            check_listable(
                &asset,
                11,
                &settled,
                &one,
                &[(opout(OS_ASSET, 0), amount(10))]
            )
            .is_err()
        );
        // an output holding two assets
        let two = BTreeSet::from([cid(&asset), cid(&other)]);
        assert!(
            check_listable(
                &asset,
                10,
                &settled,
                &two,
                &[(opout(OS_ASSET, 0), amount(10))]
            )
            .is_err()
        );
        assert!(
            check_listable(
                &asset,
                10,
                &[
                    alloc(&asset, TransferStatus::Settled),
                    alloc(&other, TransferStatus::Settled)
                ],
                &one,
                &[(opout(OS_ASSET, 0), amount(10))]
            )
            .is_err()
        );
        // another asset than the one listed
        assert!(
            check_listable(
                &other,
                10,
                &settled,
                &one,
                &[(opout(OS_ASSET, 0), amount(10))]
            )
            .is_err()
        );
        // a pending transfer on it
        assert!(
            check_listable(
                &asset,
                10,
                &[alloc(&asset, TransferStatus::WaitingConfirmations)],
                &one,
                &[(opout(OS_ASSET, 0), amount(10))]
            )
            .is_err()
        );
        // another right of the asset on it (an inflation allowance)
        assert!(
            check_listable(
                &asset,
                10,
                &settled,
                &one,
                &[
                    (opout(OS_ASSET, 0), amount(10)),
                    (opout(OS_INFLATION, 1), amount(5))
                ]
            )
            .is_err()
        );
        // nothing known on it
        assert!(check_listable(&asset, 10, &[], &one, &[]).is_err());
    }

    #[test]
    fn listing_media_is_checked_against_the_contracts_digests() {
        let bytes = b"a picture".to_vec();
        let digest = hex::encode(sha256_digest(&bytes));
        let expected = BTreeSet::from([digest.clone()]);
        let good = BTreeMap::from([(digest.clone(), general_purpose::STANDARD.encode(&bytes))]);
        assert_eq!(
            check_presigned_media(&good, &expected).unwrap(),
            vec![(digest.clone(), bytes)]
        );
        // no media is fine: the asset is taken without it
        assert!(
            check_presigned_media(&BTreeMap::new(), &expected)
                .unwrap()
                .is_empty()
        );
        // a file that is not the contract's
        assert!(check_presigned_media(&good, &BTreeSet::new()).is_err());
        // a file that does not match its digest
        let wrong = BTreeMap::from([(digest.clone(), general_purpose::STANDARD.encode(b"other"))]);
        assert!(check_presigned_media(&wrong, &expected).is_err());
        let not_b64 = BTreeMap::from([(digest, s!("%%%"))]);
        assert!(check_presigned_media(&not_b64, &expected).is_err());
    }

    #[test]
    fn presigned_receives_take_witness_recipients_only() {
        let mut wallet = make_test_wallet_with_keys(generate_keys(
            BitcoinNetwork::Regtest,
            WitnessVersion::Taproot,
        ));
        let script = wallet
            ._get_new_address(KeychainKind::External)
            .unwrap()
            .script_pubkey();
        let rid = recipient_id_from_script_buf(script, BitcoinNetwork::Regtest);
        wallet.set_presigned_receives(vec![rid.clone()]).unwrap();
        assert!(wallet.is_presigned_receive(&rid));
        assert!(wallet.set_presigned_receives(vec![s!("bad")]).is_err());
        assert_eq!(wallet.presigned_receives(), vec![rid]);
    }
}
