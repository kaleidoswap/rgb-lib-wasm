//! Interactive RGB ↔ BTC swaps between two wallets ("pure P2P")
//!
//! The flow UniSat Wallet calls pure P2P and Masked Wallet implements as its `p2p*` calls: both
//! parties take turns online, a market relays their messages, one TX carries both legs.
//!
//! | step | who    | what                                                                      |
//! |------|--------|---------------------------------------------------------------------------|
//! | 1    | seller | lists one RGB output (the seal)                                           |
//! | 2    | buyer  | makes a blind receive (held, see below) and the draft PSBT                |
//! | 3    | seller | colours the draft, signs the seal input, posts the consignment            |
//! | 4    | buyer  | checks the held consignment against the draft and signs its inputs        |
//! | 5    | seller | registers the complete TX on its proxy and signs the commitment           |
//! | 6    | buyer  | checks the commitment, ACKs, gets the TX released and broadcasts it       |
//! | 7    | seller | sees the ACK and broadcasts (the normal sender refresh)                   |
//!
//! Draft layout: input 0 the seal, then the buyer's coins; output 0 an empty OP_RETURN (the
//! commitment), the price to the seller, an optional output back to the seller for the rest of
//! the seal's tokens (partial fill), the buyer's change. The buyer receives on a blinded seal.
//!
//! The commitment is an Ed25519 signature with the seller's operation key over the SHA-256 of
//! `rgb-buy-swap/commit/v1:{proxy_transfer_id}:{txid}:{buyer_signed_psbt_hash}`, where the hash is
//! the SHA-256 of the buyer-signed PSBT's bytes. The seller binds the first buyer PSBT for good.

use super::*;

use base64::{Engine as _, engine::general_purpose};
use bdk_wallet::bitcoin::{Sequence, Witness, consensus::serialize, hex::FromHex};

use crate::encryption::{sha256_digest, sign_ed25519, verify_ed25519, verifying_key_from_bytes};

/// Input of the seller's seal.
pub const SWAP_SEAL_INDEX: usize = 0;
/// Output of the RGB commitment.
pub const SWAP_COMMITMENT_VOUT: usize = 0;
/// Smallest output the seller accepts for the rest of a partial fill.
pub const SWAP_MIN_CHANGE_SATS: u64 = 330;

/// The commitment message format.
pub fn swap_commit_message(proxy_transfer_id: &str, txid: &str, buyer_psbt_hash: &str) -> String {
    format!("rgb-buy-swap/commit/v1:{proxy_transfer_id}:{txid}:{buyer_psbt_hash}")
}

/// Where a sale is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum SwapSaleStage {
    /// Coloured, nothing handed out: can be dropped locally
    Coloured,
    /// The seller's signature and the consignment are out: the buyer can complete the TX
    Published,
    /// The complete TX is registered on the seller's proxy and the commitment signed
    Committed,
    /// The TX went out (ACK seen or found on chain)
    Done,
    /// The seller asked to cancel after signing: the next send of the asset may spend the seal
    Cancelling,
    /// Dropped before anything was handed out, or the seal was spent another way
    Cancelled,
}

impl SwapSaleStage {
    /// Whether the seal is kept out of other operations.
    pub fn holds_seal(&self) -> bool {
        matches!(self, Self::Coloured | Self::Published | Self::Committed)
    }
}

/// A sale of this wallet in an interactive swap.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapSale {
    /// TXID of the swap TX (fixed once coloured)
    pub txid: String,
    /// The seller's seal, "txid:vout"
    pub seal_outpoint: String,
    /// Asset sold
    pub asset_id: String,
    /// Amount sold
    pub amount: u64,
    /// Amount on the seal
    pub seal_amount: u64,
    /// Price in sats
    pub price_sats: u64,
    /// Script the price is paid to (hex)
    pub payout_script: String,
    /// Output getting the rest of the seal's tokens
    pub change_vout: Option<u32>,
    /// The buyer's recipient ID
    pub recipient_id: String,
    /// Coloured PSBT, unsigned (base64)
    pub coloured_psbt: String,
    /// The coloured PSBT with the seal input signed (base64)
    pub maker_signed_psbt: Option<String>,
    /// Proxy transfer ID of the buyer's transfer
    pub proxy_transfer_id: Option<String>,
    /// The operation's public key (hex), which signs the commitment
    pub sender_public_key: Option<String>,
    /// SHA-256 (hex) of the buyer-signed PSBT bound by the commitment
    pub buyer_psbt_hash: Option<String>,
    /// The commitment (hex)
    pub commitment: Option<String>,
    /// Stage
    pub stage: SwapSaleStage,
    /// Creation time
    pub created_at: i64,
}

/// The seller's commitment to one buyer PSBT.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapCommit {
    /// Proxy transfer ID of the buyer's transfer
    pub proxy_transfer_id: String,
    /// TXID of the swap
    pub txid: String,
    /// SHA-256 (hex) of the buyer-signed PSBT's bytes
    pub buyer_signed_psbt_hash: String,
    /// Ed25519 signature (hex)
    pub commitment: String,
    /// Public key (hex) that made it
    pub sender_public_key: String,
}

/// A held receive of this wallet in an interactive swap.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapBuy {
    /// Recipient ID of the blind receive
    pub recipient_id: String,
    /// Asset bought
    pub asset_id: Option<String>,
    /// Amount bought
    pub amount: Option<u64>,
    /// Price in sats
    pub price_sats: Option<u64>,
    /// The draft this wallet built (base64)
    pub draft_psbt: Option<String>,
    /// TXID the buyer signed
    pub txid: Option<String>,
    /// SHA-256 (hex) of the buyer-signed PSBT
    pub buyer_psbt_hash: Option<String>,
    /// Commitment checked: the receive may be ACKed
    pub accepted: bool,
    /// What the held consignment delivers, once a refresh validated it
    pub received: Option<SwapReceiveInfo>,
    /// Creation time
    pub created_at: i64,
}

/// What the held consignment of a swap receive delivers, once validated.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapReceiveInfo {
    /// Recipient ID
    pub recipient_id: String,
    /// TXID the consignment is anchored to
    pub txid: String,
    /// Asset
    pub asset_id: String,
    /// Amount assigned to the receive's seal
    pub amount: u64,
    /// The sender's operation public key (hex)
    pub sender_public_key: String,
    /// Proxy transfer ID
    pub proxy_transfer_id: String,
}

pub(crate) fn swap_refused(what: impl fmt::Display) -> Error {
    Error::SwapRefused {
        details: what.to_string(),
    }
}

/// A PSBT given as hex or base64, with the bytes it was given as.
pub(crate) fn parse_psbt_bytes(s: &str) -> Result<(Psbt, Vec<u8>), Error> {
    let s = s.trim();
    let bytes = if s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Vec::<u8>::from_hex(s).map_err(|_| swap_refused("bad PSBT hex"))?
    } else {
        general_purpose::STANDARD
            .decode(s)
            .map_err(|_| swap_refused("bad PSBT encoding"))?
    };
    let psbt = Psbt::deserialize(&bytes).map_err(|_| swap_refused("bad PSBT"))?;
    Ok((psbt, bytes))
}

/// SHA-256 (hex) of a PSBT's bytes, as the commitment binds it.
pub fn swap_psbt_hash(psbt: &str) -> Result<String, Error> {
    Ok(hex::encode(sha256_digest(&parse_psbt_bytes(psbt)?.1)))
}

/// Sign the commitment.
pub(crate) fn sign_swap_commit(
    sk: &ed25519_dalek::SigningKey,
    proxy_transfer_id: &str,
    txid: &str,
    buyer_psbt_hash: &str,
) -> String {
    let msg = swap_commit_message(proxy_transfer_id, txid, buyer_psbt_hash);
    hex::encode(sign_ed25519(sk, &sha256_digest(msg.as_bytes())))
}

/// Check a commitment.
pub fn verify_swap_commit(
    sender_public_key: &str,
    commitment: &str,
    proxy_transfer_id: &str,
    txid: &str,
    buyer_psbt_hash: &str,
) -> bool {
    let (Ok(pk), Ok(sig)) = (hex::decode(sender_public_key), hex::decode(commitment)) else {
        return false;
    };
    let Ok(vk) = verifying_key_from_bytes(&pk) else {
        return false;
    };
    let msg = swap_commit_message(proxy_transfer_id, txid, buyer_psbt_hash);
    verify_ed25519(&vk, &sha256_digest(msg.as_bytes()), &sig)
}

/// What the seller knows of its side of a draft.
pub(crate) struct SellerSide<'a> {
    pub(crate) seal: OutPoint,
    pub(crate) seal_txout: &'a TxOut,
    pub(crate) payout: &'a ScriptBuf,
    pub(crate) price_sats: u64,
    pub(crate) partial: bool,
}

/// Check the draft from the seller's side; return the output getting the rest of the tokens.
/// `is_mine` tells this wallet's scripts.
pub(crate) fn check_swap_draft(
    draft: &Psbt,
    side: &SellerSide,
    is_mine: impl Fn(&ScriptBuf) -> bool,
    is_own_outpoint: impl Fn(&OutPoint) -> bool,
) -> Result<Option<u32>, Error> {
    let tx = &draft.unsigned_tx;
    if tx.input.is_empty() || tx.input[SWAP_SEAL_INDEX].previous_output != side.seal {
        return Err(swap_refused("input 0 is not the listed output"));
    }
    if tx.input.len() < 2 {
        return Err(swap_refused("the draft has no buyer input"));
    }
    if draft.inputs.len() != tx.input.len() || draft.outputs.len() != tx.output.len() {
        return Err(swap_refused("malformed PSBT"));
    }
    if tx
        .input
        .iter()
        .skip(1)
        .any(|i| is_own_outpoint(&i.previous_output))
    {
        return Err(swap_refused(
            "the draft spends another output of this wallet",
        ));
    }
    if let Some(wu) = &draft.inputs[SWAP_SEAL_INDEX].witness_utxo
        && wu != side.seal_txout
    {
        return Err(swap_refused(
            "the draft describes the listed output wrongly",
        ));
    }
    if tx.lock_time != bdk_wallet::bitcoin::absolute::LockTime::ZERO
        || tx.input.iter().any(|i| i.sequence != Sequence::MAX)
    {
        return Err(swap_refused("the draft must have locktime 0 and no RBF"));
    }
    let outs = &tx.output;
    if outs.is_empty()
        || outs[SWAP_COMMITMENT_VOUT].script_pubkey.as_bytes() != [0x6a]
        || outs[SWAP_COMMITMENT_VOUT].value.to_sat() != 0
    {
        return Err(swap_refused("output 0 must be an empty OP_RETURN"));
    }
    if outs.iter().skip(1).any(|o| o.script_pubkey.is_op_return()) {
        return Err(swap_refused("the draft has another OP_RETURN"));
    }
    let paid: u64 = outs
        .iter()
        .filter(|o| &o.script_pubkey == side.payout)
        .map(|o| o.value.to_sat())
        .sum();
    if paid < side.price_sats {
        return Err(swap_refused(format!(
            "the draft pays {paid} sats to the seller, the price is {}",
            side.price_sats
        )));
    }
    // outputs of this wallet other than the payout: at most one, the rest of a partial fill
    let own: Vec<u32> = outs
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, o)| &o.script_pubkey != side.payout && is_mine(&o.script_pubkey))
        .map(|(i, _)| i as u32)
        .collect();
    match (side.partial, own.as_slice()) {
        (false, []) => Ok(None),
        (false, _) => Err(swap_refused(
            "a whole-lot sale has no output for the rest of the tokens",
        )),
        (true, [vout]) => {
            let o = &outs[*vout as usize];
            if !o.script_pubkey.is_p2tr() || o.value.to_sat() < SWAP_MIN_CHANGE_SATS {
                return Err(swap_refused(
                    "the output for the rest of the tokens must be taproot, at least 330 sats",
                ));
            }
            Ok(Some(*vout))
        }
        (true, _) => Err(swap_refused(
            "a partial sale needs exactly one output of this wallet for the rest of the tokens",
        )),
    }
}

/// Whether two PSBTs carry the same unsigned TX.
pub(crate) fn same_unsigned_tx(a: &Psbt, b: &Psbt) -> bool {
    serialize(&a.unsigned_tx) == serialize(&b.unsigned_tx)
}

/// Finalise one input from its signature if it is not final yet (taproot key spend, P2WPKH).
fn finalize_input(input: &mut bdk_wallet::bitcoin::psbt::Input) -> Result<(), Error> {
    if input.final_script_witness.is_some() || input.final_script_sig.is_some() {
        return Ok(());
    }
    if let Some(sig) = input.tap_key_sig {
        input.final_script_witness = Some(Witness::from_slice(&[sig.to_vec()]));
    } else if input.partial_sigs.len() == 1
        && input
            .witness_utxo
            .as_ref()
            .is_some_and(|u| u.script_pubkey.is_p2wpkh())
    {
        let (pk, sig) = input.partial_sigs.iter().next().expect("one");
        input.final_script_witness = Some(Witness::from_slice(&[sig.to_vec(), pk.to_bytes()]));
    } else {
        return Err(swap_refused("an input of the swap is not signed"));
    }
    input.partial_sigs.clear();
    input.tap_key_sig = None;
    input.tap_script_sigs.clear();
    Ok(())
}

/// Combine the seller's and the buyer's signatures into the complete TX.
pub(crate) fn combine_swap_psbts(
    coloured: &Psbt,
    maker_signed: &Psbt,
    buyer_signed: &Psbt,
) -> Result<(Psbt, BdkTransaction), Error> {
    if !same_unsigned_tx(coloured, maker_signed) || !same_unsigned_tx(coloured, buyer_signed) {
        return Err(swap_refused("the PSBTs are for different transactions"));
    }
    if buyer_signed.inputs.len() != coloured.inputs.len() {
        return Err(swap_refused("malformed buyer PSBT"));
    }
    let seal_in = &buyer_signed.inputs[SWAP_SEAL_INDEX];
    if seal_in.final_script_witness.is_some()
        || seal_in.tap_key_sig.is_some()
        || !seal_in.partial_sigs.is_empty()
    {
        return Err(swap_refused(
            "the buyer PSBT carries a signature for the seal input",
        ));
    }
    let mut full = coloured.clone();
    full.inputs[SWAP_SEAL_INDEX] = maker_signed.inputs[SWAP_SEAL_INDEX].clone();
    for i in 0..full.inputs.len() {
        if i != SWAP_SEAL_INDEX {
            full.inputs[i] = buyer_signed.inputs[i].clone();
        }
        finalize_input(&mut full.inputs[i])?;
    }
    let tx = full
        .clone()
        .extract_tx()
        .map_err(|e| swap_refused(format!("cannot extract the swap TX: {e}")))?;
    Ok((full, tx))
}

impl Wallet {
    /// The sales of this wallet in interactive swaps.
    pub fn list_swap_sales(&self) -> Vec<SwapSale> {
        self.database.iter_swap_sales()
    }

    /// The sale of this wallet with this swap TXID.
    pub fn get_swap_sale(&self, txid: String) -> Option<SwapSale> {
        self.database
            .iter_swap_sales()
            .into_iter()
            .find(|s| s.txid == txid)
    }

    /// The held receives of this wallet in interactive swaps.
    pub fn list_swap_buys(&self) -> Vec<SwapBuy> {
        self.database.iter_swap_buys()
    }

    pub(crate) fn get_swap_buy(&self, recipient_id: &str) -> Option<SwapBuy> {
        self.database
            .iter_swap_buys()
            .into_iter()
            .find(|b| b.recipient_id == recipient_id)
    }

    /// The seals of live sales; with `spendable_cancelling`, those being cancelled are left out.
    pub(crate) fn swap_reserved_outpoints(&self, spendable_cancelling: bool) -> Vec<Outpoint> {
        self.database
            .iter_swap_sales()
            .into_iter()
            .filter(|s| {
                s.stage.holds_seal()
                    || (s.stage == SwapSaleStage::Cancelling && !spendable_cancelling)
            })
            .filter_map(|s| presigned::parse_outpoint(&s.seal_outpoint).ok())
            .collect()
    }

    /// Hold the ACK of a blind receive until [`Wallet::swap_buy_accept`]: a refresh validates its
    /// consignment and stops there. Call it right after creating the receive.
    pub fn swap_buy_hold(&self, recipient_id: String) -> Result<SwapBuy, Error> {
        if let Some(existing) = self.get_swap_buy(&recipient_id) {
            return Ok(existing);
        }
        let transfer = self
            .database
            .iter_transfers()?
            .into_iter()
            .find(|t| t.incoming && t.recipient_id.as_deref() == Some(recipient_id.as_str()))
            .ok_or_else(|| swap_refused("no receive of this wallet with that recipient ID"))?;
        if !matches!(
            transfer.recipient_type,
            Some(RecipientTypeFull::Blind { .. })
        ) {
            return Err(swap_refused("only a blind receive can be held for a swap"));
        }
        let buy = SwapBuy {
            recipient_id,
            asset_id: None,
            amount: None,
            price_sats: None,
            draft_psbt: None,
            txid: None,
            buyer_psbt_hash: None,
            accepted: false,
            received: None,
            created_at: now().unix_timestamp(),
        };
        self.database.upsert_swap_buy(buy.clone());
        self.update_backup_info(false)?;
        Ok(buy)
    }

    /// What the held consignment of a swap receive delivers. `None` until a refresh validated it.
    pub fn swap_receive_info(
        &self,
        recipient_id: String,
    ) -> Result<Option<SwapReceiveInfo>, Error> {
        Ok(self
            .get_swap_buy(&recipient_id)
            .ok_or_else(|| swap_refused("not a swap receive"))?
            .received)
    }

    /// Record what the buyer signed: `txid` must be the one the held consignment is anchored to.
    /// The first PSBT is bound for good; the same one again is accepted.
    pub(crate) fn swap_buy_stage(
        &self,
        recipient_id: String,
        txid: String,
        buyer_signed_psbt: String,
    ) -> Result<SwapBuy, Error> {
        let mut buy = self
            .get_swap_buy(&recipient_id)
            .ok_or_else(|| swap_refused("not a swap receive"))?;
        let info = self
            .swap_receive_info(recipient_id)?
            .ok_or_else(|| swap_refused("the seller's transfer has not been checked yet"))?;
        let (psbt, _) = parse_psbt_bytes(&buyer_signed_psbt)?;
        let signed_txid = psbt.unsigned_tx.compute_txid().to_string();
        if signed_txid != txid || txid != info.txid {
            return Err(swap_refused(
                "the signed TX is not the one the seller's transfer is anchored to",
            ));
        }
        let hash = swap_psbt_hash(&buyer_signed_psbt)?;
        match (&buy.txid, &buy.buyer_psbt_hash) {
            (Some(t), Some(h)) if *t == txid && *h == hash => return Ok(buy),
            (Some(_), _) => return Err(swap_refused("this receive is bound to another PSBT")),
            _ => {}
        }
        buy.txid = Some(txid);
        buy.buyer_psbt_hash = Some(hash);
        self.database.upsert_swap_buy(buy.clone());
        self.update_backup_info(false)?;
        Ok(buy)
    }

    /// Check the seller's commitment for what this wallet signed; the next refresh ACKs the
    /// receive and broadcasts the TX the sender proxy releases.
    pub fn swap_buy_commit_check(
        &self,
        recipient_id: String,
        commitment: String,
    ) -> Result<SwapBuy, Error> {
        let mut buy = self
            .get_swap_buy(&recipient_id)
            .ok_or_else(|| swap_refused("not a swap receive"))?;
        if buy.accepted {
            return Ok(buy);
        }
        let (Some(txid), Some(hash)) = (buy.txid.clone(), buy.buyer_psbt_hash.clone()) else {
            return Err(swap_refused("nothing signed for this receive yet"));
        };
        let info = self
            .swap_receive_info(recipient_id)?
            .ok_or_else(|| swap_refused("the seller's transfer has not been checked yet"))?;
        if info.txid != txid
            || buy.asset_id.as_ref() != Some(&info.asset_id)
            || buy.amount != Some(info.amount)
        {
            return Err(swap_refused(
                "the seller's transfer no longer matches what this wallet signed",
            ));
        }
        if !verify_swap_commit(
            &info.sender_public_key,
            commitment.trim(),
            &info.proxy_transfer_id,
            &txid,
            &hash,
        ) {
            return Err(swap_refused("the seller's commitment does not verify"));
        }
        buy.accepted = true;
        self.database.upsert_swap_buy(buy.clone());
        self.update_backup_info(false)?;
        Ok(buy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitment_round_trip_and_binding() {
        let sk = crate::encryption::gen_ed25519();
        let pk = hex::encode(sk.verifying_key().to_bytes());
        let c = sign_swap_commit(&sk, "aa", "bb", "cc");
        assert!(verify_swap_commit(&pk, &c, "aa", "bb", "cc"));
        assert!(!verify_swap_commit(&pk, &c, "aa", "bb", "cd"));
        assert!(!verify_swap_commit(&pk, &c, "ab", "bb", "cc"));
        assert!(!verify_swap_commit(&pk, "00", "aa", "bb", "cc"));
    }

    #[test]
    fn commitment_matches_the_unisat_format() {
        assert_eq!(
            swap_commit_message("p", "t", "h"),
            "rgb-buy-swap/commit/v1:p:t:h"
        );
    }

    use bdk_wallet::bitcoin::{
        Amount as BdkAmount, TxIn, absolute::LockTime, hashes::Hash as _, taproot,
        transaction::Version,
    };

    const PRICE: u64 = 20_000;

    fn p2tr(tag: u8) -> ScriptBuf {
        ScriptBuf::from_hex(&format!("5120{}", hex::encode([tag; 32]))).unwrap()
    }

    fn op(tag: u8) -> OutPoint {
        OutPoint::new(Txid::from_byte_array([tag; 32]), 0)
    }

    fn out(script: ScriptBuf, sats: u64) -> TxOut {
        TxOut {
            value: BdkAmount::from_sat(sats),
            script_pubkey: script,
        }
    }

    /// seal (1) + one buyer coin (2); OP_RETURN, price to the seller (3), `extra`, buyer change (4)
    fn draft(extra: Vec<TxOut>) -> Psbt {
        let mut output = vec![
            out(ScriptBuf::from_bytes(vec![0x6a]), 0),
            out(p2tr(3), PRICE),
        ];
        output.extend(extra);
        output.push(out(p2tr(4), 50_000));
        let tx = BdkTransaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: [op(1), op(2)]
                .into_iter()
                .map(|o| TxIn {
                    previous_output: o,
                    sequence: Sequence::MAX,
                    ..Default::default()
                })
                .collect(),
            output,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(out(p2tr(1), 1_000));
        psbt.inputs[1].witness_utxo = Some(out(p2tr(2), 100_000));
        psbt
    }

    fn check(draft: &Psbt, partial: bool) -> Result<Option<u32>, Error> {
        let seal_txout = out(p2tr(1), 1_000);
        let payout = p2tr(3);
        check_swap_draft(
            draft,
            &SellerSide {
                seal: op(1),
                seal_txout: &seal_txout,
                payout: &payout,
                price_sats: PRICE,
                partial,
            },
            |s| *s == p2tr(1) || *s == p2tr(3),
            |o| *o == op(1) || *o == op(9),
        )
    }

    #[test]
    fn a_whole_lot_draft_passes() {
        assert_eq!(check(&draft(vec![]), false), Ok(None));
    }

    #[test]
    fn a_partial_draft_returns_the_change_output() {
        assert_eq!(check(&draft(vec![out(p2tr(1), 600)]), true), Ok(Some(2)));
        // whole lot with an output back to the seller, or partial without one
        assert!(check(&draft(vec![out(p2tr(1), 600)]), false).is_err());
        assert!(check(&draft(vec![]), true).is_err());
        // below the floor
        assert!(check(&draft(vec![out(p2tr(1), 300)]), true).is_err());
    }

    #[test]
    fn a_draft_paying_less_is_refused() {
        let mut d = draft(vec![]);
        d.unsigned_tx.output[1].value = BdkAmount::from_sat(PRICE - 1);
        assert!(check(&d, false).is_err());
    }

    #[test]
    fn a_draft_with_another_layout_is_refused() {
        // the seal not first
        let mut d = draft(vec![]);
        d.unsigned_tx.input.swap(0, 1);
        d.inputs.swap(0, 1);
        assert!(check(&d, false).is_err());
        // a second OP_RETURN
        assert!(
            check(
                &draft(vec![out(ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x00]), 0)]),
                false
            )
            .is_err()
        );
        // output 0 not an empty OP_RETURN
        let mut d = draft(vec![]);
        d.unsigned_tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x00]);
        assert!(check(&d, false).is_err());
        // RBF
        let mut d = draft(vec![]);
        d.unsigned_tx.input[1].sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
        assert!(check(&d, false).is_err());
        // another output of the seller spent
        let mut d = draft(vec![]);
        d.unsigned_tx.input[1].previous_output = op(9);
        assert!(check(&d, false).is_err());
        // the seal described with other sats
        let mut d = draft(vec![]);
        d.inputs[0].witness_utxo = Some(out(p2tr(1), 999));
        assert!(check(&d, false).is_err());
    }

    fn sig(tag: u8) -> taproot::Signature {
        taproot::Signature::from_slice(&[tag; 64]).unwrap()
    }

    #[test]
    fn combine_takes_each_side_its_own_input() {
        let coloured = draft(vec![]);
        let mut maker = coloured.clone();
        maker.inputs[0].tap_key_sig = Some(sig(7));
        let mut buyer = coloured.clone();
        buyer.inputs[1].final_script_witness = Some(Witness::from_slice(&[vec![8u8; 64]]));
        let (_, tx) = combine_swap_psbts(&coloured, &maker, &buyer).unwrap();
        assert_eq!(tx.input[0].witness.to_vec(), vec![vec![7u8; 64]]);
        assert_eq!(tx.input[1].witness.to_vec(), vec![vec![8u8; 64]]);
        // the buyer cannot sign for the seal
        let mut forged = buyer.clone();
        forged.inputs[0].tap_key_sig = Some(sig(9));
        assert!(combine_swap_psbts(&coloured, &maker, &forged).is_err());
        // an unsigned buyer input
        assert!(combine_swap_psbts(&coloured, &maker, &coloured).is_err());
        // another TX
        let mut other = buyer.clone();
        other.unsigned_tx.output[1].value = BdkAmount::from_sat(1);
        assert!(combine_swap_psbts(&coloured, &maker, &other).is_err());
    }

    #[test]
    fn the_psbt_hash_is_over_the_given_bytes() {
        let p = draft(vec![]);
        let bytes = p.serialize();
        let hex_str = hex::encode(&bytes);
        let b64 = general_purpose::STANDARD.encode(&bytes);
        let expected = hex::encode(sha256_digest(&bytes));
        assert_eq!(swap_psbt_hash(&hex_str).unwrap(), expected);
        assert_eq!(swap_psbt_hash(&b64).unwrap(), expected);
    }
}
