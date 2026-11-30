//! Pre-signed sales ("instant offers"): the online methods
//!
//! The seller's colouring of the template and the buyer's receive reuse the transfer code of the
//! parent module. See [`crate::wallet::presigned`] for the transaction layout.
//!
//! Parts of this module are ported from the Masked Wallet engine patch (`engine/masked-b5.patch`
//! in <https://github.com/buildOrDie/masked-wallet> by buildOrDie), Copyright (c) 2026 MASKED
//! contributors, released under the MIT License. See the NOTICE file.

use super::*;
use crate::wallet::presigned::{
    PRESIGNED_SEAL_SATS, PRESIGNED_SEAL_VOUT, PRESIGNED_SELLER_INDEX, PresignedInput,
    PresignedOffer, PresignedOfferStatus, PresignedOutput, build_template, check_listable,
    check_presigned_consignment, check_presigned_final, complete_presigned_consignment,
    invalid_listing, parse_outpoint, presigned_buy_psbt, presigned_listing_info,
    psbt_extract_tx_hex, refused,
};
use bdk_wallet::bitcoin::{Sequence, Weight, consensus::encode::serialize_hex};

/// Witness weight of a taproot key-path spend with a non-default sighash: item count, length and a
/// 65-byte signature.
const TAPROOT_KEYSPEND_SIGHASH_WEIGHT: u64 = 67;

/// The buyer's unsigned purchase of a pre-signed listing, from [`Wallet::presigned_buy_begin`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresignedBuy {
    /// The unsigned PSBT (base64): sign it, then end with [`Wallet::presigned_buy_end`]
    pub psbt: String,
    /// TXID of the purchase TX (signing does not change it)
    pub txid: String,
    /// The price paid to the seller
    pub price_sats: u64,
    /// The seller's payout output script, hex
    pub payout_script: String,
    /// The network fee
    pub fee_sats: u64,
    /// What the purchase costs this wallet: its inputs minus its outputs (seal, change)
    pub net_spend_sats: u64,
}

/// What [`Wallet::accept_presigned_receive`] did with a pre-signed purchase.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresignedReceive {
    /// The batch transfer of the receive
    pub batch_transfer_idx: i32,
    /// Its status: `WaitingConfirmations` (or `WaitingSafeHeight`) once the consignment is
    /// accepted, `Failed` when it was refused
    pub status: TransferStatus,
    /// TXID of the purchase TX
    pub txid: String,
    /// Whether the call broadcast the TX
    pub broadcast: bool,
}

impl Wallet {
    /// List `amount` of `asset_id` held on `outpoint` ("txid:vout") in a pre-signed sale for
    /// `price_sats`, paid to `payout_script` (hex) with the output's own sats.
    ///
    /// The output must be a confirmed taproot output of the colored side holding exactly `amount`
    /// of this NIA asset and nothing else, settled. The wallet builds the template (see
    /// [`crate::wallet::presigned`]), colours it, signs its input `SIGHASH_SINGLE |
    /// SIGHASH_ANYONECANPAY` and keeps the output out of sends, change and receives until the offer
    /// is sold or cancelled. The offer, with its package (PSBT and consignment), is saved with the
    /// wallet. Nothing is broadcast.
    pub async fn presign_sale(
        &mut self,
        online: Online,
        asset_id: String,
        amount: u64,
        outpoint: String,
        payout_script: String,
        price_sats: u64,
    ) -> Result<PresignedOffer, Error> {
        let cp = self.checkpoint("presign_sale");
        let res = self
            ._presign_sale(
                online,
                asset_id,
                amount,
                outpoint,
                payout_script,
                price_sats,
            )
            .await;
        self.commit(cp, res, |_| false).await
    }

    async fn _presign_sale(
        &mut self,
        online: Online,
        asset_id: String,
        amount: u64,
        outpoint: String,
        payout_script: String,
        price_sats: u64,
    ) -> Result<PresignedOffer, Error> {
        info!(self.logger, "Pre-signing a sale of {asset_id}...");
        if self.watch_only {
            return Err(Error::WatchOnly);
        }
        if amount == 0 {
            return Err(Error::InvalidAmountZero);
        }
        if price_sats == 0 {
            return Err(refused("the price must be more than zero"));
        }
        let op = parse_outpoint(&outpoint)?;
        let payout = ScriptBuf::from_hex(payout_script.trim())
            .map_err(|_| refused("bad payout script hex"))?;
        if !(payout.is_witness_program() || payout.is_p2pkh() || payout.is_p2sh()) {
            return Err(refused("the payout must go to a standard address"));
        }
        let asset = self.database.check_asset_exists(asset_id.clone())?;
        self.check_schema_support(&asset.schema)?;
        if asset.schema != AssetSchema::Nia {
            return Err(refused("only NIA assets can be sold this way"));
        }
        let contract_id = ContractId::from_str(&asset_id).map_err(|_| Error::AssetNotFound {
            asset_id: asset_id.clone(),
        })?;
        if self
            .database
            .iter_presigned_offers()
            .iter()
            .any(|o| o.status.live() && o.seller_outpoint == op.to_string())
        {
            return Err(refused("that output is already listed"));
        }

        self.check_online(online)?;
        // reserved outputs (live offers, begun operations, the caller's) are left out here
        let (_, unspents, input_unspents, mut runtime) =
            self._get_transfer_begin_data(MIN_FEE_RATE)?;
        let unspent = input_unspents
            .iter()
            .find(|u| u.utxo.outpoint() == op)
            .ok_or_else(|| {
                refused("that output is not a free RGB output of this wallet (unknown, pending or reserved)")
            })?;
        let bdk_op: BdkOutPoint = op.clone().into();
        let contracts = runtime.contracts_assigning([bdk_op])?;
        let states: Vec<(Opout, AllocatedState)> = runtime
            .contract_assignments_for(contract_id, [bdk_op])?
            .into_values()
            .flatten()
            .collect();
        check_listable(
            &asset_id,
            amount,
            &unspent.rgb_allocations,
            &contracts,
            &states,
        )?;
        let utxo = self
            .bdk_wallet
            .get_utxo(bdk_op)
            .ok_or_else(|| refused("the wallet does not have that output: sync and try again"))?;
        if utxo.keychain != KeychainKind::External || !utxo.txout.script_pubkey.is_p2tr() {
            return Err(refused(
                "that output is not a taproot output of the colored side",
            ));
        }
        if !utxo.chain_position.is_confirmed() {
            return Err(refused("that output is not confirmed yet"));
        }
        let seller_txout = utxo.txout.clone();
        let mut psbt = build_template(bdk_op, seller_txout.clone(), payout.clone(), price_sats)?;
        let template_txid_before = psbt.unsigned_tx.compute_txid().to_string();

        // colour the template as a donation transfer of the whole output to the seal (output 2)
        let mut needed = AssignmentsCollection::default();
        Assignment::Fungible(amount).add_to_assignments(&mut needed);
        let recipient = LocalRecipient {
            recipient_id: crate::no_wallet::recipient_id_from_script_buf(
                psbt.unsigned_tx.output[PRESIGNED_SEAL_VOUT as usize]
                    .script_pubkey
                    .clone(),
                self.bitcoin_network(),
            ),
            local_recipient_data: LocalRecipientData::Witness(LocalWitnessData {
                amount_sat: PRESIGNED_SEAL_SATS,
                blinding: None,
                vout: PRESIGNED_SEAL_VOUT,
            }),
            assignment: Assignment::Fungible(amount),
            transport_endpoints: vec![],
            public_key: vec![],
            encryption: Encryption::Unsupported,
            invoice_expiration: None,
        };
        let transfer_info = InfoAssetTransfer {
            asset_info: AssetInfo {
                contract_id,
                schema: asset.schema,
            },
            recipients: vec![recipient],
            asset_spend: AssetSpend {
                input_outpoints: vec![op.clone()],
                assignments_collected: needed.clone(),
                input_btc_amt: seller_txout.value.to_sat(),
            },
            original_assignments_needed: needed.clone(),
            assignments_needed: needed,
            assignments_spent: HashMap::new(),
            main_transition: TypeOfTransition::Transfer,
            burn_reason: None,
            before_block: None,
            linked_to_contract: None,
            beneficiaries_witness: vec![],
            beneficiaries_blinded: vec![],
            change_destinations: vec![],
        };
        // the artifacts are kept only while the consignment is made: the template never goes out
        let key = format!("presign:{template_txid_before}");
        let mut transfer_info_map = BTreeMap::from([(asset_id.clone(), transfer_info)]);
        let mut rejected = HashSet::new();
        let mut reject_lists = RejectLists::new();
        let prepared = self
            ._prepare_rgb_psbt_wasm(
                &mut psbt,
                &mut transfer_info_map,
                &key,
                true,
                unspents,
                &mut runtime,
                1,
                None,
                None,
                &mut rejected,
                &mut reject_lists,
            )
            .await;
        let artifacts = self.transfer_artifacts.remove(&key);
        if prepared?.is_none() {
            return Err(refused("part of this asset is on its issuer's reject list"));
        }
        let artifacts = artifacts.ok_or_else(|| Error::Internal {
            details: s!("the template was coloured without artifacts"),
        })?;
        let fascia = artifacts.fascia()?;
        let mut consignments = self
            ._consignments_from_fascia(&mut runtime, &fascia, &artifacts.asset_infos)
            .await?;
        drop(runtime);
        let consignment = consignments
            .remove(&asset_id)
            .ok_or_else(|| Error::Internal {
                details: s!("the consignment of the template was not made"),
            })?;

        // the colouring may only fill the commitment
        let payout_sats = price_sats + seller_txout.value.to_sat();
        let tx = &psbt.unsigned_tx;
        let outs = &tx.output;
        if tx.input.len() != 2
            || tx.input[PRESIGNED_SELLER_INDEX].previous_output != bdk_op
            || outs.len() != 3
            || !outs[0].script_pubkey.is_op_return()
            || outs[0].script_pubkey.len() != 34
            || outs[PRESIGNED_SELLER_INDEX].script_pubkey != payout
            || outs[PRESIGNED_SELLER_INDEX].value.to_sat() != payout_sats
            || outs[PRESIGNED_SEAL_VOUT as usize].value.to_sat() != PRESIGNED_SEAL_SATS
        {
            return Err(Error::Internal {
                details: s!("the template changed while colouring"),
            });
        }
        self.sign_presigned_template(&mut psbt, seller_txout.clone())?;
        let psbt_str = psbt.to_string();
        let info = presigned_listing_info(&psbt_str)?;
        check_presigned_consignment(
            &consignment,
            &serialize_hex(&psbt.unsigned_tx),
            &asset_id,
            amount,
            self.bitcoin_network(),
        )
        .map_err(|e| Error::Internal {
            details: format!("the listing does not pass the buyer's checks: {e}"),
        })?;

        let offer = PresignedOffer {
            seller_outpoint: op.to_string(),
            asset_id,
            amount,
            price_sats,
            seller_sats: seller_txout.value.to_sat(),
            payout_script: payout.to_hex_string(),
            payout_sats,
            template_txid: info.template_txid,
            psbt: psbt_str,
            consignment: general_purpose::STANDARD.encode(&consignment),
            created_at: now().unix_timestamp(),
            status: PresignedOfferStatus::Open,
            spending_txid: None,
        };
        self.database.upsert_presigned_offer(offer.clone());
        self.update_backup_info(false)?;
        info!(self.logger, "Pre-signed sale ready");
        Ok(offer)
    }

    /// Check the live offers against the chain: an offer whose output a confirmed TX spent becomes
    /// [`PresignedOfferStatus::Sold`] when that TX spends it at input 1 and pays the signed payout
    /// at output 1, [`PresignedOfferStatus::Cancelled`] otherwise. The output is marked spent, so
    /// its tokens leave the balance. Return the offers that changed.
    pub async fn sync_presigned_offers(
        &mut self,
        online: Online,
    ) -> Result<Vec<PresignedOffer>, Error> {
        self.check_online(online)?;
        let cp = self.checkpoint("sync_presigned_offers");
        let res = self._sync_presigned_offers(None).await;
        self.commit(cp, res, |_| false).await
    }

    async fn _sync_presigned_offers(
        &mut self,
        only: Option<&Outpoint>,
    ) -> Result<Vec<PresignedOffer>, Error> {
        let mut changed = vec![];
        let offers = self.database.iter_presigned_offers();
        for mut offer in offers.into_iter().filter(|o| o.status.live()) {
            let op = parse_outpoint(&offer.seller_outpoint)?;
            if only.is_some_and(|o| *o != op) {
                continue;
            }
            let bdk_op: BdkOutPoint = op.clone().into();
            let Some((spender, true)) = self.indexer().output_spender(&bdk_op).await? else {
                continue;
            };
            let Some((tx, _, _)) = self.indexer().get_tx_with_status(&spender).await? else {
                continue;
            };
            let sold = tx
                .input
                .get(PRESIGNED_SELLER_INDEX)
                .is_some_and(|i| i.previous_output == bdk_op)
                && tx.output.get(PRESIGNED_SELLER_INDEX).is_some_and(|o| {
                    o.script_pubkey.to_hex_string() == offer.payout_script
                        && o.value.to_sat() == offer.payout_sats
                });
            offer.status = if sold {
                PresignedOfferStatus::Sold
            } else {
                PresignedOfferStatus::Cancelled
            };
            offer.spending_txid = Some(spender.to_string());
            self.mark_db_txo_spent(&op)?;
            self.database.upsert_presigned_offer(offer.clone());
            info!(
                self.logger,
                "Pre-signed sale of {} is {:?} by {spender}", offer.seller_outpoint, offer.status
            );
            changed.push(offer);
        }
        if !changed.is_empty() {
            self.update_backup_info(false)?;
        }
        Ok(changed)
    }

    fn mark_db_txo_spent(&self, op: &Outpoint) -> Result<(), Error> {
        if let Some(txo) = self.database.get_txo(op)?
            && !txo.spent
        {
            let mut txo: DbTxoActMod = txo.into();
            txo.spent = ActiveValue::Set(true);
            self.database.update_txo(txo)?;
        }
        Ok(())
    }

    /// Check on chain whether a confirmed TX spent the reserved `outpoint` ("txid:vout"). If so,
    /// mark it spent (its tokens leave the balance), settle its offer as
    /// [`Wallet::sync_presigned_offers`] does and drop its reservation, and return `true`. An
    /// output spent only by an unconfirmed TX stays as it is (`false`): that TX may still be
    /// replaced.
    pub async fn mark_outpoint_spent(
        &mut self,
        online: Online,
        outpoint: String,
    ) -> Result<bool, Error> {
        self.check_online(online)?;
        let cp = self.checkpoint("mark_outpoint_spent");
        let res = self._mark_outpoint_spent(outpoint).await;
        self.commit(cp, res, |_| false).await
    }

    async fn _mark_outpoint_spent(&mut self, outpoint: String) -> Result<bool, Error> {
        let op = parse_outpoint(&outpoint)?;
        let mut spent = !self._sync_presigned_offers(Some(&op)).await?.is_empty();
        let mut reserved = self.database.presigned_reserved();
        if reserved.contains(&op.to_string()) {
            let bdk_op: BdkOutPoint = op.clone().into();
            if spent
                || matches!(
                    self.indexer().output_spender(&bdk_op).await?,
                    Some((_, true))
                )
            {
                self.mark_db_txo_spent(&op)?;
                reserved.retain(|r| *r != op.to_string());
                self.database.set_presigned_reserved(reserved);
                self.update_backup_info(false)?;
                spent = true;
            }
        }
        Ok(spent)
    }

    /// Accept the consignment of a pre-signed purchase for the witness receive `recipient_id`,
    /// before or instead of broadcasting the purchase TX.
    ///
    /// `consignment` is the listing's consignment re-bound to the buyer's signed final TX (see
    /// [`crate::wallet::presigned::complete_presigned_consignment`]). The receive (a witness
    /// receive of this wallet, for the asset and amount bought) becomes a pre-signed receive (see
    /// [`Wallet::set_presigned_receives`]) and the consignment is validated now, as a received
    /// consignment is: the history, that it pays the receive's script exactly the requested amount.
    /// A valid one moves the receive to `WaitingConfirmations` and the wallet is saved; then, with
    /// `broadcast`, the TX is broadcast. An invalid one fails the receive. Calling again for an
    /// accepted receive with the same consignment only broadcasts again.
    pub async fn accept_presigned_receive(
        &mut self,
        online: Online,
        recipient_id: String,
        consignment: Vec<u8>,
        broadcast: bool,
    ) -> Result<PresignedReceive, Error> {
        self.check_online(online)?;
        let cp = self.checkpoint("accept_presigned_receive");
        let res = self
            ._accept_presigned_receive(recipient_id, consignment)
            .await;
        // the receive is saved before the TX goes out
        let (mut res, tx) = self.commit(cp, res, |_| false).await?;
        if broadcast
            && matches!(
                res.status,
                TransferStatus::WaitingConfirmations | TransferStatus::WaitingSafeHeight
            )
        {
            self._broadcast_tx(tx).await?;
            res.broadcast = true;
        }
        Ok(res)
    }

    async fn _accept_presigned_receive(
        &mut self,
        recipient_id: String,
        consignment_bytes: Vec<u8>,
    ) -> Result<(PresignedReceive, BdkTransaction), Error> {
        info!(
            self.logger,
            "Accepting a pre-signed purchase for {recipient_id}..."
        );
        let db_data = self.database.get_db_data(false)?;
        let transfer = db_data
            .transfers
            .iter()
            .find(|t| t.incoming && t.recipient_id.as_deref() == Some(recipient_id.as_str()))
            .cloned()
            .ok_or_else(|| invalid_listing("no receive of this wallet for that recipient ID"))?;
        let asset_transfer = db_data
            .asset_transfers
            .iter()
            .find(|a| a.idx == transfer.asset_transfer_idx)
            .cloned()
            .ok_or(InternalError::Unexpected)?;
        let batch_transfer = db_data
            .batch_transfers
            .iter()
            .find(|b| b.idx == asset_transfer.batch_transfer_idx)
            .cloned()
            .ok_or(InternalError::Unexpected)?;
        if !matches!(
            transfer.recipient_type,
            Some(RecipientTypeFull::Witness { .. })
        ) {
            return Err(invalid_listing(
                "a purchase is received on a witness receive",
            ));
        }
        if asset_transfer.asset_id.is_none()
            || !matches!(transfer.requested_assignment, Some(Assignment::Fungible(a)) if a > 0)
        {
            return Err(invalid_listing(
                "the receive must name the asset and the amount bought",
            ));
        }
        let script = script_buf_from_recipient_id(recipient_id.clone())?
            .ok_or_else(|| invalid_listing("a purchase is received on a witness receive"))?;

        let consignment = RgbTransfer::load(&consignment_bytes[..])
            .map_err(|e| invalid_listing(format!("cannot read the consignment: {e}")))?;
        let paying: Vec<&WitnessBundle> = consignment
            .bundles
            .iter()
            .filter(|b| {
                b.tx.output
                    .get(PRESIGNED_SEAL_VOUT as usize)
                    .is_some_and(|o| o.script_pubkey == script)
            })
            .collect();
        let [paying] = paying[..] else {
            return Err(invalid_listing(
                "the consignment must have one TX paying the receive at output 2",
            ));
        };
        let tx = Self::donation_signed_tx(&paying.tx)
            .ok_or_else(|| invalid_listing("the consignment must carry the signed purchase TX"))?;
        let txid = tx.compute_txid().to_string();
        drop(consignment);

        let result = |status| PresignedReceive {
            batch_transfer_idx: batch_transfer.idx,
            status,
            txid: txid.clone(),
            broadcast: false,
        };
        match batch_transfer.status {
            TransferStatus::WaitingCounterparty => {}
            TransferStatus::WaitingConfirmations | TransferStatus::WaitingSafeHeight
                if batch_transfer.txid.as_deref() == Some(txid.as_str())
                    && self.received_consignments.get(&self.get_receive_dir(&transfer))
                        == Some(&consignment_bytes) =>
            {
                return Ok((result(batch_transfer.status), tx));
            }
            status => {
                return Err(invalid_listing(format!("the receive is {status:?}")));
            }
        }

        if !self.is_presigned_receive(&recipient_id) {
            let mut receives = self.database.presigned_receives();
            receives.push(recipient_id.clone());
            self.database.set_presigned_receives(receives);
        }
        let receive_dir = self.get_receive_dir(&transfer);
        self.received_consignments
            .insert(receive_dir.clone(), consignment_bytes.clone());
        let data = self.presigned_receive_data(&consignment_bytes, &transfer);
        self.received_consignment_meta.insert(
            receive_dir,
            ReceivedConsignmentMeta {
                proxy_url: None,
                transfer_id: None,
                sender_transport_endpoint: String::new(),
                sender_pubkey: String::new(),
                consignment_hash: data.consignment_hash.clone(),
                batch: false,
                unsafe_txids: BTreeSet::new(),
            },
        );
        let recipient_seed =
            batch_transfer
                .operation_secret_key
                .clone()
                .ok_or_else(|| Error::Internal {
                    details: s!("missing operation secret key"),
                })?;
        let mut updated: DbBatchTransferActMod = batch_transfer.clone().into();
        let processed = self
            ._process_received_consignment_async(
                &batch_transfer,
                &asset_transfer,
                &transfer,
                &data,
                &recipient_seed,
                &mut updated,
            )
            .await?;
        let status = processed.map_or(batch_transfer.status, |b| b.status);
        self.update_backup_info(false)?;
        info!(self.logger, "Pre-signed purchase {txid}: {status:?}");
        Ok((result(status), tx))
    }

    /// Begin buying a pre-signed listing: run the buyer's checks and build the purchase PSBT.
    ///
    /// `template` is the listing's PSBT, `consignment` its consignment (raw bytes), `asset_id` and
    /// `amount` what the page shows. `recipient_id` is a witness receive of this wallet for that
    /// asset and amount (import the asset first with [`Wallet::save_new_asset`]); it becomes a
    /// pre-signed receive. The listing is refused when it fails a check of
    /// [`Wallet::check_presigned_listing`], when its seller output is already spent, or when its
    /// consignment, re-bound to the purchase TX, fails
    /// [`crate::wallet::presigned::check_presigned_consignment`].
    ///
    /// The wallet pays the price, the 330-sat seal, `outputs` (a market fee) and the network fee at
    /// `fee_rate` with its vanilla coins, change to its vanilla side. Every input has sequence
    /// `0xffffffff` and the TX has no lock time, as the seller signed. Nothing is reserved: sign the
    /// PSBT and end with [`Wallet::presigned_buy_end`].
    #[allow(clippy::too_many_arguments)]
    pub async fn presigned_buy_begin(
        &mut self,
        online: Online,
        template: String,
        consignment: Vec<u8>,
        asset_id: String,
        amount: u64,
        recipient_id: String,
        fee_rate: u64,
        outputs: Vec<PresignedOutput>,
    ) -> Result<PresignedBuy, Error> {
        let cp = self.checkpoint("presigned_buy_begin");
        let res = self
            ._presigned_buy_begin(
                online,
                template,
                consignment,
                asset_id,
                amount,
                recipient_id,
                fee_rate,
                outputs,
            )
            .await;
        self.commit(cp, res, |_| false).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn _presigned_buy_begin(
        &mut self,
        online: Online,
        template: String,
        consignment: Vec<u8>,
        asset_id: String,
        amount: u64,
        recipient_id: String,
        fee_rate: u64,
        outputs: Vec<PresignedOutput>,
    ) -> Result<PresignedBuy, Error> {
        info!(self.logger, "Buying a pre-signed listing (begin)...");
        self.check_online(online)?;
        if amount == 0 {
            return Err(Error::InvalidAmountZero);
        }
        let fee_rate_checked = self._check_fee_rate(fee_rate)?;
        let info = self.check_presigned_listing(template.clone())?;
        let seal = self.presigned_receive_seal(&recipient_id, &asset_id, amount)?;

        let seller_op = OutPoint::from(parse_outpoint(&info.seller_outpoint)?);
        if self.indexer().output_spender(&seller_op).await?.is_some() {
            return Err(invalid_listing(
                "the offer is unavailable: the seller's output is already spent",
            ));
        }
        // the seller's output must be on chain, confirmed, as signed; its TX lets the wallet sign
        let seller_tx = match self.indexer().get_tx_with_status(&seller_op.txid).await? {
            Some((tx, Some(_), _)) => tx,
            _ => {
                return Err(invalid_listing(
                    "the seller's output is not in a confirmed TX",
                ));
            }
        };

        self.fast_sync(false).await?;
        let t = Psbt::from_str(template.trim())?;
        let mut unspendable = self._get_unspendable_bdk_outpoints()?;
        unspendable.extend(self.get_reserved_vanilla_outpoints()?);
        let mut seller_input = t.inputs[PRESIGNED_SELLER_INDEX].clone();
        seller_input.non_witness_utxo = None;
        let mut tx_builder = self.bdk_wallet.build_tx();
        tx_builder
            .unspendable(unspendable)
            .add_foreign_utxo_with_sequence(
                seller_op,
                seller_input,
                Weight::from_wu(TAPROOT_KEYSPEND_SIGHASH_WEIGHT),
                t.unsigned_tx.input[PRESIGNED_SELLER_INDEX].sequence,
            )
            .map_err(|e| Error::Internal {
                details: e.to_string(),
            })?
            .ordering(bdk_wallet::tx_builder::TxOrdering::Untouched)
            .nlocktime(t.unsigned_tx.lock_time)
            .version(t.unsigned_tx.version.0)
            .set_exact_sequence(Sequence::MAX)
            .fee_rate(fee_rate_checked);
        for out in &t.unsigned_tx.output[..PRESIGNED_SEAL_VOUT as usize] {
            tx_builder.add_recipient(out.script_pubkey.clone(), out.value);
        }
        tx_builder.add_recipient(seal.clone(), BdkAmount::from_sat(PRESIGNED_SEAL_SATS));
        for out in &outputs {
            let script = ScriptBuf::from_hex(out.script.trim())
                .map_err(|_| invalid_listing("bad output script hex"))?;
            tx_builder.add_recipient(script, BdkAmount::from_sat(out.sats));
        }
        let mut drafted = tx_builder.finish().map_err(|e| match e {
            bdk_wallet::error::CreateTxError::CoinSelection(InsufficientFunds {
                needed,
                available,
            }) => Error::InsufficientBitcoins {
                needed: needed.to_sat(),
                available: available.to_sat(),
            },
            bdk_wallet::error::CreateTxError::OutputBelowDustLimit(_) => {
                Error::OutputBelowDustLimit
            }
            _ => Error::Internal {
                details: e.to_string(),
            },
        })?;
        self.add_non_witness_utxos(&mut drafted);

        // the same coins and outputs in the shared layout: a buyer coin first, the seller's at 1
        let mut buyer_inputs = vec![];
        for (txin, input) in drafted.unsigned_tx.input.iter().zip(&drafted.inputs) {
            if txin.previous_output == seller_op {
                continue;
            }
            let prev = input
                .witness_utxo
                .clone()
                .or_else(|| {
                    input
                        .non_witness_utxo
                        .as_ref()
                        .and_then(|tx| tx.output.get(txin.previous_output.vout as usize).cloned())
                })
                .ok_or(InternalError::Unexpected)?;
            buyer_inputs.push(PresignedInput {
                outpoint: txin.previous_output.to_string(),
                sats: prev.value.to_sat(),
                script: prev.script_pubkey.to_hex_string(),
                tx: input.non_witness_utxo.as_ref().map(serialize_hex),
            });
        }
        let extra: Vec<PresignedOutput> = drafted.unsigned_tx.output
            [PRESIGNED_SEAL_VOUT as usize + 1..]
            .iter()
            .map(|o| PresignedOutput {
                script: o.script_pubkey.to_hex_string(),
                sats: o.value.to_sat(),
            })
            .collect();
        let psbt_str = presigned_buy_psbt(
            &template,
            buyer_inputs.clone(),
            &seal.to_hex_string(),
            extra,
            Some(serialize_hex(&seller_tx)),
        )?;
        let psbt = Psbt::from_str(&psbt_str)?;
        let unsigned_hex = serialize_hex(&psbt.unsigned_tx);
        check_presigned_final_unsigned(&template, &psbt, &seal)?;

        let completed =
            complete_presigned_consignment(&consignment, &info.template_txid, &unsigned_hex)?;
        check_presigned_consignment(
            &completed,
            &unsigned_hex,
            &asset_id,
            amount,
            self.bitcoin_network(),
        )?;

        let inputs_sats: u64 = buyer_inputs.iter().map(|i| i.sats).sum::<u64>() + info.seller_sats;
        let outputs_sats: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum();
        let own_in: u64 = buyer_inputs.iter().map(|i| i.sats).sum();
        let own_out: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .filter(|o| self.bdk_wallet.is_mine(o.script_pubkey.clone()))
            .map(|o| o.value.to_sat())
            .sum();
        if !self.is_presigned_receive(&recipient_id) {
            let mut receives = self.database.presigned_receives();
            receives.push(recipient_id);
            self.database.set_presigned_receives(receives);
        }
        info!(self.logger, "Buy pre-signed listing (begin) completed");
        Ok(PresignedBuy {
            txid: psbt.unsigned_tx.compute_txid().to_string(),
            psbt: psbt_str,
            price_sats: info.price_sats,
            payout_script: info.payout_script,
            fee_sats: inputs_sats.saturating_sub(outputs_sats),
            net_spend_sats: own_in.saturating_sub(own_out),
        })
    }

    /// End buying a pre-signed listing: check the signed purchase PSBT against the listing, re-bind
    /// the listing's consignment to its TX and accept it as
    /// [`Wallet::accept_presigned_receive`] does (validated, saved, then broadcast with
    /// `broadcast`).
    pub async fn presigned_buy_end(
        &mut self,
        online: Online,
        signed_psbt: String,
        template: String,
        consignment: Vec<u8>,
        recipient_id: String,
        broadcast: bool,
    ) -> Result<PresignedReceive, Error> {
        let info = self.check_presigned_listing(template.clone())?;
        let seal = script_buf_from_recipient_id(recipient_id.clone())?
            .ok_or_else(|| invalid_listing("a purchase is received on a witness receive"))?;
        let tx_hex = psbt_extract_tx_hex(&signed_psbt)?;
        check_presigned_final(&template, &tx_hex, &seal.to_hex_string())?;
        let completed = complete_presigned_consignment(&consignment, &info.template_txid, &tx_hex)?;
        self.accept_presigned_receive(online, recipient_id, completed, broadcast)
            .await
    }

    /// The seal script of the witness receive `recipient_id` of this wallet, which must wait for
    /// exactly `amount` of `asset_id`.
    fn presigned_receive_seal(
        &self,
        recipient_id: &str,
        asset_id: &str,
        amount: u64,
    ) -> Result<ScriptBuf, Error> {
        let seal = script_buf_from_recipient_id(recipient_id.to_string())?
            .ok_or_else(|| invalid_listing("a purchase is received on a witness receive"))?;
        if !seal.is_p2tr() || !self.bdk_wallet.is_mine(seal.clone()) {
            return Err(invalid_listing(
                "the receive must be a taproot address of this wallet",
            ));
        }
        let db_data = self.database.get_db_data(false)?;
        let transfer = db_data
            .transfers
            .iter()
            .find(|t| t.incoming && t.recipient_id.as_deref() == Some(recipient_id))
            .ok_or_else(|| invalid_listing("no receive of this wallet for that recipient ID"))?;
        let asset_transfer = db_data
            .asset_transfers
            .iter()
            .find(|a| a.idx == transfer.asset_transfer_idx)
            .ok_or(InternalError::Unexpected)?;
        let batch_transfer = db_data
            .batch_transfers
            .iter()
            .find(|b| b.idx == asset_transfer.batch_transfer_idx)
            .ok_or(InternalError::Unexpected)?;
        if batch_transfer.status != TransferStatus::WaitingCounterparty
            || asset_transfer.asset_id.as_deref() != Some(asset_id)
            || transfer.requested_assignment != Some(Assignment::Fungible(amount))
        {
            return Err(invalid_listing(
                "the receive must wait for exactly the asset and amount bought",
            ));
        }
        Ok(seal)
    }

    /// The receive data of a pre-signed purchase: it has no proxy and no sender.
    pub(crate) fn presigned_receive_data(
        &self,
        consignment: &[u8],
        transfer: &DbTransfer,
    ) -> ProxyReceiveData {
        ProxyReceiveData {
            proxy_url: String::new(),
            transfer_id: String::new(),
            sender_proxy: String::new(),
            sender_pubkey: String::new(),
            consignment_hash: hex::encode(sha256_digest(consignment)),
            recipient_encryption: transfer.recipient_encryption,
            batch: false,
        }
    }

    /// A pre-signed purchase whose consignment is valid: no ACK (there is no sender), the buyer
    /// broadcasts the TX.
    pub(crate) fn presigned_receive_accepted(
        &self,
        transfer: &DbTransfer,
        updated_batch_transfer: &mut DbBatchTransferActMod,
    ) -> Result<Option<DbBatchTransfer>, Error> {
        let mut updated_transfer: DbTransferActMod = transfer.clone().into();
        updated_transfer.ack = ActiveValue::Set(Some(true));
        self.database.update_transfer(&mut updated_transfer)?;
        updated_batch_transfer.status = ActiveValue::Set(TransferStatus::WaitingConfirmations);
        Ok(Some(
            self.database
                .update_batch_transfer(updated_batch_transfer)?,
        ))
    }
}

/// [`check_presigned_final`] for the unsigned purchase, without the seller's signature check
/// (the template's own signature is checked by [`presigned_listing_info`]).
fn check_presigned_final_unsigned(
    template: &str,
    psbt: &Psbt,
    seal: &ScriptBuf,
) -> Result<(), Error> {
    let mut tx = psbt.unsigned_tx.clone();
    let s = PRESIGNED_SELLER_INDEX;
    tx.input[s].witness = psbt.inputs[s]
        .final_script_witness
        .clone()
        .ok_or_else(|| invalid_listing("the seller's input is not signed"))?;
    check_presigned_final(template, &serialize_hex(&tx), &seal.to_hex_string()).map(|_| ())
}
