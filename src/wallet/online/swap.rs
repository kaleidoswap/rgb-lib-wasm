//! Interactive swaps: the online methods of the seller
//!
//! See [`crate::wallet::swap`] for the flow and the draft layout. A sale is a normal send to the
//! buyer's blind invoice, coloured on the draft the buyer side built: [`Wallet::swap_sale_begin`]
//! colours it and saves the transfer as `Initiated`, [`Wallet::swap_sale_publish`] signs the seal
//! input and posts the consignment, [`Wallet::swap_sale_commit`] registers the complete TX on the
//! sender proxy (as `send_end` does) and signs the commitment. From there the normal refresh waits
//! for the buyer's ACK and broadcasts.

use super::*;
use crate::wallet::presigned::parse_outpoint;
use crate::wallet::swap::{
    SWAP_COMMITMENT_VOUT, SWAP_SEAL_INDEX, SellerSide, SwapBuy, SwapCommit, SwapSale,
    SwapSaleStage, check_swap_draft, combine_swap_psbts, parse_psbt_bytes, same_unsigned_tx,
    sign_swap_commit, swap_refused,
};
use bdk_wallet::bitcoin::{Sequence, Weight};

/// The buyer's draft, from [`Wallet::swap_buy_draft`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapDraft {
    /// The draft PSBT (base64), for the seller
    pub psbt: String,
    /// The network fee
    pub fee_sats: u64,
    /// What the swap costs this wallet: its inputs minus its outputs
    pub net_spend_sats: u64,
}

/// The buyer's signed PSBT, from [`Wallet::swap_buy_sign`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapBuySigned {
    /// The buyer-signed PSBT (base64): its bytes are what the commitment binds
    pub psbt: String,
    /// TXID of the swap
    pub txid: String,
    /// SHA-256 (hex) of the PSBT's bytes
    pub hash: String,
}

impl Wallet {
    /// Colour `draft_psbt` (built by the buyer side) to send `amount` of `asset_id` from
    /// `seal_outpoint` to the buyer's blind `recipient`, with the price paid to `payout_script`
    /// (hex, a script of this wallet). With `partial`, the seal may hold more of the asset and the
    /// rest goes to the one other output of this wallet in the draft.
    ///
    /// Checks the draft (see [`crate::wallet::swap`]), saves the transfer as `Initiated` and keeps
    /// the seal out of other operations. Nothing is signed or sent: show the sale, then call
    /// [`Wallet::swap_sale_publish`], or [`Wallet::swap_sale_cancel`].
    #[allow(clippy::too_many_arguments)]
    pub async fn swap_sale_begin(
        &mut self,
        online: Online,
        recipient: Recipient,
        asset_id: String,
        amount: u64,
        draft_psbt: String,
        seal_outpoint: String,
        payout_script: String,
        price_sats: u64,
        partial: bool,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: String,
    ) -> Result<SwapSale, Error> {
        let cp = self.checkpoint("swap_sale_begin");
        let res = self
            ._swap_sale_begin(
                online,
                recipient,
                asset_id,
                amount,
                draft_psbt,
                seal_outpoint,
                payout_script,
                price_sats,
                partial,
                min_confirmations,
                expiration_timestamp,
                sender_transport_endpoint,
            )
            .await;
        self.commit(cp, res, |_| false).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn _swap_sale_begin(
        &mut self,
        online: Online,
        recipient: Recipient,
        asset_id: String,
        amount: u64,
        draft_psbt: String,
        seal_outpoint: String,
        payout_script: String,
        price_sats: u64,
        partial: bool,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: String,
    ) -> Result<SwapSale, Error> {
        info!(self.logger, "Colouring a swap sale of {asset_id}...");
        if self.watch_only {
            return Err(Error::WatchOnly);
        }
        if amount == 0 {
            return Err(Error::InvalidAmountZero);
        }
        if price_sats == 0 {
            return Err(swap_refused("the price must be more than zero"));
        }
        if recipient.assignment != Assignment::Fungible(amount) {
            return Err(swap_refused(
                "the invoice must ask for exactly the amount sold",
            ));
        }
        let (draft, _) = parse_psbt_bytes(&draft_psbt)?;
        let op = parse_outpoint(&seal_outpoint)?;
        let bdk_op: BdkOutPoint = op.clone().into();
        let payout = ScriptBuf::from_hex(payout_script.trim())
            .map_err(|_| swap_refused("bad payout script"))?;
        if !self.bdk_wallet.is_mine(payout.clone()) {
            return Err(swap_refused("the payout script is not this wallet's"));
        }
        let asset = self.database.check_asset_exists(asset_id.clone())?;
        self.check_schema_support(&asset.schema)?;
        if asset.schema != AssetSchema::Nia {
            return Err(swap_refused("only NIA assets can be swapped this way"));
        }
        let contract_id = ContractId::from_str(&asset_id).map_err(|_| Error::AssetNotFound {
            asset_id: asset_id.clone(),
        })?;
        if self
            .database
            .iter_swap_sales()
            .iter()
            .any(|s| s.stage.holds_seal() && s.seal_outpoint == op.to_string())
        {
            return Err(swap_refused("that output is already in a swap"));
        }

        // the expiration bounds the operation on the sender proxy, like a send
        let now_ts = now().unix_timestamp();
        if (expiration_timestamp as i64) < now_ts + i64::from(PROXY_CLOCK_SKEW_MARGIN_SECS)
            || expiration_timestamp as i64 > now_ts + i64::from(MAX_EXPIRATION_SECS)
        {
            return Err(Error::InvalidExpiration);
        }
        self.convert_transport_endpoint_url(&sender_transport_endpoint)?;

        let (_, unspents, input_unspents, mut runtime) =
            self._get_transfer_begin_data(online, MIN_FEE_RATE)?;
        let unspent = input_unspents
            .iter()
            .find(|u| u.utxo.outpoint() == op)
            .ok_or_else(|| {
                swap_refused("that output is not a free RGB output of this wallet (unknown, pending or reserved)")
            })?;
        if unspent
            .rgb_allocations
            .iter()
            .any(|a| a.asset_id.as_deref() != Some(asset_id.as_str()) || !a.settled())
        {
            return Err(swap_refused(
                "that output holds other assets or unsettled allocations",
            ));
        }
        let contracts = runtime.contracts_assigning([bdk_op])?;
        if contracts.len() != 1 || !contracts.contains(&contract_id) {
            return Err(swap_refused("that output holds other assets"));
        }
        let seal_amount: u64 = runtime
            .contract_assignments_for(contract_id, [bdk_op])?
            .into_values()
            .flatten()
            .map(|(_, state)| state_amount(&state))
            .sum();
        if seal_amount < amount || (!partial && seal_amount != amount) {
            return Err(swap_refused(format!(
                "that output holds {seal_amount}, the sale is {amount}"
            )));
        }
        let utxo = self.bdk_wallet.get_utxo(bdk_op).ok_or_else(|| {
            swap_refused("the wallet does not have that output: sync and try again")
        })?;
        if utxo.keychain != KeychainKind::External || !utxo.chain_position.is_confirmed() {
            return Err(swap_refused(
                "that output is not a confirmed output of the colored side",
            ));
        }
        let seal_txout = utxo.txout.clone();
        let change_vout = check_swap_draft(
            &draft,
            &SellerSide {
                seal: bdk_op,
                seal_txout: &seal_txout,
                payout: &payout,
                price_sats,
                partial: seal_amount > amount,
            },
            |s| self.bdk_wallet.is_mine(s.clone()),
            |o| self.bdk_wallet.get_utxo(*o).is_some(),
        )?;

        // the rest of the tokens must land on the colored side of this wallet
        if let Some(vout) = change_vout {
            let script = &draft.unsigned_tx.output[vout as usize].script_pubkey;
            if !matches!(
                self.bdk_wallet.derivation_of_spk(script.clone()),
                Some((KeychainKind::External, _))
            ) {
                return Err(swap_refused(
                    "the output for the rest of the tokens is not on this wallet's colored side",
                ));
            }
        }

        // the buyer's blind invoice
        let chainnet: ChainNet = self.bitcoin_network().into();
        let operation_sk = crate::encryption::gen_ed25519();
        let mut witness_recipients = vec![];
        let mut recipient_vout = 1;
        let mut local_recipient = self._parse_recipient(
            &recipient,
            asset.schema,
            chainnet,
            &operation_sk,
            now_ts,
            &mut witness_recipients,
            &mut recipient_vout,
            false,
        )?;
        if !matches!(
            local_recipient.local_recipient_data,
            LocalRecipientData::Blind(_)
        ) {
            return Err(swap_refused("the buyer must receive on a blinded seal"));
        }
        let invoice_expiration = local_recipient
            .invoice_expiration
            .expect("set by _parse_recipient");
        if expiration_timestamp as i64
            > invoice_expiration - i64::from(INVOICE_EXPIRATION_MARGIN_SECS)
        {
            return Err(Error::InvalidExpiration);
        }
        Self::check_recipients_transport_endpoints(std::iter::once(&mut local_recipient)).await?;
        let recipient_id = local_recipient.recipient_id.clone();

        let mut needed = AssignmentsCollection::default();
        Assignment::Fungible(amount).add_to_assignments(&mut needed);
        let transfer_info = InfoAssetTransfer {
            asset_info: AssetInfo {
                contract_id,
                schema: asset.schema,
            },
            recipients: vec![local_recipient],
            asset_spend: AssetSpend {
                txo_map: HashMap::from([(unspent.utxo.idx, op.clone())]),
                assignments_collected: needed.clone(),
                input_btc_amt: seal_txout.value.to_sat(),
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

        let mut psbt = draft.clone();
        psbt.inputs[SWAP_SEAL_INDEX].witness_utxo = Some(seal_txout.clone());
        let btc_change = change_vout.map(|vout| BtcChange {
            vout,
            amount: psbt.unsigned_tx.output[vout as usize].value.to_sat(),
        });
        let key = format!("swap:{}", psbt.unsigned_tx.compute_txid());
        let mut transfer_info_map = BTreeMap::from([(asset_id.clone(), transfer_info)]);
        let mut rejected = HashSet::new();
        let mut reject_lists = RejectLists::new();
        let prepared = self
            ._prepare_rgb_psbt_wasm(
                &mut psbt,
                &mut transfer_info_map,
                &key,
                false,
                unspents,
                &mut runtime,
                min_confirmations,
                Some(expiration_timestamp as i64),
                btc_change,
                &mut rejected,
                &mut reject_lists,
            )
            .await;
        drop(runtime);
        if prepared?.is_none() {
            self.transfer_artifacts.remove(&key);
            return Err(swap_refused(
                "part of this asset is on its issuer's reject list",
            ));
        }

        // the colouring may only fill the commitment
        let mut expected = draft.unsigned_tx.clone();
        expected.output[SWAP_COMMITMENT_VOUT].script_pubkey = psbt.unsigned_tx.output
            [SWAP_COMMITMENT_VOUT]
            .script_pubkey
            .clone();
        if expected != psbt.unsigned_tx
            || !psbt.unsigned_tx.output[SWAP_COMMITMENT_VOUT]
                .script_pubkey
                .is_op_return()
            || psbt.unsigned_tx.output[SWAP_COMMITMENT_VOUT]
                .script_pubkey
                .len()
                != 34
        {
            self.transfer_artifacts.remove(&key);
            return Err(Error::Internal {
                details: s!("the draft changed while colouring"),
            });
        }
        let txid = psbt.unsigned_tx.compute_txid().to_string();
        let mut artifacts =
            self.transfer_artifacts
                .remove(&key)
                .ok_or_else(|| Error::Internal {
                    details: s!("the draft was coloured without artifacts"),
                })?;
        let batch_info = artifacts
            .batch_info
            .as_mut()
            .ok_or(InternalError::Unexpected)?;
        batch_info.operation_secret_key = Some(operation_sk.to_bytes().to_vec());
        batch_info.sender_transport_endpoint = Some(sender_transport_endpoint);
        batch_info.unsigned_psbt = Some(psbt.serialize());
        let info = batch_info.clone();
        // only the seal is this wallet's
        artifacts.inputs = vec![op.clone()];
        artifacts.expiration = expiration_timestamp as i64;
        self.transfer_artifacts.insert(txid.clone(), artifacts);

        self._save_transfers(
            txid.clone(),
            &transfer_info_map,
            info.extra_allocations,
            info.btc_change,
            TransferStatus::Initiated,
            min_confirmations,
            Some(expiration_timestamp as i64),
            info.operation_secret_key,
            info.sender_transport_endpoint,
            info.unsigned_psbt,
            &HashMap::new(),
        )?;

        let sale = SwapSale {
            txid,
            seal_outpoint: op.to_string(),
            asset_id,
            amount,
            seal_amount,
            price_sats,
            payout_script: payout.to_hex_string(),
            change_vout,
            recipient_id,
            coloured_psbt: psbt.to_string(),
            maker_signed_psbt: None,
            proxy_transfer_id: None,
            sender_public_key: None,
            buyer_psbt_hash: None,
            commitment: None,
            stage: SwapSaleStage::Coloured,
            created_at: now_ts,
        };
        self.database.upsert_swap_sale(sale.clone());
        self.update_backup_info(false)?;
        info!(self.logger, "Swap sale coloured");
        Ok(sale)
    }

    fn swap_sale(&self, txid: &str) -> Result<SwapSale, Error> {
        self.get_swap_sale(txid.to_string())
            .ok_or_else(|| swap_refused("no swap sale of this wallet with that TXID"))
    }

    /// Sign the seal input of a coloured sale and post the consignment to the buyer's proxy. The
    /// buyer can complete the TX from now on: the seal stays reserved until the swap goes out or
    /// is cancelled on-chain. Returns the sale with `maker_signed_psbt`.
    pub async fn swap_sale_publish(
        &mut self,
        online: Online,
        txid: String,
    ) -> Result<SwapSale, Error> {
        self.check_online(online)?;
        let cp = self.checkpoint("swap_sale_publish");
        let res = self._swap_sale_publish(txid).await;
        // keep the used flags of the endpoints a failed attempt posted to
        self.commit(cp, res, |_| false).await
    }

    async fn _swap_sale_publish(&mut self, txid: String) -> Result<SwapSale, Error> {
        let mut sale = self.swap_sale(&txid)?;
        match sale.stage {
            SwapSaleStage::Coloured => {}
            SwapSaleStage::Published | SwapSaleStage::Committed => return Ok(sale),
            s => return Err(swap_refused(format!("the sale is {s:?}"))),
        }
        let coloured = Psbt::from_str(&sale.coloured_psbt)?;
        let mut psbt = coloured.clone();
        self._sign_psbt(
            &mut psbt,
            Some(SignOptions {
                trust_witness_utxo: true,
                ..Default::default()
            }),
        )?;
        if !same_unsigned_tx(&coloured, &psbt)
            || psbt.inputs[SWAP_SEAL_INDEX].final_script_witness.is_none()
        {
            return Err(swap_refused("the wallet could not sign its output"));
        }
        // only the seal input carries this wallet's signature
        let mut maker_signed = coloured.clone();
        maker_signed.inputs[SWAP_SEAL_INDEX] = psbt.inputs[SWAP_SEAL_INDEX].clone();

        let (_, consignment_bytes) = self
            ._build_send_consignments(&txid, &coloured.unsigned_tx)
            .await?;
        let artifacts = self
            .transfer_artifacts
            .get(&txid)
            .ok_or(Error::UnknownTransfer { txid: txid.clone() })?;
        let info = artifacts
            .batch_info
            .clone()
            .ok_or(InternalError::Unexpected)?;
        let mut asset_infos = artifacts.asset_infos.clone();
        let seed: [u8; 32] = info
            .operation_secret_key
            .clone()
            .and_then(|s| s.try_into().ok())
            .ok_or(InternalError::Unexpected)?;
        let sender_sk = ed25519_from_seed(&seed);
        let sender_pubkey_hex = hex::encode(sender_sk.verifying_key().to_bytes());
        let sender_transport_endpoint = info
            .sender_transport_endpoint
            .clone()
            .ok_or(InternalError::Unexpected)?;
        let mut proxy_transfer_id = None;
        let mut post_result = Ok(());
        for (asset_id, ti) in asset_infos.iter_mut() {
            let bytes = &consignment_bytes[asset_id];
            let hash = hex::encode(sha256_digest(bytes));
            proxy_transfer_id = ti
                .recipients
                .first()
                .map(|r| r.proxy_ids(&sender_pubkey_hex).1);
            post_result = self
                .post_transfer_data(
                    &mut ti.recipients,
                    bytes,
                    asset_id,
                    &sender_sk,
                    &sender_pubkey_hex,
                    &sender_transport_endpoint,
                    &hash,
                    false,
                )
                .await;
            if post_result.is_err() {
                break;
            }
        }
        self.transfer_artifacts
            .get_mut(&txid)
            .expect("checked above")
            .asset_infos = asset_infos;
        post_result?;

        sale.maker_signed_psbt = Some(maker_signed.to_string());
        sale.proxy_transfer_id = proxy_transfer_id;
        sale.sender_public_key = Some(sender_pubkey_hex);
        sale.stage = SwapSaleStage::Published;
        self.database.upsert_swap_sale(sale.clone());
        self.update_backup_info(false)?;
        info!(self.logger, "Swap sale published");
        Ok(sale)
    }

    /// Bind the buyer's signed PSBT: combine it with the seller's signature, register the complete
    /// TX on the sender proxy (released to the buyer on its ACK) and sign the commitment. The same
    /// buyer PSBT again returns the same commitment; another one is refused.
    pub async fn swap_sale_commit(
        &mut self,
        online: Online,
        txid: String,
        buyer_signed_psbt: String,
    ) -> Result<SwapCommit, Error> {
        let cp = self.checkpoint("swap_sale_commit");
        let res = self
            ._swap_sale_commit(online, txid, buyer_signed_psbt)
            .await;
        self.commit(cp, res, |_| false).await
    }

    async fn _swap_sale_commit(
        &mut self,
        online: Online,
        txid: String,
        buyer_signed_psbt: String,
    ) -> Result<SwapCommit, Error> {
        let mut sale = self.swap_sale(&txid)?;
        let hash = crate::wallet::swap::swap_psbt_hash(&buyer_signed_psbt)?;
        let commit_of = |sale: &SwapSale| SwapCommit {
            proxy_transfer_id: sale.proxy_transfer_id.clone().unwrap_or_default(),
            txid: sale.txid.clone(),
            buyer_signed_psbt_hash: sale.buyer_psbt_hash.clone().unwrap_or_default(),
            commitment: sale.commitment.clone().unwrap_or_default(),
            sender_public_key: sale.sender_public_key.clone().unwrap_or_default(),
        };
        match (sale.stage, &sale.buyer_psbt_hash) {
            (SwapSaleStage::Committed | SwapSaleStage::Done, Some(h)) if *h == hash => {
                return Ok(commit_of(&sale));
            }
            (_, Some(_)) => {
                return Err(swap_refused("the sale is bound to another buyer PSBT"));
            }
            (SwapSaleStage::Published, None) => {}
            (s, _) => return Err(swap_refused(format!("the sale is {s:?}"))),
        }
        let coloured = Psbt::from_str(&sale.coloured_psbt)?;
        let maker_signed = Psbt::from_str(
            sale.maker_signed_psbt
                .as_deref()
                .ok_or(InternalError::Unexpected)?,
        )?;
        let (buyer, _) = parse_psbt_bytes(&buyer_signed_psbt)?;
        let (full, _) = combine_swap_psbts(&coloured, &maker_signed, &buyer)?;

        // as send_end: the complete TX on the sender proxy; the consignment is already posted
        self._send_end(online, full.to_string()).await?;

        let artifacts = self
            .transfer_artifacts
            .get(&txid)
            .ok_or(Error::UnknownTransfer { txid: txid.clone() })?;
        let seed: [u8; 32] = artifacts
            .batch_info
            .as_ref()
            .and_then(|b| b.operation_secret_key.clone())
            .and_then(|s| s.try_into().ok())
            .ok_or(InternalError::Unexpected)?;
        let sender_sk = ed25519_from_seed(&seed);
        let proxy_transfer_id = sale
            .proxy_transfer_id
            .clone()
            .ok_or(InternalError::Unexpected)?;
        sale.commitment = Some(sign_swap_commit(
            &sender_sk,
            &proxy_transfer_id,
            &txid,
            &hash,
        ));
        sale.buyer_psbt_hash = Some(hash);
        sale.stage = SwapSaleStage::Committed;
        self.database.upsert_swap_sale(sale.clone());
        self.update_backup_info(false)?;
        info!(self.logger, "Swap sale committed");
        Ok(commit_of(&sale))
    }

    /// Cancel a sale. Before it was published it is dropped at once. After, the seller's signature
    /// is out: the transfer is failed (revoking the TX on the sender proxy), the sale becomes
    /// `Cancelling` and the next send of the asset may spend the seal; send the tokens to this
    /// wallet to end it. The buyer can still complete the swap until that send confirms.
    pub async fn swap_sale_cancel(
        &mut self,
        online: Online,
        txid: String,
    ) -> Result<SwapSale, Error> {
        self.check_online(online)?;
        let cp = self.checkpoint("swap_sale_cancel");
        let res = self._swap_sale_cancel(txid).await;
        self.commit(cp, res, |_| false).await
    }

    async fn _swap_sale_cancel(&mut self, txid: String) -> Result<SwapSale, Error> {
        let mut sale = self.swap_sale(&txid)?;
        let next = match sale.stage {
            SwapSaleStage::Coloured => SwapSaleStage::Cancelled,
            SwapSaleStage::Published | SwapSaleStage::Committed => SwapSaleStage::Cancelling,
            s => return Err(swap_refused(format!("the sale is {s:?}"))),
        };
        let mut db_data = self.database.get_db_data(false)?;
        if let Some(bt) = db_data
            .batch_transfers
            .clone()
            .into_iter()
            .find(|bt| bt.txid.as_deref() == Some(txid.as_str()) && bt.is_fallible())
        {
            self._try_fail_batch_transfer_async(&bt, &mut db_data, true)
                .await?;
        }
        sale.stage = next;
        self.database.upsert_swap_sale(sale.clone());
        self.update_backup_info(false)?;
        Ok(sale)
    }

    /// Check the live sales against the chain: a sale whose TX is known (mempool included) is
    /// `Done` and its transfer completes, also when the buyer side broadcast it without the
    /// seller seeing the ACK; a sale whose seal was spent by another TX is `Cancelled`. Return
    /// the sales that changed.
    pub async fn sync_swap_sales(&mut self, online: Online) -> Result<Vec<SwapSale>, Error> {
        self.check_online(online)?;
        let cp = self.checkpoint("sync_swap_sales");
        let res = self._sync_swap_sales().await;
        self.commit(cp, res, |_| false).await
    }

    async fn _sync_swap_sales(&mut self) -> Result<Vec<SwapSale>, Error> {
        let live: Vec<SwapSale> = self
            .database
            .iter_swap_sales()
            .into_iter()
            .filter(|s| {
                matches!(
                    s.stage,
                    SwapSaleStage::Published | SwapSaleStage::Committed | SwapSaleStage::Cancelling
                )
            })
            .collect();
        if live.is_empty() {
            return Ok(vec![]);
        }
        self.fast_sync(true).await?;
        let mut changed = vec![];
        for mut sale in live {
            let swap_txid = Txid::from_str(&sale.txid).map_err(|_| InternalError::Unexpected)?;
            let known = self
                .indexer()
                .get_tx_confirmations(&sale.txid)
                .await?
                .is_some();
            if known {
                if let Some(wallet_tx) = self.bdk_wallet.get_tx(swap_txid)
                    && let Some(artifacts) = self.transfer_artifacts.get_mut(&sale.txid)
                    && artifacts.signed_tx.is_none()
                {
                    artifacts.signed_tx = Some(bdk_wallet::bitcoin::consensus::encode::serialize(
                        wallet_tx.tx_node.tx.as_ref(),
                    ));
                }
                if let Some(bt) = self
                    .database
                    .iter_batch_transfers()?
                    .into_iter()
                    .find(|bt| {
                        bt.txid.as_deref() == Some(sale.txid.as_str())
                            && matches!(
                                bt.status,
                                TransferStatus::Initiated | TransferStatus::WaitingCounterparty
                            )
                    })
                {
                    self.complete_batch_if_tx_on_chain(&bt).await?;
                }
                sale.stage = SwapSaleStage::Done;
            } else {
                let seal: BdkOutPoint = parse_outpoint(&sale.seal_outpoint)?.into();
                if self.bdk_wallet.get_utxo(seal).is_some() {
                    continue;
                }
                sale.stage = SwapSaleStage::Cancelled;
            }
            self.database.upsert_swap_sale(sale.clone());
            changed.push(sale);
        }
        if !changed.is_empty() {
            self.update_backup_info(false)?;
        }
        Ok(changed)
    }
}

impl Wallet {
    /// Buyer: build the draft of a swap paying `price_sats` plus the seal's own sats to the
    /// seller's `payout_script` (hex)
    /// for `amount` of `asset_id` from the seller's `seal_outpoint`, received on the held blind
    /// receive `recipient_id`. With `change_sats`, an output of that much goes back to the seal's
    /// script for the rest of the seller's tokens (a partial fill). This wallet's coins pay the
    /// price, that output and the fee, and stay reserved until the swap ends or
    /// [`Wallet::swap_buy_cancel`].
    #[allow(clippy::too_many_arguments)]
    pub async fn swap_buy_draft(
        &mut self,
        online: Online,
        recipient_id: String,
        asset_id: String,
        amount: u64,
        seal_outpoint: String,
        payout_script: String,
        price_sats: u64,
        change_sats: u64,
        fee_rate: u64,
    ) -> Result<SwapDraft, Error> {
        self.check_online(online)?;
        let cp = self.checkpoint("swap_buy_draft");
        let res = self
            ._swap_buy_draft(
                recipient_id,
                asset_id,
                amount,
                seal_outpoint,
                payout_script,
                price_sats,
                change_sats,
                fee_rate,
            )
            .await;
        self.commit(cp, res, |_| false).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn _swap_buy_draft(
        &mut self,
        recipient_id: String,
        asset_id: String,
        amount: u64,
        seal_outpoint: String,
        payout_script: String,
        price_sats: u64,
        change_sats: u64,
        fee_rate: u64,
    ) -> Result<SwapDraft, Error> {
        info!(self.logger, "Drafting a swap purchase...");
        if amount == 0 || price_sats == 0 {
            return Err(Error::InvalidAmountZero);
        }
        let mut buy = self
            .get_swap_buy(&recipient_id)
            .ok_or_else(|| swap_refused("hold the receive for the swap first"))?;
        if buy.draft_psbt.is_some() {
            return Err(swap_refused("this receive already has a draft"));
        }
        let fee_rate_checked = self._check_fee_rate(fee_rate)?;
        let seal_op: BdkOutPoint = parse_outpoint(&seal_outpoint)?.into();
        let payout = ScriptBuf::from_hex(payout_script.trim())
            .map_err(|_| swap_refused("bad payout script"))?;
        if self.bdk_wallet.is_mine(payout.clone()) {
            return Err(swap_refused("the seller's payout is this wallet's"));
        }
        // the seal as the chain has it, never as the page describes it
        if self.indexer().output_spender(&seal_op).await?.is_some() {
            return Err(swap_refused("the seller's output is already spent"));
        }
        let seal_tx = match self.indexer().get_tx_with_status(&seal_op.txid).await? {
            Some((tx, Some(_), _)) => tx,
            _ => return Err(swap_refused("the seller's output is not in a confirmed TX")),
        };
        let seal_txout = seal_tx
            .output
            .get(seal_op.vout as usize)
            .cloned()
            .ok_or_else(|| swap_refused("the seller's output does not exist"))?;
        if self.bdk_wallet.is_mine(seal_txout.script_pubkey.clone()) {
            return Err(swap_refused("the seller's output is this wallet's"));
        }
        if !seal_txout.script_pubkey.is_p2tr() {
            return Err(swap_refused("the seller's output is not taproot"));
        }

        self.fast_sync(false).await?;
        let mut unspendable = self._get_unspendable_bdk_outpoints()?;
        unspendable.extend(self.get_reserved_vanilla_outpoints()?);
        let seal_input = bdk_wallet::bitcoin::psbt::Input {
            witness_utxo: Some(seal_txout.clone()),
            ..Default::default()
        };
        let mut tx_builder = self.bdk_wallet.build_tx();
        tx_builder
            .unspendable(unspendable)
            .add_foreign_utxo_with_sequence(seal_op, seal_input, Weight::from_wu(66), Sequence::MAX)
            .map_err(|e| Error::Internal {
                details: e.to_string(),
            })?
            .ordering(bdk_wallet::tx_builder::TxOrdering::Untouched)
            .nlocktime(bdk_wallet::bitcoin::absolute::LockTime::ZERO)
            .set_exact_sequence(Sequence::MAX)
            .fee_rate(fee_rate_checked);
        tx_builder.add_recipient(ScriptBuf::from_bytes(vec![0x6a]), BdkAmount::ZERO);
        // the seal's own sats go back to the seller with the price, not to the buyer or the fee
        tx_builder.add_recipient(
            payout.clone(),
            BdkAmount::from_sat(price_sats + seal_txout.value.to_sat()),
        );
        if change_sats > 0 {
            tx_builder.add_recipient(
                seal_txout.script_pubkey.clone(),
                BdkAmount::from_sat(change_sats),
            );
        }
        let mut draft = tx_builder.finish().map_err(|e| match e {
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
        if draft.unsigned_tx.input[SWAP_SEAL_INDEX].previous_output != seal_op
            || draft.unsigned_tx.output[SWAP_COMMITMENT_VOUT]
                .script_pubkey
                .as_bytes()
                != [0x6a]
        {
            return Err(Error::Internal {
                details: s!("the draft does not have the swap layout"),
            });
        }
        self.add_non_witness_utxos(&mut draft);
        // the seller's output known to BDK: the fee and the TX list account for it
        self.bdk_wallet.insert_txout(seal_op, seal_txout.clone());
        self.bdk_wallet.persist(&mut self.bdk_database)?;

        let tx = &draft.unsigned_tx;
        let own_in: u64 = tx
            .input
            .iter()
            .skip(1)
            .filter_map(|i| self.bdk_wallet.get_utxo(i.previous_output))
            .map(|u| u.txout.value.to_sat())
            .sum();
        let own_out: u64 = tx
            .output
            .iter()
            .filter(|o| self.bdk_wallet.is_mine(o.script_pubkey.clone()))
            .map(|o| o.value.to_sat())
            .sum();
        let outs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        let fee_sats = (own_in + seal_txout.value.to_sat()).saturating_sub(outs);

        self._record_vanilla_begin(&draft, WalletTransactionType::PresignedPurchase)?;
        buy.asset_id = Some(asset_id);
        buy.amount = Some(amount);
        buy.price_sats = Some(price_sats);
        buy.draft_psbt = Some(draft.to_string());
        self.database.upsert_swap_buy(buy);
        self.update_backup_info(false)?;
        Ok(SwapDraft {
            psbt: draft.to_string(),
            fee_sats,
            net_spend_sats: own_in.saturating_sub(own_out),
        })
    }

    /// Buyer: sign the seller's coloured PSBT (hex or base64), once a refresh validated the held
    /// consignment: the PSBT must be this wallet's draft with only the commitment filled, carry no
    /// seller signature, and the consignment must give exactly the agreed amount of the agreed
    /// asset to the receive, anchored to its TX. Binds the signed PSBT for good.
    pub fn swap_buy_sign(
        &mut self,
        recipient_id: String,
        coloured_psbt: String,
    ) -> Result<SwapBuySigned, Error> {
        let buy = self
            .get_swap_buy(&recipient_id)
            .ok_or_else(|| swap_refused("not a swap receive"))?;
        let draft = Psbt::from_str(
            buy.draft_psbt
                .as_deref()
                .ok_or_else(|| swap_refused("no draft for this receive"))?,
        )?;
        let (coloured, _) = parse_psbt_bytes(&coloured_psbt)?;
        let commitment = &coloured.unsigned_tx.output[SWAP_COMMITMENT_VOUT].script_pubkey;
        let mut expected = draft.unsigned_tx.clone();
        expected.output[SWAP_COMMITMENT_VOUT].script_pubkey = commitment.clone();
        if expected != coloured.unsigned_tx || !commitment.is_op_return() || commitment.len() != 34
        {
            return Err(swap_refused(
                "the seller's PSBT is not the draft with the commitment filled",
            ));
        }
        let seal_in = &coloured.inputs[SWAP_SEAL_INDEX];
        if seal_in.final_script_witness.is_some()
            || seal_in.tap_key_sig.is_some()
            || !seal_in.partial_sigs.is_empty()
        {
            return Err(swap_refused(
                "the PSBT to sign must not carry the seller's signature",
            ));
        }
        let txid = coloured.unsigned_tx.compute_txid().to_string();
        let info = buy
            .received
            .clone()
            .ok_or_else(|| swap_refused("the seller's transfer has not been checked yet"))?;
        if info.txid != txid
            || Some(&info.asset_id) != buy.asset_id.as_ref()
            || Some(info.amount) != buy.amount
        {
            return Err(swap_refused(
                "the seller's transfer does not give the agreed amount for this TX",
            ));
        }
        if let (Some(t), Some(_)) = (&buy.txid, &buy.buyer_psbt_hash)
            && *t != txid
        {
            return Err(swap_refused("this receive is bound to another PSBT"));
        }

        let mut psbt = draft.clone();
        psbt.unsigned_tx.output[SWAP_COMMITMENT_VOUT].script_pubkey = commitment.clone();
        psbt.inputs[SWAP_SEAL_INDEX] = bdk_wallet::bitcoin::psbt::Input {
            witness_utxo: draft.inputs[SWAP_SEAL_INDEX].witness_utxo.clone(),
            ..Default::default()
        };
        // taproot: the sighash commits to every input's amount and script
        self._sign_psbt(
            &mut psbt,
            Some(SignOptions {
                trust_witness_utxo: true,
                ..Default::default()
            }),
        )?;
        if (1..psbt.inputs.len()).any(|i| {
            psbt.inputs[i].final_script_witness.is_none()
                && psbt.inputs[i].final_script_sig.is_none()
        }) {
            return Err(swap_refused("the wallet could not sign its inputs"));
        }
        let signed = psbt.to_string();
        self.swap_buy_stage(recipient_id, txid.clone(), signed.clone())?;
        // the coins stay reserved under the swap's TXID
        let draft_txid = draft.unsigned_tx.compute_txid().to_string();
        if let Some(row) = self.database.get_wallet_transaction_by_txid(&draft_txid)? {
            self.database.del_wallet_transaction(row.idx)?;
        }
        self._record_vanilla_begin(&psbt, WalletTransactionType::PresignedPurchase)?;
        self.update_backup_info(false)?;
        Ok(SwapBuySigned {
            hash: crate::wallet::swap::swap_psbt_hash(&signed)?,
            psbt: signed,
            txid,
        })
    }

    /// Buyer: leave a swap before signing: the receive is failed and the coins released. After
    /// signing the seller can complete the TX: spend one of the coins to end it.
    pub async fn swap_buy_cancel(
        &mut self,
        online: Online,
        recipient_id: String,
    ) -> Result<(), Error> {
        self.check_online(online.clone())?;
        let buy = self
            .get_swap_buy(&recipient_id)
            .ok_or_else(|| swap_refused("not a swap receive"))?;
        if buy.buyer_psbt_hash.is_some() {
            return Err(swap_refused(
                "already signed: spend one of the swap's coins to end it",
            ));
        }
        if let Some(draft) = buy.draft_psbt.as_deref() {
            let draft_txid = Psbt::from_str(draft)?
                .unsigned_tx
                .compute_txid()
                .to_string();
            if let Some(row) = self.database.get_wallet_transaction_by_txid(&draft_txid)? {
                self.database.del_wallet_transaction(row.idx)?;
            }
        }
        let db_data = self.database.get_db_data(false)?;
        let idx = db_data
            .transfers
            .iter()
            .find(|t| t.incoming && t.recipient_id.as_deref() == Some(recipient_id.as_str()))
            .and_then(|t| {
                db_data
                    .asset_transfers
                    .iter()
                    .find(|a| a.idx == t.asset_transfer_idx)
                    .map(|a| a.batch_transfer_idx)
            });
        if let Some(idx) = idx {
            self.fail_transfers(online, Some(idx), false, true).await?;
        }
        self.database.remove_swap_buy(&recipient_id);
        self.update_backup_info(false)?;
        Ok(())
    }
}
