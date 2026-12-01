//! Interactive swaps (UniSat's "pure P2P" flow) on regtest: the seven steps between two wallets.

use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

mod utils;

use rgb_lib_wasm::bitcoin::{Address, Network};
use rgb_lib_wasm::wallet::swap::SwapSaleStage;
use rgb_lib_wasm::wallet::{
    AssetFilter, DatabaseType, Online, SinglesigKeys, TransferKind, TransferScope, Wallet,
    WalletData,
};
use rgb_lib_wasm::{AssetSchema, Assignment, BitcoinNetwork, TransferStatus, WitnessVersion};
use std::str::FromStr;
use utils::*;

const AMOUNT: u64 = 300;
const PRICE: u64 = 20_000;

fn wallet_data(dir: &str) -> (WalletData, SinglesigKeys) {
    let keys = rgb_lib_wasm::generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    (
        WalletData {
            data_dir: format!("/tmp/{dir}_{}", (js_sys::Math::random() * 1e9) as u64),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: 5,
            supported_schemas: vec![AssetSchema::Nia],
            allow_reckless_schemas: false,
        },
        SinglesigKeys::from_keys(&keys, None),
    )
}

async fn new_wallet(dir: &str) -> (Wallet, Online) {
    let (wd, keys) = wallet_data(dir);
    let mut wallet = Wallet::new(wd, keys).unwrap();
    let online = wallet.go_online(go_online_options(false)).await.unwrap();
    fund_and_sync(&mut wallet, &online, "1.0").await;
    let unsigned = wallet
        .create_utxos_begin(
            online.clone(),
            true,
            false,
            Some(4),
            Some(10_000),
            1,
            true,
            false,
        )
        .await
        .unwrap();
    let signed = wallet.sign_psbt(unsigned, None).unwrap();
    wallet
        .create_utxos_end(online.clone(), signed)
        .await
        .unwrap();
    mine_blocks(1).await;
    wait_for_esplora_sync().await;
    full_sync(&mut wallet, &online).await;
    (wallet, online)
}

fn s(v: &str) -> String {
    v.to_string()
}

fn script_hex(address: &str) -> String {
    Address::from_str(address)
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
        .script_pubkey()
        .to_hex_string()
}

/// A seller with `amount` of a new NIA alone on one output, and that output.
async fn seller_with_asset(dir: &str, amount: u64) -> (Wallet, Online, String, String) {
    let (mut seller, online) = new_wallet(dir).await;
    let nia = seller
        .issue_asset_nia(s("SWAP"), s("Swap test"), 0, vec![amount])
        .unwrap();
    let outpoint = seller
        .list_unspents(Some(online.clone()), false, false)
        .await
        .unwrap()
        .iter()
        .find(|u| {
            u.rgb_allocations
                .iter()
                .any(|a| a.asset_id.as_deref() == Some(nia.asset_id.as_str()))
        })
        .unwrap()
        .utxo
        .outpoint
        .to_string();
    (seller, online, nia.asset_id, outpoint)
}

struct Begin<'a> {
    rid: &'a str,
    fill: u64,
    draft: &'a str,
    asset_id: &'a str,
    seal: &'a str,
    payout: &'a str,
    partial: bool,
}

impl Begin<'_> {
    async fn run(
        &self,
        seller: &mut Wallet,
        online: &Online,
        price: u64,
    ) -> Result<rgb_lib_wasm::wallet::swap::SwapSale, rgb_lib_wasm::Error> {
        seller
            .swap_sale_begin(
                online.clone(),
                recipient(self.rid, self.fill, None, PROXY_URL),
                self.asset_id.to_string(),
                self.fill,
                self.draft.to_string(),
                self.seal.to_string(),
                self.payout.to_string(),
                price,
                self.partial,
                1,
                default_send_expiration(),
                transport_endpoint(PROXY_URL),
            )
            .await
    }
}

/// Run the seven steps for `fill` of the seller's seal; return the swap TXID.
async fn swap(
    seller: &mut Wallet,
    online: &Online,
    buyer: &mut Wallet,
    buyer_online: &Online,
    asset_id: &str,
    seal: &str,
    fill: u64,
    partial: bool,
) -> String {
    let payout = script_hex(&seller.get_address().unwrap());

    // 2. the buyer: a held blind receive and the draft
    let rid = blind_rcv(
        buyer,
        buyer_online,
        None,
        Assignment::Fungible(fill),
        default_rcv_expiration(),
        vec![transport_endpoint(PROXY_URL)],
    )
    .await
    .unwrap()
    .recipient_id;
    buyer.swap_buy_hold(rid.clone()).unwrap();
    let draft = buyer
        .swap_buy_draft(
            buyer_online.clone(),
            rid.clone(),
            asset_id.to_string(),
            fill,
            seal.to_string(),
            payout.clone(),
            PRICE,
            if partial { 600 } else { 0 },
            2,
        )
        .await
        .unwrap();
    assert!(draft.net_spend_sats >= PRICE + draft.fee_sats);

    // 3. the seller colours and publishes
    let begin = Begin {
        rid: &rid,
        fill,
        draft: &draft.psbt,
        asset_id,
        seal,
        payout: &payout,
        partial,
    };
    // a draft paying less than the price is refused
    assert!(begin.run(seller, online, PRICE + 1_000_000).await.is_err());
    let sale = begin.run(seller, online, PRICE).await.unwrap();
    assert_eq!(sale.stage, SwapSaleStage::Coloured);
    // the seal is out of other operations
    assert!(begin.run(seller, online, PRICE).await.is_err());
    let sale = seller
        .swap_sale_publish(online.clone(), sale.txid.clone())
        .await
        .unwrap();
    assert_eq!(sale.stage, SwapSaleStage::Published);

    // 4. the buyer checks the held consignment and signs
    refresh(buyer, buyer_online).await;
    let info = buyer.swap_receive_info(rid.clone()).unwrap().unwrap();
    assert_eq!(info.txid, sale.txid);
    assert_eq!(info.amount, fill);
    assert_eq!(
        transfer_of(buyer, &rid).status,
        TransferStatus::WaitingCounterparty,
        "the ACK is held"
    );
    // the seller's signed PSBT is refused: the buyer signs the unsigned colored one
    assert!(
        buyer
            .swap_buy_sign(rid.clone(), sale.maker_signed_psbt.clone().unwrap())
            .is_err()
    );
    let signed = buyer
        .swap_buy_sign(rid.clone(), sale.coloured_psbt.clone())
        .unwrap();
    assert_eq!(signed.txid, sale.txid);

    // 5. the seller commits; the same PSBT again gives the same commitment
    let commit = seller
        .swap_sale_commit(online.clone(), sale.txid.clone(), signed.psbt.clone())
        .await
        .unwrap();
    assert_eq!(commit.buyer_signed_psbt_hash, signed.hash);
    let again = seller
        .swap_sale_commit(online.clone(), sale.txid.clone(), signed.psbt.clone())
        .await
        .unwrap();
    assert_eq!(again.commitment, commit.commitment);

    // 6. the buyer checks the commitment, ACKs and broadcasts
    let mut wrong = commit.commitment.clone();
    wrong.replace_range(0..2, if wrong.starts_with("00") { "01" } else { "00" });
    assert!(buyer.swap_buy_commit_check(rid.clone(), wrong).is_err());
    buyer
        .swap_buy_commit_check(rid.clone(), commit.commitment.clone())
        .unwrap();
    refresh(buyer, buyer_online).await;
    assert_eq!(
        transfer_of(buyer, &rid).status,
        TransferStatus::WaitingConfirmations
    );

    // 7. the seller sees the ACK
    refresh(seller, online).await;
    let synced = seller.sync_swap_sales(online.clone()).await.unwrap();
    assert!(
        synced
            .iter()
            .any(|s| s.txid == sale.txid && s.stage == SwapSaleStage::Done)
    );

    settle(buyer, buyer_online, std::slice::from_ref(&rid)).await;
    full_sync(seller, online).await;
    refresh(seller, online).await;
    sale.txid
}

#[wasm_bindgen_test]
async fn test_swap_whole_lot() {
    let (mut seller, online, asset_id, seal) = seller_with_asset("rgb_swap_seller", AMOUNT).await;
    let (mut buyer, buyer_online) = new_wallet("rgb_swap_buyer").await;
    let txid = swap(
        &mut seller,
        &online,
        &mut buyer,
        &buyer_online,
        &asset_id,
        &seal,
        AMOUNT,
        false,
    )
    .await;
    assert_eq!(
        buyer.get_asset_balance(asset_id.clone()).unwrap().settled,
        AMOUNT
    );
    assert_eq!(
        seller.get_asset_balance(asset_id.clone()).unwrap().settled,
        0
    );
    let sent = seller
        .list_transfers(AssetFilter::Id(asset_id.clone()), TransferScope::All)
        .unwrap()
        .into_iter()
        .find(|t| t.txid.as_deref() == Some(txid.as_str()))
        .expect("the sale is recorded");
    assert_eq!(sent.kind, TransferKind::Send);
    assert_eq!(sent.status, TransferStatus::Settled);
    assert!(seller.list_swap_sales()[0].stage == SwapSaleStage::Done);
}

#[wasm_bindgen_test]
async fn test_swap_partial_fill() {
    let (mut seller, online, asset_id, seal) =
        seller_with_asset("rgb_swap_pseller", AMOUNT * 2).await;
    let (mut buyer, buyer_online) = new_wallet("rgb_swap_pbuyer").await;
    swap(
        &mut seller,
        &online,
        &mut buyer,
        &buyer_online,
        &asset_id,
        &seal,
        AMOUNT,
        true,
    )
    .await;
    assert_eq!(
        buyer.get_asset_balance(asset_id.clone()).unwrap().settled,
        AMOUNT
    );
    // the rest came back on the 600-sat output
    assert_eq!(
        seller.get_asset_balance(asset_id.clone()).unwrap().settled,
        AMOUNT
    );
}

#[wasm_bindgen_test]
async fn test_swap_cancel() {
    let (mut seller, online, asset_id, seal) = seller_with_asset("rgb_swap_cseller", AMOUNT).await;
    let (mut buyer, buyer_online) = new_wallet("rgb_swap_cbuyer").await;
    let payout = script_hex(&seller.get_address().unwrap());
    let rid = blind_rcv(
        &mut buyer,
        &buyer_online,
        None,
        Assignment::Fungible(AMOUNT),
        default_rcv_expiration(),
        vec![transport_endpoint(PROXY_URL)],
    )
    .await
    .unwrap()
    .recipient_id;
    buyer.swap_buy_hold(rid.clone()).unwrap();
    let draft = buyer
        .swap_buy_draft(
            buyer_online.clone(),
            rid.clone(),
            asset_id.clone(),
            AMOUNT,
            seal.clone(),
            payout.clone(),
            PRICE,
            0,
            2,
        )
        .await
        .unwrap();
    let sale = seller
        .swap_sale_begin(
            online.clone(),
            recipient(&rid, AMOUNT, None, PROXY_URL),
            asset_id.clone(),
            AMOUNT,
            draft.psbt.clone(),
            seal.clone(),
            payout,
            PRICE,
            false,
            1,
            default_send_expiration(),
            transport_endpoint(PROXY_URL),
        )
        .await
        .unwrap();
    // before publishing: dropped at once, the seal free again
    let cancelled = seller
        .swap_sale_cancel(online.clone(), sale.txid.clone())
        .await
        .unwrap();
    assert_eq!(cancelled.stage, SwapSaleStage::Cancelled);
    assert_eq!(
        seller
            .get_asset_balance(asset_id.clone())
            .unwrap()
            .spendable,
        AMOUNT
    );
    // the buyer leaves before signing: coins released
    buyer
        .swap_buy_cancel(buyer_online.clone(), rid.clone())
        .await
        .unwrap();
    assert!(buyer.list_pending_vanilla_txs().unwrap().is_empty());
    assert_eq!(transfer_of(&buyer, &rid).status, TransferStatus::Failed);
}
