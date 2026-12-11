//! Pre-signed sales ("instant offers") on regtest: list, buy, settle, cancel.

use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

mod utils;

use base64::{Engine as _, engine::general_purpose};
use rgb_lib_wasm::bitcoin::{Address, Network};
use rgb_lib_wasm::keys::{WitnessVersion, generate_keys};
use rgb_lib_wasm::wallet::presigned::{PresignedOffer, PresignedOfferStatus};
use rgb_lib_wasm::wallet::{
    AssetFilter, DatabaseType, Online, SinglesigKeys, TransferKind, TransferScope, Wallet,
    WalletData,
};
use rgb_lib_wasm::{
    AssetSchema, Assignment, BitcoinNetwork, FileContent, RgbTransfer, TransferStatus,
};
use std::collections::HashMap;
use std::str::FromStr;
use utils::*;

const AMOUNT: u64 = 300;
const PRICE: u64 = 20_000;

fn wallet_data(dir: &str) -> (WalletData, SinglesigKeys) {
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    (
        WalletData {
            // a fresh directory each run: a wallet made with `new` cannot save over a stored one
            data_dir: format!("/tmp/{dir}_{}", (js_sys::Math::random() * 1e9) as u64),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: 5,
            supported_schemas: vec![AssetSchema::Nia],
            allow_reckless_schemas: false,
            address_reuse_vanilla: false,
            address_reuse_colored_auto: false,
        },
        SinglesigKeys::from_keys(&keys, None),
    )
}

async fn new_wallet(dir: &str) -> (Wallet, Online) {
    let (wd, keys) = wallet_data(dir);
    let mut wallet = Wallet::new(wd, keys).await.unwrap();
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

fn script_hex(address: &str) -> String {
    Address::from_str(address)
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
        .script_pubkey()
        .to_hex_string()
}

/// A seller with `AMOUNT` of a new NIA alone on one output, and that output.
async fn seller_with_asset(dir: &str) -> (Wallet, Online, String, String) {
    let (mut seller, online) = new_wallet(dir).await;
    let nia = seller
        .issue_asset_nia(s("PSLD"), s("Presigned listing"), 0, vec![AMOUNT])
        .unwrap();
    let unspents = seller
        .list_unspents(Some(online.clone()), false, false)
        .await
        .unwrap();
    let outpoint = unspents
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

fn s(v: &str) -> String {
    v.to_string()
}

async fn list(
    seller: &mut Wallet,
    online: &Online,
    asset_id: &str,
    outpoint: &str,
) -> PresignedOffer {
    let payout = script_hex(&seller.get_address().unwrap());
    seller
        .presign_sale(
            online.clone(),
            asset_id.to_string(),
            AMOUNT,
            outpoint.to_string(),
            payout,
            PRICE,
        )
        .await
        .unwrap()
}

/// A buyer's witness receive for the listing, the asset imported from the listing.
async fn buyer_receive(buyer: &mut Wallet, online: &Online, offer: &PresignedOffer) -> String {
    let consignment = general_purpose::STANDARD
        .decode(&offer.consignment)
        .unwrap();
    buyer
        .save_new_asset(
            online.clone(),
            RgbTransfer::load(&consignment[..]).unwrap(),
            offer.template_txid.clone(),
        )
        .await
        .unwrap();
    witness_rcv(
        buyer,
        online,
        Some(offer.asset_id.clone()),
        Assignment::Fungible(offer.amount),
        default_rcv_expiration(),
        vec![transport_endpoint(PROXY_URL)],
    )
    .await
    .unwrap()
    .recipient_id
}

#[wasm_bindgen_test]
async fn test_presigned_sale_end_to_end() {
    let (mut seller, online, asset_id, outpoint) = seller_with_asset("rgb_presign_seller").await;
    let offer = list(&mut seller, &online, &asset_id, &outpoint).await;
    assert_eq!(offer.status, PresignedOfferStatus::Open);
    assert_eq!(offer.price_sats, PRICE);
    assert_eq!(seller.reserved_outpoints(), vec![outpoint.clone()]);
    // listing it again is refused
    let payout = script_hex(&seller.get_address().unwrap());
    assert!(
        seller
            .presign_sale(
                online.clone(),
                asset_id.clone(),
                AMOUNT,
                outpoint.clone(),
                payout,
                PRICE
            )
            .await
            .is_err()
    );
    // the listed output is out of the seller's sends
    let (mut other, other_online) = new_wallet("rgb_presign_other").await;
    let rcv = witness_rcv(
        &mut other,
        &other_online,
        None,
        Assignment::Fungible(10),
        default_rcv_expiration(),
        vec![transport_endpoint(PROXY_URL)],
    )
    .await
    .unwrap();
    let recipient_map = HashMap::from([(
        asset_id.clone(),
        vec![recipient(&rcv.recipient_id, 10, Some(1000), PROXY_URL)],
    )]);
    assert!(
        seller
            .send_begin(
                online.clone(),
                recipient_map,
                false,
                1,
                1,
                default_send_expiration(),
                Some(transport_endpoint(PROXY_URL)),
                None,
                true,
            )
            .await
            .is_err(),
        "a send must not spend the listed output"
    );

    // the buyer
    let (mut buyer, buyer_online) = new_wallet("rgb_presign_buyer").await;
    let rid = buyer_receive(&mut buyer, &buyer_online, &offer).await;
    let consignment = general_purpose::STANDARD
        .decode(&offer.consignment)
        .unwrap();
    // the page's amount must match
    assert!(
        buyer
            .presigned_buy_begin(
                buyer_online.clone(),
                offer.psbt.clone(),
                consignment.clone(),
                asset_id.clone(),
                AMOUNT + 1,
                rid.clone(),
                2,
                vec![],
                offer.media.clone(),
            )
            .await
            .is_err()
    );
    // the seller cannot buy its own listing
    assert!(seller.check_presigned_listing(offer.psbt.clone()).is_err());

    let buy = buyer
        .presigned_buy_begin(
            buyer_online.clone(),
            offer.psbt.clone(),
            consignment.clone(),
            asset_id.clone(),
            AMOUNT,
            rid.clone(),
            2,
            vec![],
            offer.media.clone(),
        )
        .await
        .unwrap();
    assert_eq!(buy.price_sats, PRICE);
    assert_eq!(
        buyer.list_pending_vanilla_txs().unwrap().len(),
        1,
        "the coins are reserved"
    );
    assert!(buy.net_spend_sats >= PRICE + buy.fee_sats);
    let signed = buyer.sign_psbt(buy.psbt.clone(), None).unwrap();
    let res = buyer
        .presigned_buy_end(
            buyer_online.clone(),
            signed,
            offer.psbt.clone(),
            consignment.clone(),
            rid.clone(),
            true,
        )
        .await
        .unwrap();
    assert_eq!(res.txid, buy.txid);
    assert_eq!(res.status, TransferStatus::WaitingConfirmations);
    assert!(res.broadcast);

    // before settlement the purchase is counted once, and the seller no longer spends the output
    let incoming = |w: &Wallet| -> Vec<_> {
        w.list_transfers(AssetFilter::Id(asset_id.clone()), TransferScope::All)
            .unwrap()
            .into_iter()
            .filter(|t| t.kind != TransferKind::Send && t.kind != TransferKind::Issuance)
            .map(|t| (t.kind, t.status, t.requested_assignment, t.assignments))
            .collect()
    };
    let b = buyer.get_asset_balance(asset_id.clone()).unwrap();
    let pending = incoming(&buyer);
    assert!(
        b.future == AMOUNT && pending.len() == 1,
        "buyer before settlement: {b:?} transfers {pending:?}"
    );
    full_sync(&mut seller, &online).await;
    let sb = seller.get_asset_balance(asset_id.clone()).unwrap();
    assert_eq!(
        sb.spendable, 0,
        "seller after the sale is broadcast: {sb:?}"
    );

    settle(&mut buyer, &buyer_online, &[rid.clone()]).await;
    assert_eq!(
        buyer.get_asset_balance(asset_id.clone()).unwrap().settled,
        AMOUNT
    );

    // the seller sees the sale
    let changed = seller.sync_presigned_offers(online.clone()).await.unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].status, PresignedOfferStatus::Sold);
    assert_eq!(changed[0].spending_txid.as_deref(), Some(buy.txid.as_str()));
    assert!(seller.reserved_outpoints().is_empty());
    assert_eq!(
        seller.get_asset_balance(asset_id.clone()).unwrap().settled,
        0
    );
    // the sale is in the seller's history as a settled send, and both TX lists read
    let sale = seller
        .list_transfers(AssetFilter::Id(asset_id.clone()), TransferScope::All)
        .unwrap()
        .into_iter()
        .find(|t| t.txid.as_deref() == Some(buy.txid.as_str()))
        .expect("the sale is recorded");
    assert_eq!(sale.kind, TransferKind::Send);
    assert_eq!(sale.status, TransferStatus::Settled);
    assert!(seller.get_consignment(sale.idx).unwrap().is_some());
    full_sync(&mut seller, &online).await;
    assert!(
        seller
            .list_transactions(Some(online.clone()), true)
            .await
            .unwrap()
            .iter()
            .any(|t| t.txid == buy.txid)
    );
    // the buyer's coins are no longer reserved: the purchase spent them
    assert!(buyer.list_pending_vanilla_txs().unwrap().is_empty());
    assert!(
        buyer
            .list_transactions(Some(buyer_online.clone()), true)
            .await
            .unwrap()
            .iter()
            .any(|t| t.txid == buy.txid && t.fee > 0)
    );

    // the bought tokens have a valid history for anyone else: the buyer sends some on
    let rcv2 = witness_rcv(
        &mut other,
        &other_online,
        None,
        Assignment::Fungible(100),
        default_rcv_expiration(),
        vec![transport_endpoint(PROXY_URL)],
    )
    .await
    .unwrap();
    let recipient_map = HashMap::from([(
        asset_id.clone(),
        vec![recipient(&rcv2.recipient_id, 100, Some(1000), PROXY_URL)],
    )]);
    buyer
        .send(
            buyer_online.clone(),
            recipient_map,
            false,
            1,
            1,
            default_send_expiration(),
            Some(transport_endpoint(PROXY_URL)),
        )
        .await
        .unwrap();
    for _ in 0..3 {
        refresh(&mut other, &other_online).await;
        refresh(&mut buyer, &buyer_online).await;
    }
    settle(&mut other, &other_online, &[rcv2.recipient_id.clone()]).await;
    assert_eq!(
        other.get_asset_balance(asset_id.clone()).unwrap().settled,
        100
    );

    // reloads keep the offer
    let (saved, _) = saved_wallet(&seller).await;
    let offers = saved.list_presigned_offers();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].status, PresignedOfferStatus::Sold);
}

#[wasm_bindgen_test]
async fn test_presigned_sale_cancel_and_tamper() {
    let (mut seller, online, asset_id, outpoint) = seller_with_asset("rgb_presign_cancel").await;
    let offer = list(&mut seller, &online, &asset_id, &outpoint).await;

    // a tampered consignment is refused before any signature, the receive stays open
    let (mut buyer, buyer_online) = new_wallet("rgb_presign_cancel_buyer").await;
    let rid = buyer_receive(&mut buyer, &buyer_online, &offer).await;
    let mut bad = general_purpose::STANDARD
        .decode(&offer.consignment)
        .unwrap();
    let last = bad.len() - 40;
    bad[last] ^= 0xff;
    assert!(
        buyer
            .presigned_buy_begin(
                buyer_online.clone(),
                offer.psbt.clone(),
                bad,
                asset_id.clone(),
                AMOUNT,
                rid.clone(),
                2,
                vec![],
                offer.media.clone(),
            )
            .await
            .is_err()
    );
    assert_eq!(
        transfer_of(&buyer, &rid).status,
        TransferStatus::WaitingCounterparty
    );

    // a begun purchase the user declines: aborting it releases the coins
    let consignment = general_purpose::STANDARD
        .decode(&offer.consignment)
        .unwrap();
    let begun = buyer
        .presigned_buy_begin(
            buyer_online.clone(),
            offer.psbt.clone(),
            consignment,
            asset_id.clone(),
            AMOUNT,
            rid.clone(),
            2,
            vec![],
            offer.media.clone(),
        )
        .await
        .unwrap();
    assert_eq!(buyer.list_pending_vanilla_txs().unwrap().len(), 1);
    buyer.abort_pending_vanilla_tx(begun.txid).await.unwrap();
    assert!(buyer.list_pending_vanilla_txs().unwrap().is_empty());

    // reloads keep the offer and its reservation
    let (saved, _) = saved_wallet(&seller).await;
    assert_eq!(saved.reserved_outpoints(), vec![outpoint.clone()]);

    // cancel: the seller moves the tokens to itself
    seller.cancel_presigned_offer(outpoint.clone()).unwrap();
    let rcv = witness_rcv(
        &mut seller,
        &online,
        None,
        Assignment::Fungible(AMOUNT),
        default_rcv_expiration(),
        vec![transport_endpoint(PROXY_URL)],
    )
    .await
    .unwrap();
    let recipient_map = HashMap::from([(
        asset_id.clone(),
        vec![recipient(&rcv.recipient_id, AMOUNT, Some(1000), PROXY_URL)],
    )]);
    seller
        .send(
            online.clone(),
            recipient_map,
            false,
            1,
            1,
            default_send_expiration(),
            Some(transport_endpoint(PROXY_URL)),
        )
        .await
        .unwrap();
    settle(&mut seller, &online, &[rcv.recipient_id.clone()]).await;
    let changed = seller.sync_presigned_offers(online.clone()).await.unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].status, PresignedOfferStatus::Cancelled);
    assert_eq!(
        seller.get_asset_balance(asset_id.clone()).unwrap().settled,
        AMOUNT
    );

    // the listing is unavailable to a buyer now
    let consignment = general_purpose::STANDARD
        .decode(&offer.consignment)
        .unwrap();
    let err = buyer
        .presigned_buy_begin(
            buyer_online.clone(),
            offer.psbt.clone(),
            consignment,
            asset_id.clone(),
            AMOUNT,
            rid,
            2,
            vec![],
            offer.media.clone(),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("unavailable"), "{err}");
}
