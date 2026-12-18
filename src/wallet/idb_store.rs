//! IndexedDB persistence for WASM wallet snapshots.

use bdk_wallet::ChangeSet;
use serde::{Deserialize, Serialize};
use wasm_bindgen::{JsCast, JsValue, prelude::wasm_bindgen};

use std::collections::{BTreeSet, HashMap};

use rgbstd::persistence::Stock;

use crate::{
    Error,
    database::{memory_db::InMemoryDb, rgb_store::MemRgbStore},
    utils::MemStock,
};

const DB_NAME: &str = "rgb_lib_wallet";
const DB_VERSION: u32 = 1;
const STORE_NAME: &str = "snapshots";

/// A serializable snapshot of wallet state for IndexedDB persistence.
#[derive(Serialize, Deserialize)]
pub(crate) struct WalletSnapshot {
    /// Random id of the wallet object that wrote this snapshot.
    pub writer: u64,
    /// Monotonic wallet-local snapshot sequence used to reject stale writes.
    pub sequence: u64,
    /// The in-memory RGB-lib database.
    pub db: InMemoryDb,
    /// The BDK wallet changeset.
    pub bdk_changeset: Option<ChangeSet>,
    /// Artifacts of RGB operations, and the consignments of ended ones, keyed by TXID.
    pub(crate) transfer_artifacts: HashMap<String, crate::wallet::TransferArtifacts>,
    /// Received consignment bytes keyed by receive dir of the transfer.
    #[serde(default)]
    pub received_consignments: HashMap<String, Vec<u8>>,
    /// Proxy data of each received consignment keyed by receive dir of the transfer.
    pub(crate) received_consignment_meta: HashMap<String, super::ReceivedConsignmentMeta>,
    /// History TXs that must reach the safe height, keyed by receive dir of the transfer.
    pub(crate) received_unsafe_txids: HashMap<String, BTreeSet<String>>,
    /// Signed TXs released by the sender proxy keyed by receive dir of the transfer.
    pub received_signed_txs: HashMap<String, Vec<u8>>,
    /// Received mints keyed by receive dir of the transfer.
    pub(crate) received_mints: HashMap<String, super::ReceivedMint>,
    /// Mint locks a received consignment waits for, keyed by receive dir of the transfer.
    pub(crate) pending_mint_locks: HashMap<String, super::PendingMintLocks>,
    /// Media bytes keyed by hex digest.
    pub(crate) media: HashMap<String, Vec<u8>>,
    /// Encoded RGB store (base64).
    pub rgb_store: String,
    /// Settings and public keys of the wallet.
    pub(crate) manifest: super::WalletManifest,
    /// Version that the wallet last wrote or restored, per store label.
    pub(crate) backup_versions: HashMap<String, i64>,
}

/// What a save reads of the stored snapshot. The rest can have the shape of an older version,
/// which only a load upgrades.
#[derive(Deserialize)]
struct SnapshotOrigin {
    writer: u64,
    sequence: u64,
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = IDBDatabase)]
    type Db;

    #[wasm_bindgen(catch, method, structural, js_name = transaction)]
    fn transaction_with_options(
        this: &Db,
        store: &str,
        mode: &str,
        options: &js_sys::Object,
    ) -> Result<web_sys::IdbTransaction, JsValue>;
}

async fn open_db() -> Result<idb::Database, String> {
    idb::Database::builder(DB_NAME)
        .version(DB_VERSION)
        .add_object_store(idb::ObjectStore::builder(STORE_NAME))
        .build()
        .await
        .map_err(|e| format!("IndexedDB open error: {e:?}"))
}

/// Save a wallet snapshot to IndexedDB under the given key.
///
/// `loaded` is the writer and sequence of the snapshot this wallet loaded from IndexedDB.
/// Fail when nothing is written: the stored snapshot is not from this wallet, or it is not older.
pub(crate) async fn save_snapshot(
    key: &str,
    snapshot: &WalletSnapshot,
    loaded: Option<(u64, u64)>,
) -> Result<(), String> {
    let db = web_sys::IdbDatabase::from(open_db().await?);
    let options = js_sys::Object::new();
    js_sys::Reflect::set(&options, &"durability".into(), &"strict".into())
        .map_err(|e| format!("IndexedDB transaction error: {e:?}"))?;
    let tx = idb::Transaction::from(
        db.unchecked_ref::<Db>()
            .transaction_with_options(STORE_NAME, "readwrite", &options)
            .map_err(|e| format!("IndexedDB transaction error: {e:?}"))?,
    );
    let store = tx
        .object_store(STORE_NAME)
        .map_err(|e| format!("IndexedDB store error: {e:?}"))?;

    let json_str = serde_json::to_string(snapshot).map_err(|e| format!("Serialize error: {e}"))?;
    let js_key = JsValue::from_str(key);
    if let Some(existing) = store
        .get(js_key.clone())
        .map_err(|e| format!("IndexedDB get error: {e:?}"))?
        .await
        .map_err(|e| format!("IndexedDB get error: {e:?}"))?
    {
        let json = existing
            .as_string()
            .ok_or_else(|| "IndexedDB value is not a string".to_string())?;
        let existing: SnapshotOrigin =
            serde_json::from_str(&json).map_err(|e| format!("Deserialize error: {e}"))?;
        if (existing.writer != snapshot.writer
            && Some((existing.writer, existing.sequence)) != loaded)
            || existing.sequence >= snapshot.sequence
        {
            tx.await
                .map_err(|e| format!("IndexedDB commit error: {e:?}"))?;
            return Err(format!(
                "IndexedDB keeps snapshot {} of writer {}",
                existing.sequence, existing.writer
            ));
        }
    }
    let js_val = JsValue::from_str(&json_str);

    store
        .put(&js_val, Some(&js_key))
        .map_err(|e| format!("IndexedDB put error: {e:?}"))?
        .await
        .map_err(|e| format!("IndexedDB put error: {e:?}"))?;
    tx.await
        .map_err(|e| format!("IndexedDB commit error: {e:?}"))?;
    Ok(())
}

/// Ask the browser to keep this origin's storage. A refusal is logged, not returned.
pub(crate) fn request_persistent_storage() {
    use web_sys::console;

    if cfg!(not(target_arch = "wasm32")) {
        return;
    }

    let promise = match js_sys::Reflect::get(&js_sys::global(), &"navigator".into())
        .and_then(|navigator| js_sys::Reflect::get(&navigator, &"storage".into()))
        .and_then(|storage| storage.dyn_into::<web_sys::StorageManager>())
        .and_then(|storage| storage.persist())
    {
        Ok(promise) => promise,
        Err(e) => {
            console::warn_1(&format!("persistent storage is not available: {e:?}").into());
            return;
        }
    };
    wasm_bindgen_futures::spawn_local(async move {
        match wasm_bindgen_futures::JsFuture::from(promise).await {
            Ok(granted) => console::log_1(
                &format!("persistent storage granted: {}", granted.is_truthy()).into(),
            ),
            Err(e) => console::warn_1(&format!("persistent storage request failed: {e:?}").into()),
        }
    });
}

/// Writes the snapshots of one wallet to IndexedDB in turn.
#[derive(Default)]
pub(crate) struct SaveQueue {
    turn: tokio::sync::Mutex<()>,
    /// Newest sequence written.
    written: std::cell::Cell<u64>,
    /// Error of the last write, until a write commits.
    failed: std::cell::RefCell<Option<String>>,
}

impl SaveQueue {
    /// Write the snapshot after the writes before it.
    /// Skip a snapshot older than one written: that one holds its state.
    pub(crate) async fn write(
        &self,
        key: &str,
        snapshot: &WalletSnapshot,
        loaded: Option<(u64, u64)>,
    ) -> Result<(), String> {
        let _turn = self.turn.lock().await;
        if snapshot.sequence <= self.written.get() {
            return Ok(());
        }
        let res = save_snapshot(key, snapshot, loaded).await;
        if res.is_ok() {
            self.written.set(snapshot.sequence);
        }
        *self.failed.borrow_mut() = res.clone().err();
        res
    }

    /// Error of a write that no later write has fixed.
    pub(crate) fn failed(&self) -> Option<String> {
        self.failed.borrow().clone()
    }
}

/// Serialize the RGB store of a stock to base64 for snapshot persistence.
pub(crate) fn serialize_stock(stock: &MemStock) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose};

    let bytes = stock.as_store().to_bytes().ok()?;
    Some(general_purpose::STANDARD.encode(bytes))
}

/// Deserialize an RGB Stock from base64.
pub(crate) fn deserialize_stock(store_b64: &str) -> Result<MemStock, String> {
    use base64::{Engine as _, engine::general_purpose};

    let bytes = general_purpose::STANDARD
        .decode(store_b64)
        .map_err(|e| e.to_string())?;
    Ok(Stock::with(MemRgbStore::from_bytes(&bytes)?))
}

async fn load_value(key: &str) -> Result<Option<JsValue>, String> {
    let db = open_db().await?;
    let tx = db
        .transaction(&[STORE_NAME], idb::TransactionMode::ReadOnly)
        .map_err(|e| format!("IndexedDB transaction error: {e:?}"))?;
    let store = tx
        .object_store(STORE_NAME)
        .map_err(|e| format!("IndexedDB store error: {e:?}"))?;

    let js_key = JsValue::from_str(key);
    store
        .get(js_key)
        .map_err(|e| format!("IndexedDB get error: {e:?}"))?
        .await
        .map_err(|e| format!("IndexedDB get error: {e:?}"))
}

#[derive(Deserialize)]
struct ManifestVersion {
    version: u8,
}

#[derive(Deserialize)]
struct SnapshotVersion {
    manifest: ManifestVersion,
}

/// Upgrade, in place, a snapshot written by an older fork release: one with no manifest version
/// (up to 1.0.0-ks.9, see [`upgrade_unversioned_snapshot`]) and one with fork-shaped UDA tokens
/// (up to 1.0.0-ks.16, see [`upgrade_fork_tokens`]). Return whether it was upgraded.
///
/// For an unversioned snapshot, the manifest gets the current version, and its `reuse_addresses` becomes
/// `address_reuse_vanilla`. The DB gets the `reserved_txos` table the fork computed on the fly:
/// the inputs of each begun vanilla operation (an `Initiated` wallet transaction) are reserved
/// for it, and the inputs of each outgoing transfer not broadcast yet for its batch transfer. A
/// colored operation begun but not ended has no batch transfer, so its inputs are not reserved:
/// ending it still works, as it checks its inputs.
pub(crate) fn upgrade_legacy_snapshot(json: &mut serde_json::Value) -> bool {
    let tokens = upgrade_fork_tokens(json);
    let fields = upgrade_fork_fields(json);
    let sends = upgrade_saved_sends(json);
    upgrade_unversioned_snapshot(json) || tokens || fields || sends
}

/// Upgrade, in place, the saved sends of a snapshot written by the fork up to 1.0.0-ks.9. They
/// named a spent UTXO by its row in the `txos` table, where newer ones use its outpoint, and had
/// no creation time. The keys of `AssignmentsCollection` are handled by its serde alias. Return
/// whether anything was upgraded.
///
/// A send that spends a UTXO missing from the DB cannot be ended, so only its batch data is
/// dropped: the wallet must open anyway.
pub(crate) fn upgrade_saved_sends(json: &mut serde_json::Value) -> bool {
    use serde_json::{Map, Value, json};

    let rows =
        |table: &str| -> Vec<Value> { json["db"][table].as_array().cloned().unwrap_or_default() };
    let outpoints: HashMap<String, String> = rows("txos")
        .iter()
        .filter_map(|t| {
            let outpoint = format!("{}:{}", t["txid"].as_str()?, t["vout"].as_u64()?);
            Some((t["idx"].as_i64()?.to_string(), outpoint))
        })
        .collect();
    let created: HashMap<String, Value> = rows("batch_transfers")
        .iter()
        .filter_map(|b| Some((b["txid"].as_str()?.to_string(), b["created_at"].clone())))
        .collect();

    // replace the row indexes that key a map with outpoints, `None` if one is unknown
    let by_outpoint = |map: &Value| -> Option<Value> {
        let mut new = Map::new();
        for (idx, value) in map.as_object()? {
            new.insert(outpoints.get(idx)?.clone(), value.clone());
        }
        Some(Value::Object(new))
    };
    let upgrade = |artifact: &Value, created_at: Value| -> Option<(Value, Value)> {
        let mut batch = artifact["batch_info"].clone();
        let mut infos = artifact["asset_infos"].clone();
        if let Some(batch) = batch.as_object_mut() {
            batch.insert("created_at".into(), created_at);
            for moved in batch
                .get_mut("extra_allocations")?
                .as_object_mut()?
                .values_mut()
            {
                *moved = by_outpoint(moved)?;
            }
        }
        for info in infos.as_object_mut()?.values_mut() {
            info["assignments_spent"] = by_outpoint(&info["assignments_spent"])?;
            let spend = info.get_mut("asset_spend")?.as_object_mut()?;
            let mut inputs: Vec<(i64, Value)> = vec![];
            for (idx, outpoint) in spend.remove("txo_map")?.as_object()? {
                inputs.push((idx.parse().ok()?, outpoint.clone()));
            }
            inputs.sort_by_key(|(idx, _)| *idx);
            let inputs: Vec<Value> = inputs.into_iter().map(|(_, o)| o).collect();
            spend.insert("input_outpoints".into(), json!(inputs));
        }
        Some((batch, infos))
    };

    let Some(artifacts) = json
        .get_mut("transfer_artifacts")
        .and_then(Value::as_object_mut)
    else {
        return false;
    };
    let mut upgraded = false;
    for (txid, artifact) in artifacts {
        let old_batch = artifact["batch_info"]
            .as_object()
            .is_some_and(|b| !b.contains_key("created_at"));
        let old_infos = artifact["asset_infos"]
            .as_object()
            .is_some_and(|i| i.values().any(|i| i["asset_spend"]["txo_map"].is_object()));
        if !old_batch && !old_infos {
            continue;
        }
        let created_at = created
            .get(txid)
            .cloned()
            .unwrap_or_else(|| json!(crate::utils::now().unix_timestamp()));
        let (batch, infos) = upgrade(artifact, created_at).unwrap_or((Value::Null, json!({})));
        artifact["batch_info"] = batch;
        artifact["asset_infos"] = infos;
        upgraded = true;
    }
    upgraded
}

/// Upgrade, in place, the fields a snapshot written by the fork up to 1.0.0-ks.16 has in another
/// shape: the unsafe TXIDs of a received consignment move from its proxy data to
/// `received_unsafe_txids`, and a transfer artifact gets `send_cancelled`. Return whether
/// anything was upgraded.
pub(crate) fn upgrade_fork_fields(json: &mut serde_json::Value) -> bool {
    use serde_json::{Map, Value};

    let Some(fields) = json.as_object_mut() else {
        return false;
    };
    if fields.contains_key("received_unsafe_txids") || !fields.contains_key("db") {
        return false;
    }
    let mut unsafe_txids = Map::new();
    if let Some(metas) = fields
        .get_mut("received_consignment_meta")
        .and_then(Value::as_object_mut)
    {
        for (receive_dir, meta) in metas.iter_mut() {
            if let Some(txids) = meta.as_object_mut().and_then(|m| m.remove("unsafe_txids"))
                && txids.as_array().is_some_and(|t| !t.is_empty())
            {
                unsafe_txids.insert(receive_dir.clone(), txids);
            }
        }
    }
    fields.insert("received_unsafe_txids".into(), Value::Object(unsafe_txids));
    if let Some(artifacts) = fields
        .get_mut("transfer_artifacts")
        .and_then(Value::as_object_mut)
    {
        for artifact in artifacts.values_mut().filter_map(Value::as_object_mut) {
            artifact
                .entry("send_cancelled")
                .or_insert(Value::Bool(false));
        }
    }
    true
}

/// Upgrade, in place, the UDA tokens of a snapshot written by the fork up to 1.0.0-ks.16, which
/// kept a token by asset ID with its media and attachments inline. Upstream keys a token by the
/// row of its asset and keeps its media in the `token_medias` table. Return whether any token was
/// upgraded.
///
/// A token whose asset is not in the DB is dropped: it could not be listed anyway. A snapshot
/// with no token gets the empty upstream tables.
pub(crate) fn upgrade_fork_tokens(json: &mut serde_json::Value) -> bool {
    use serde_json::{Value, json};

    let Some(db) = json.get_mut("db").and_then(Value::as_object_mut) else {
        return false;
    };
    // older payloads may have no token table at all
    let tokens = db
        .get("tokens")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    // the fork had no token media table, also when it held no token
    if !tokens.iter().any(|t| t.get("asset_id").is_some()) && db.contains_key("next_token_idx") {
        return false;
    }
    let asset_idxs: std::collections::HashMap<String, i64> = db
        .get("assets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| Some((a["id"].as_str()?.to_string(), a["idx"].as_i64()?)))
        .collect();
    let mut new_tokens = vec![];
    let mut token_medias = vec![];
    for token in &tokens {
        let Some(asset_idx) = token["asset_id"].as_str().and_then(|id| asset_idxs.get(id)) else {
            continue;
        };
        let token_idx = new_tokens.len() as i64 + 1;
        new_tokens.push(json!({
            "idx": token_idx,
            "asset_idx": asset_idx,
            "index": token["index"],
            "ticker": token["ticker"],
            "name": token["name"],
            "details": token["details"],
            "embedded_media": token["embedded_media"],
            "reserves": token["reserves"],
        }));
        let mut add_media = |media_idx: &Value, attachment_id: Value| {
            if let Some(media_idx) = media_idx.as_i64() {
                token_medias.push(json!({
                    "idx": token_medias.len() as i64 + 1,
                    "token_idx": token_idx,
                    "media_idx": media_idx,
                    "attachment_id": attachment_id,
                }));
            }
        };
        add_media(&token["media_idx"], Value::Null);
        for (id, media_idx) in token["attachments"].as_object().into_iter().flatten() {
            if let Ok(id) = id.parse::<u8>() {
                add_media(media_idx, json!(id));
            }
        }
    }
    db.insert("next_token_idx".into(), json!(new_tokens.len() + 1));
    db.insert("next_token_media_idx".into(), json!(token_medias.len() + 1));
    db.insert("tokens".into(), Value::Array(new_tokens));
    db.insert("token_medias".into(), Value::Array(token_medias));
    true
}

/// Upgrade, in place, a snapshot written by the fork before it was rebased on upstream dev
/// (`@kaleidoswap/rgb-lib-wasm` up to 1.0.0-ks.9), whose manifest has no version. Leave any
/// other snapshot unchanged, and return whether it was upgraded.
fn upgrade_unversioned_snapshot(json: &mut serde_json::Value) -> bool {
    use serde_json::{Value, json};

    let Some(manifest) = json.get_mut("manifest").and_then(Value::as_object_mut) else {
        return false;
    };
    if manifest.contains_key("version") {
        return false;
    }
    manifest.insert(
        "version".to_string(),
        json!(super::offline::WALLET_MANIFEST_VERSION),
    );
    let reuse = manifest
        .remove("reuse_addresses")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    manifest
        .entry("address_reuse_vanilla")
        .or_insert(json!(reuse));
    manifest
        .entry("address_reuse_colored_auto")
        .or_insert(json!(false));

    upgrade_legacy_reservations(json);
    true
}

/// Rebuild input reservations that older wallet databases computed on the fly.
pub(super) fn upgrade_legacy_reservations(json: &mut serde_json::Value) {
    use serde_json::{Value, json};

    let artifact_inputs = |txid: &str| -> Vec<Value> {
        json.pointer(&format!("/transfer_artifacts/{txid}/inputs"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut reserved: Vec<Value> = vec![];
    let reserve =
        |reserved: &mut Vec<Value>, input: &Value, vanilla: Option<i64>, colored: Option<i64>| {
            if reserved
                .iter()
                .any(|r| r["txid"] == input["txid"] && r["vout"] == input["vout"])
            {
                return;
            }
            reserved.push(json!({
                "txid": input["txid"],
                "vout": input["vout"],
                "reserved_for_vanilla": vanilla,
                "reserved_for_colored": colored,
            }));
        };
    let db = &json["db"];
    for wt in db["wallet_transactions"].as_array().into_iter().flatten() {
        if wt["status"] == "Initiated" {
            for input in wt["inputs"].as_array().into_iter().flatten() {
                reserve(&mut reserved, input, wt["idx"].as_i64(), None);
            }
        }
    }
    let incoming_batches: std::collections::HashSet<i64> = db["asset_transfers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|at| {
            let batch = at["batch_transfer_idx"].as_i64()?;
            let at_idx = at["idx"].as_i64()?;
            db["transfers"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|t| t["asset_transfer_idx"].as_i64() == Some(at_idx) && t["incoming"] == true)
                .then_some(batch)
        })
        .collect();
    for bt in db["batch_transfers"].as_array().into_iter().flatten() {
        let (Some(idx), Some(txid)) = (bt["idx"].as_i64(), bt["txid"].as_str()) else {
            continue;
        };
        let not_broadcast = ["Initiated", "WaitingCounterparty", "WaitingBroadcast"]
            .iter()
            .any(|s| bt["status"] == *s);
        if not_broadcast && !incoming_batches.contains(&idx) {
            for input in artifact_inputs(txid) {
                reserve(&mut reserved, &input, None, Some(idx));
            }
        }
    }
    if let Some(db) = json.get_mut("db").and_then(Value::as_object_mut) {
        db.entry("reserved_txos").or_insert(Value::Array(reserved));
    }
}

/// Decode a snapshot. Check the manifest version first, as rgb-lib does.
pub(crate) fn decode_snapshot(json: &str) -> Result<WalletSnapshot, Error> {
    let decode_err = |e: serde_json::Error| Error::Database {
        details: format!("Deserialize error: {e}"),
    };
    let version = serde_json::from_str::<SnapshotVersion>(json)
        .map_err(decode_err)?
        .manifest
        .version;
    if version != super::offline::WALLET_MANIFEST_VERSION {
        return Err(Error::UnsupportedWalletManifestVersion {
            version: version.to_string(),
        });
    }
    serde_json::from_str(json).map_err(decode_err)
}

/// Load a wallet snapshot from IndexedDB for the given key.
pub(crate) async fn load_snapshot(key: &str) -> Result<Option<WalletSnapshot>, Error> {
    match load_value(key)
        .await
        .map_err(|details| Error::Database { details })?
    {
        Some(js_val) => {
            let json_str = js_val.as_string().ok_or_else(|| Error::Database {
                details: "IndexedDB value is not a string".to_string(),
            })?;
            Ok(Some(decode_stored_snapshot(&json_str)?))
        }
        None => Ok(None),
    }
}

/// Decode a stored snapshot, upgrading one written by 1.0.0-ks.9 or older.
pub(crate) fn decode_stored_snapshot(json: &str) -> Result<WalletSnapshot, Error> {
    let mut value: serde_json::Value = serde_json::from_str(json).map_err(|e| Error::Database {
        details: format!("Deserialize error: {e}"),
    })?;
    if upgrade_legacy_snapshot(&mut value) {
        return decode_snapshot(&value.to_string());
    }
    decode_snapshot(json)
}

/// The key under which 1.0.0-ks.9 and older saved the wallet in `wallet_dir`: the directory
/// joined with the network.
pub(crate) fn legacy_key_for(
    wallet_dir: &std::path::Path,
    bitcoin_network: crate::BitcoinNetwork,
) -> String {
    wallet_dir
        .join(bitcoin_network.to_string())
        .to_string_lossy()
        .to_string()
}

/// Load the snapshot of the wallet in `wallet_dir`, saved under `key`, else under its legacy key
/// for one of `networks` (see [`legacy_key_for`]), upgraded. Return whether it came from a legacy
/// key: the caller then saves it under `key`, leaving the legacy record in place.
///
/// More than one legacy snapshot (wallets of different networks) gives an error: the network
/// picks the wallet.
pub(crate) async fn load_wallet_snapshot(
    key: &str,
    wallet_dir: &std::path::Path,
    networks: &[crate::BitcoinNetwork],
) -> Result<(Option<WalletSnapshot>, bool), Error> {
    if let Some(snapshot) = load_snapshot(key).await? {
        return Ok((Some(snapshot), false));
    }
    let mut found = vec![];
    for network in networks {
        if let Some(snapshot) = load_snapshot(&legacy_key_for(wallet_dir, *network)).await? {
            found.push(snapshot);
        }
    }
    match found.len() {
        0 => Ok((None, false)),
        1 => Ok((found.pop(), true)),
        _ => Err(Error::Database {
            details: "wallets of several networks were saved under this directory: open the \
                      one of a network with Wallet::new"
                .to_string(),
        }),
    }
}

/// Store `json` under `key` as is, as an older version of the library did.
#[cfg(all(test, target_arch = "wasm32"))]
pub(crate) async fn put_raw(key: &str, json: &str) -> Result<(), String> {
    let db = open_db().await?;
    let tx = db
        .transaction(&[STORE_NAME], idb::TransactionMode::ReadWrite)
        .map_err(|e| format!("IndexedDB transaction error: {e:?}"))?;
    let store = tx
        .object_store(STORE_NAME)
        .map_err(|e| format!("IndexedDB store error: {e:?}"))?;
    store
        .put(&JsValue::from_str(json), Some(&JsValue::from_str(key)))
        .map_err(|e| format!("IndexedDB put error: {e:?}"))?
        .await
        .map_err(|e| format!("IndexedDB put error: {e:?}"))?;
    tx.await
        .map_err(|e| format!("IndexedDB commit error: {e:?}"))?;
    Ok(())
}

/// Return true when the key holds a value. It does not decode the value.
pub(crate) async fn snapshot_exists(key: &str) -> Result<bool, String> {
    Ok(load_value(key).await?.is_some())
}

#[cfg(all(test, feature = "esplora", not(target_arch = "wasm32")))]
mod legacy_snapshot_tests {
    use super::*;
    use crate::wallet::{AssetFilter, TransferScope, Wallet};
    use crate::{AssetSchema, FromStr};
    use serde_json::Value;

    /// A wallet saved by 1.0.0-ks.9 (NIA, UDA and CFA issued, a begun send of BTC), with what it
    /// held then.
    const KS9: &str = include_str!("../../tests/fixtures/ks9_wallet.json");

    fn ks9() -> Value {
        serde_json::from_str(KS9).unwrap()
    }

    fn open(fixture: &Value) -> Wallet {
        let mut json = fixture["snapshot"].clone();
        assert!(upgrade_legacy_snapshot(&mut json));
        let snapshot = decode_snapshot(&json.to_string()).unwrap();
        let mnemonic = fixture["mnemonic"].as_str().unwrap().to_string();
        let (wallet_data, keys) = snapshot.manifest.clone().into_parts(
            ":memory:".to_string(),
            Some(zeroize::Zeroizing::new(mnemonic)),
        );
        let mut wallet = Wallet::build(wallet_data, keys).unwrap();
        wallet.restore_from_snapshot(snapshot).unwrap();
        wallet
    }

    /// The saved sends of [`KS9_SENDS`], written by 1.0.0-ks.9 with the keys of the browser build,
    /// in the ks.9 wallet: "aa" also has a batch transfer, "bb" was only begun.
    fn ks9_with_sends() -> Value {
        let mut json = ks9()["snapshot"].clone();
        json["transfer_artifacts"] = serde_json::from_str(KS9_SENDS).unwrap();
        let batches = json["db"]["batch_transfers"].as_array_mut().unwrap();
        let mut batch = batches[0].clone();
        batch["idx"] = 4.into();
        batch["txid"] = "aa".repeat(32).into();
        batch["status"] = "WaitingCounterparty".into();
        batch["created_at"] = 1234.into();
        batches.push(batch);
        json
    }

    const KS9_SENDS: &str = include_str!("../../tests/fixtures/ks9_saved_sends.json");

    #[test]
    fn a_ks9_snapshot_keeps_its_saved_sends() {
        let op = |vout| crate::Outpoint {
            txid: "11".repeat(32),
            vout,
        };
        let mut json = ks9_with_sends();
        // the begun send of BTC in the fixture spends the same UTXO
        json["db"]["wallet_transactions"] = serde_json::json!([]);
        assert!(upgrade_legacy_snapshot(&mut json));
        let once = json.clone();
        assert!(!upgrade_legacy_snapshot(&mut json));
        assert_eq!(json, once);

        let snapshot = decode_snapshot(&json.to_string()).unwrap();
        for (txid, vout) in [("aa", 0), ("bb", 1)] {
            let sends = &snapshot.transfer_artifacts[&txid.repeat(32)];
            let batch = sends.batch_info.as_ref().unwrap();
            let info = &sends.asset_infos["asset"];
            assert_eq!(info.asset_spend.input_outpoints, vec![op(vout)]);
            assert_eq!(info.asset_spend.assignments_collected.fungible, 7);
            assert_eq!(info.assignments_needed.fungible, 5);
            let spent: bdk_wallet::bitcoin::OutPoint = op(vout).into();
            assert_eq!(info.assignments_spent[&spent].len(), 1);
            assert_eq!(batch.extra_allocations["other"][&spent].len(), 1);
            assert_eq!(sends.signed_tx, Some(vec![9]));
            assert!(sends.fascia.is_some());
            if txid == "aa" {
                assert_eq!(batch.created_at, 1234);
            } else {
                assert!(batch.created_at > 1_700_000_000);
            }
        }
        // the inputs of the send not broadcast yet stay reserved
        let reserved = json["db"]["reserved_txos"].as_array().unwrap();
        assert!(
            reserved
                .iter()
                .any(|r| r["reserved_for_colored"] == 4 && r["vout"] == 0),
            "{reserved:?}"
        );
    }

    // The cloud backup goes through the same upgrade as the local snapshot.
    #[test]
    fn a_ks9_backup_with_saved_sends_restores_its_assets() {
        let json = ks9_with_sends();
        let payload = crate::wallet::backup::parse_payload(json.to_string().as_bytes()).unwrap();
        assert_eq!(payload.transfer_artifacts.len(), 2);
        let wallet = crate::wallet::backup::wallet_from_payload(payload, ":memory:").unwrap();
        let assets = serde_json::to_value(wallet.list_assets(vec![]).unwrap()).unwrap();
        assert_eq!(assets["nia"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_saved_send_of_an_unknown_utxo_does_not_block_the_wallet() {
        let mut json = ks9_with_sends();
        json["db"]["txos"].as_array_mut().unwrap().remove(0);
        assert!(upgrade_legacy_snapshot(&mut json));
        let snapshot = decode_snapshot(&json.to_string()).unwrap();
        let lost = &snapshot.transfer_artifacts[&"aa".repeat(32)];
        assert!(lost.batch_info.is_none() && lost.asset_infos.is_empty());
        assert_eq!(lost.signed_tx, Some(vec![9]));
        assert!(
            snapshot.transfer_artifacts[&"bb".repeat(32)]
                .batch_info
                .is_some()
        );
    }

    #[test]
    fn a_ks9_snapshot_does_not_decode_unless_upgraded() {
        assert!(decode_snapshot(&ks9()["snapshot"].to_string()).is_err());
    }

    #[test]
    fn a_ks9_wallet_opens_with_what_it_held() {
        let fixture = ks9();
        holds_what_it_held(open(&fixture), &fixture);
    }

    #[test]
    fn a_ks9_backup_restores_what_it_held() {
        use base64::Engine as _;
        let fixture = ks9();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(fixture["backup_b64"].as_str().unwrap())
            .unwrap();
        let payload = crate::wallet::backup::open_backup(
            &bytes,
            fixture["backup_password"].as_str().unwrap(),
        )
        .unwrap();
        let wallet = crate::wallet::backup::wallet_from_payload(payload, ":memory:").unwrap();
        holds_what_it_held(wallet, &fixture);
    }

    fn holds_what_it_held(wallet: Wallet, fixture: &Value) {
        let assets = serde_json::to_value(wallet.list_assets(vec![]).unwrap()).unwrap();
        for schema in ["nia", "uda", "cfa"] {
            let ids = |v: &Value| -> Vec<String> {
                v[schema]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a["asset_id"].as_str().unwrap().to_string())
                    .collect()
            };
            assert_eq!(ids(&assets), ids(&fixture["assets"]), "{schema} assets");
        }
        for (asset_id, balance) in fixture["balances"].as_object().unwrap() {
            assert_eq!(
                serde_json::to_value(wallet.get_asset_balance(asset_id.clone()).unwrap()).unwrap(),
                *balance,
                "balance of {asset_id}"
            );
            let metadata =
                serde_json::to_value(wallet.get_asset_metadata(asset_id.clone()).unwrap()).unwrap();
            for field in [
                "asset_schema",
                "name",
                "ticker",
                "precision",
                "initial_supply",
                "token",
            ] {
                assert_eq!(
                    metadata[field], fixture["metadata"][asset_id][field],
                    "{field} of {asset_id}"
                );
            }
            let transfers = wallet
                .list_transfers(AssetFilter::Id(asset_id.clone()), TransferScope::All)
                .unwrap();
            let before = fixture["transfers"][asset_id].as_array().unwrap();
            assert_eq!(transfers.len(), before.len(), "transfers of {asset_id}");
            for (t, b) in transfers.iter().zip(before) {
                let t = serde_json::to_value(t).unwrap();
                for field in [
                    "status",
                    "kind",
                    "txid",
                    "requested_assignment",
                    "assignments",
                ] {
                    assert_eq!(t[field], b[field], "{field} of a transfer of {asset_id}");
                }
            }
        }
        assert_eq!(
            wallet.media.borrow().len() as u64,
            fixture["media_count"].as_u64().unwrap()
        );

        // the begun send keeps its input reserved, and can be aborted
        let pending = wallet.list_pending_vanilla_txs().unwrap();
        assert_eq!(pending.len(), 1);
        let reserved: Vec<String> = wallet
            .get_reserved_vanilla_outpoints()
            .unwrap()
            .iter()
            .map(|o| o.to_string())
            .collect();
        assert_eq!(
            reserved,
            vec![fixture["reserved_input"].as_str().unwrap().to_string()]
        );
        crate::block_on(wallet.abort_pending_vanilla_tx(pending[0].txid.clone())).unwrap();
        assert!(wallet.get_reserved_vanilla_outpoints().unwrap().is_empty());
    }

    /// A wallet saved by 1.0.0-ks.16 (NIA, UDA with a media and two attachments, CFA with a
    /// media issued), with what it held then. Its tokens have the fork's shape.
    const KS16: &str = include_str!("../../tests/fixtures/ks16_wallet.json");

    #[test]
    fn a_ks16_snapshot_does_not_decode_unless_upgraded() {
        let fixture: Value = serde_json::from_str(KS16).unwrap();
        assert!(decode_snapshot(&fixture["snapshot"].to_string()).is_err());
    }

    #[test]
    fn a_ks16_wallet_opens_with_its_tokens_and_media() {
        let fixture: Value = serde_json::from_str(KS16).unwrap();
        let wallet = open(&fixture);
        let assets = serde_json::to_value(wallet.list_assets(vec![]).unwrap()).unwrap();
        for schema in ["nia", "uda", "cfa"] {
            assert_eq!(assets[schema], fixture["assets"][schema], "{schema} assets");
        }
        for (asset_id, before) in fixture["metadata"].as_object().unwrap() {
            let metadata =
                serde_json::to_value(wallet.get_asset_metadata(asset_id.clone()).unwrap()).unwrap();
            assert_eq!(&metadata, before, "metadata of {asset_id}");
        }
    }

    #[test]
    fn a_ks16_snapshot_upgrades_once() {
        let fixture: Value = serde_json::from_str(KS16).unwrap();
        let mut json = fixture["snapshot"].clone();
        assert!(upgrade_legacy_snapshot(&mut json));
        assert_eq!(json["db"]["tokens"].as_array().unwrap().len(), 1);
        assert_eq!(json["db"]["token_medias"].as_array().unwrap().len(), 3);
        let once = json.clone();
        assert!(!upgrade_legacy_snapshot(&mut json));
        assert_eq!(json, once);
    }

    #[test]
    fn a_ks16_snapshot_with_no_token_gets_the_token_tables() {
        let fixture: Value = serde_json::from_str(KS16).unwrap();
        let mut json = fixture["snapshot"].clone();
        let db = json["db"].as_object_mut().unwrap();
        db.insert("tokens".into(), serde_json::json!([]));
        assert!(upgrade_legacy_snapshot(&mut json));
        assert_eq!(json["db"]["next_token_idx"], 1);
        assert!(decode_snapshot(&json.to_string()).is_ok());
    }

    /// A wallet saved by 1.0.0-ks.20 (RGB 0.11.2-rc.3): an NIA and a BFA issued on the BFA schema
    /// that rc.4 replaced.
    const KS20_BFA: &str = include_str!("../../tests/fixtures/ks20_bfa_wallet.json");

    fn open_stored(fixture: &Value) -> Wallet {
        let snapshot = decode_stored_snapshot(&fixture["snapshot"].to_string()).unwrap();
        let mnemonic = fixture["mnemonic"].as_str().unwrap().to_string();
        let (wallet_data, keys) = snapshot.manifest.clone().into_parts(
            ":memory:".to_string(),
            Some(zeroize::Zeroizing::new(mnemonic)),
        );
        let mut wallet = Wallet::build(wallet_data, keys).unwrap();
        wallet.restore_from_snapshot(snapshot).unwrap();
        wallet
    }

    /// RGB 0.11.2-rc.4 gave BFA a new schema ID with no mapping from the old one. A wallet that
    /// holds a BFA of the old schema still opens, lists it from its database, and takes a BFA of
    /// the new schema.
    #[test]
    fn a_ks20_wallet_with_an_old_schema_bfa_opens_and_works() {
        let fixture: Value = serde_json::from_str(KS20_BFA).unwrap();
        let mut wallet = open_stored(&fixture);
        let nia = fixture["nia"].as_str().unwrap().to_string();
        let old_bfa = fixture["bfa"].as_str().unwrap().to_string();

        let assets = serde_json::to_value(wallet.list_assets(vec![]).unwrap()).unwrap();
        assert_eq!(assets, fixture["assets"]);
        assert_eq!(
            serde_json::to_value(wallet.get_asset_balance(nia.clone()).unwrap()).unwrap(),
            fixture["nia_balance"]
        );
        assert_eq!(
            wallet
                .get_asset_metadata(old_bfa.clone())
                .unwrap()
                .asset_schema,
            AssetSchema::Bfa
        );
        let old_contract = wallet
            .rgb_runtime()
            .unwrap()
            .contract_wrapper::<schemata::BridgedFungibleAsset>(
                crate::ContractId::from_str(&old_bfa).unwrap(),
            );
        assert!(matches!(
            old_contract,
            Err(crate::Error::UnknownRgbSchema { .. })
        ));
        assert!(matches!(
            wallet.export_contract(old_bfa.clone()),
            Err(crate::Error::UnknownRgbSchema { .. })
        ));
        assert!(wallet.export_contract(nia.clone()).is_ok());
        assert_eq!(
            wallet
                .list_transfers(AssetFilter::AnyOrNone, TransferScope::All)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            crate::block_on(wallet.list_unspents(None, false, true))
                .unwrap()
                .len(),
            3
        );

        let new_bfa = wallet
            .issue_asset_bfa(
                Some("USDT".to_string()),
                "Tether USD".to_string(),
                6,
                1,
                11155111,
                "0xa8d97c7d454552677c9a5bdc18e30b16aeddd6e4".to_string(),
                None,
                false,
                None,
                true,
            )
            .unwrap()
            .asset_id;
        let bfa: Vec<String> = wallet
            .list_assets(vec![AssetSchema::Bfa])
            .unwrap()
            .bfa
            .unwrap()
            .into_iter()
            .map(|a| a.asset_id)
            .collect();
        assert_eq!(bfa, vec![old_bfa, new_bfa]);

        // it saves, and the saved wallet opens again
        let saved = serde_json::to_string(&wallet.snapshot().unwrap()).unwrap();
        let mut reopened = fixture.clone();
        reopened["snapshot"] = serde_json::from_str(&saved).unwrap();
        let wallet = open_stored(&reopened);
        assert_eq!(wallet.list_assets(vec![]).unwrap().bfa.unwrap().len(), 2);
    }

    // The save after a load finds the old snapshot under the same key.
    #[test]
    fn a_save_reads_the_origin_of_an_older_snapshot() {
        for fixture in [KS9, KS16] {
            let fixture: Value = serde_json::from_str(fixture).unwrap();
            let old = &fixture["snapshot"];
            assert!(serde_json::from_str::<WalletSnapshot>(&old.to_string()).is_err());
            let origin: SnapshotOrigin = serde_json::from_str(&old.to_string()).unwrap();
            assert_eq!(origin.writer, old["writer"].as_u64().unwrap());
            assert_eq!(origin.sequence, old["sequence"].as_u64().unwrap());
        }
    }

    #[test]
    fn an_upgraded_snapshot_is_left_alone() {
        let mut json = ks9()["snapshot"].clone();
        assert!(upgrade_legacy_snapshot(&mut json));
        let once = json.clone();
        assert!(!upgrade_legacy_snapshot(&mut json));
        assert_eq!(json, once);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BTreeSet;
    use crate::wallet::backup_store::store_label;
    use rgbstd::containers::ConsignmentExt;
    use rgbstd::contract::IssuerWrapper;
    use schemata::NonInflatableAsset;

    #[test]
    fn decode_snapshot_checks_version_first() {
        assert!(matches!(
            decode_snapshot(r#"{"manifest":{"version":2}}"#),
            Err(Error::UnsupportedWalletManifestVersion { ref version }) if version == "2"
        ));
        assert!(matches!(
            decode_snapshot(r#"{"manifest":{"version":1}}"#),
            Err(Error::Database { .. })
        ));
        assert!(matches!(decode_snapshot("x"), Err(Error::Database { .. })));
    }

    #[test]
    fn stock_serialize_round_trip_empty() {
        let stock = MemStock::default();
        let s = serialize_stock(&stock).expect("serialize empty stock");

        let restored = deserialize_stock(&s).expect("deserialize empty stock");
        assert_eq!(restored.contracts().count(), 0);
    }

    #[test]
    fn stock_serialize_round_trip_with_contract() {
        use crate::{AssetSpec, ContractTerms, DumbResolver, Precision, RicardianContract};
        use rgbstd::contract::ContractBuilder;
        use rgbstd::txout::BlindSeal;
        use rgbstd::{Amount, ChainNet, Identity, Txid as RgbTxid};

        let mut stock = MemStock::default();
        stock
            .import_schema_definition(NonInflatableAsset::schema_definition())
            .expect("import schema");

        let spec = AssetSpec {
            ticker: crate::Ticker::try_from("TEST".to_string()).unwrap(),
            name: crate::Name::try_from("Test Token".to_string()).unwrap(),
            details: None,
            precision: Precision::try_from(0u8).unwrap(),
        };
        let terms = ContractTerms {
            text: RicardianContract::default(),
            media: None,
        };

        // Dummy seal for the asset assignment
        let dummy_txid = "0000000000000000000000000000000000000000000000000000000000000000"
            .parse::<RgbTxid>()
            .unwrap();
        let seal = BlindSeal::new_random(dummy_txid, 0);

        let builder = ContractBuilder::with(
            Identity::default(),
            NonInflatableAsset::schema_rules(),
            ChainNet::from(crate::BitcoinNetwork::Regtest),
        )
        .add_global_state("spec", spec)
        .expect("invalid spec")
        .add_global_state("terms", terms)
        .expect("invalid terms")
        .add_global_state("issuedSupply", Amount::from(1000u64))
        .expect("invalid issuedSupply")
        .add_fungible_state("assetOwner", seal, 1000u64)
        .expect("invalid assignment");

        let contract = builder.issue_contract().expect("issue contract");
        let contract_id = contract.contract_id();

        stock
            .import_contract(contract, &DumbResolver)
            .expect("import contract");

        // Verify contract exists before serialization
        assert!(
            stock
                .contracts()
                .any(|c| c.is_ok_and(|c| c.id == contract_id))
        );

        // Serialize → JSON round-trip (simulates IndexedDB save/load)
        let s = serialize_stock(&stock).expect("serialize stock with contract");

        let mut transfer_artifact = crate::wallet::TransferArtifacts::default();
        transfer_artifact
            .consignment_bytes
            .get_mut()
            .insert("asset-id".to_owned(), vec![1, 2, 3, 4]);
        transfer_artifact.signed_tx = Some(vec![9]);
        transfer_artifact.fascia = Some(vec![7, 8]);
        let pml = crate::wallet::offline::test_wallet::pending_mint_locks();
        let w = crate::wallet::offline::test_wallet::make_test_wallet();
        let snapshot = WalletSnapshot {
            writer: 1,
            sequence: 1,
            db: InMemoryDb::new(),
            bdk_changeset: None,
            transfer_artifacts: HashMap::from([("funding-txid".to_owned(), transfer_artifact)]),
            received_consignments: HashMap::from([("rid".to_owned(), vec![5])]),
            received_consignment_meta: HashMap::from([(
                "rid".to_owned(),
                super::super::ReceivedConsignmentMeta {
                    proxy_url: Some("proxy".to_owned()),
                    transfer_id: Some("tid".to_owned()),
                    sender_transport_endpoint: "rpc://proxy".to_owned(),
                    sender_pubkey: "pk".to_owned(),
                    consignment_hash: "hash".to_owned(),
                    batch: true,
                },
            )]),
            received_unsafe_txids: HashMap::from([(
                "rid".to_owned(),
                BTreeSet::from(["txid".to_owned()]),
            )]),
            received_signed_txs: HashMap::from([("rid".to_owned(), vec![6])]),
            received_mints: HashMap::from([(
                "rid".to_owned(),
                super::super::ReceivedMint {
                    opid: "opid".to_owned(),
                    lock_id: "lock".to_owned(),
                    amount: 1,
                    before_block: 2,
                    evm_chain_id: 3,
                    bridge_contract: "bridge".to_owned(),
                },
            )]),
            pending_mint_locks: HashMap::from([("rid".to_owned(), pml)]),
            media: HashMap::from([("digest".to_owned(), vec![10])]),
            rgb_store: s,
            manifest: super::super::WalletManifest::new(&w.wallet_data, &w.keys),
            backup_versions: HashMap::from([(store_label("vss", &["x", "y", "z"]), 7)]),
        };

        // JSON round-trip (what IndexedDB does)
        let json = serde_json::to_string(&snapshot).expect("serialize snapshot to JSON");
        let restored_snapshot: WalletSnapshot =
            serde_json::from_str(&json).expect("deserialize snapshot from JSON");
        let restored_artifact = restored_snapshot
            .transfer_artifacts
            .get("funding-txid")
            .expect("restore pending transfer artifact");
        assert_eq!(
            restored_artifact.consignment_bytes.borrow().get("asset-id"),
            Some(&vec![1, 2, 3, 4])
        );
        assert_eq!(restored_artifact.signed_tx, Some(vec![9]));
        assert_eq!(restored_artifact.fascia, Some(vec![7, 8]));

        assert_eq!(
            restored_snapshot.received_consignments,
            snapshot.received_consignments
        );
        assert_eq!(
            restored_snapshot.received_consignment_meta,
            snapshot.received_consignment_meta
        );
        assert_eq!(
            restored_snapshot.received_unsafe_txids,
            snapshot.received_unsafe_txids
        );
        assert_eq!(
            restored_snapshot.received_signed_txs,
            snapshot.received_signed_txs
        );
        assert_eq!(restored_snapshot.backup_versions, snapshot.backup_versions);
        assert_eq!(restored_snapshot.received_mints, snapshot.received_mints);
        assert_eq!(
            restored_snapshot.pending_mint_locks,
            snapshot.pending_mint_locks
        );
        assert_eq!(restored_snapshot.media, snapshot.media);
        assert_eq!(
            serde_json::to_string(&restored_snapshot.manifest).unwrap(),
            serde_json::to_string(&snapshot.manifest).unwrap()
        );

        let restored = deserialize_stock(&restored_snapshot.rgb_store).expect("deserialize stock");

        assert_eq!(
            serialize_stock(&restored).as_deref(),
            Some(restored_snapshot.rgb_store.as_str()),
            "every stored table must survive the round-trip"
        );

        // Contract must survive the round-trip
        assert!(
            restored
                .contracts()
                .any(|c| c.is_ok_and(|c| c.id == contract_id)),
            "Contract should exist after snapshot round-trip"
        );
    }
}
