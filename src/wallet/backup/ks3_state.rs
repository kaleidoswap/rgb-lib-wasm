use std::collections::HashMap;

use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{Error, TransferStatus, wallet::TransferArtifacts};

pub(super) fn upgrade_state(value: &mut Value) -> Result<(), Error> {
    let timestamps = value["db"]
        .get_mut("backup_info")
        .ok_or(Error::InvalidBackup)?;
    if !timestamps.is_null() {
        for field in ["last_backup_timestamp", "last_operation_timestamp"] {
            let slot = timestamps.get_mut(field).ok_or(Error::InvalidBackup)?;
            let timestamp = slot.as_str().ok_or(Error::InvalidBackup)?;
            let nanos = if field == "last_backup_timestamp" && timestamp.is_empty() {
                0
            } else {
                OffsetDateTime::parse(timestamp, &Rfc3339)
                    .map_err(|_| Error::InvalidBackup)?
                    .unix_timestamp_nanos()
            };
            *slot = Value::String(nanos.to_string());
        }
    }

    // The old receive metadata predates tracking of unsafe transaction IDs.
    if !value["received_consignment_meta"]
        .as_object()
        .ok_or(Error::InvalidBackup)?
        .is_empty()
    {
        return Err(Error::UnsupportedLegacyBackupState {
            details: "an incoming consignment still requires validation in the original wallet"
                .into(),
        });
    }
    let mut finished_by_txid = HashMap::new();
    for batch in value["db"]["batch_transfers"]
        .as_array()
        .ok_or(Error::InvalidBackup)?
    {
        if batch.get("unsigned_psbt").is_some() {
            return Err(Error::InvalidBackup);
        }
        let Some(txid) = batch["txid"].as_str() else {
            continue;
        };
        let status: TransferStatus =
            serde_json::from_value(batch["status"].clone()).map_err(|_| Error::InvalidBackup)?;
        let finished = matches!(status, TransferStatus::Settled | TransferStatus::Failed);
        finished_by_txid
            .entry(txid.to_owned())
            .and_modify(|all_finished| *all_finished &= finished)
            .or_insert(finished);
    }
    for (txid, artifact) in value["transfer_artifacts"]
        .as_object_mut()
        .ok_or(Error::InvalidBackup)?
    {
        // Match Wallet::keep_only_consignments for ended transfers. Active transfers
        // may still need the old batch data and signed PSBT to finish broadcasting.
        if finished_by_txid.get(txid) != Some(&true) {
            return Err(Error::UnsupportedLegacyBackupState {
                details: "an outgoing transfer still requires processing in the original wallet"
                    .into(),
            });
        }
        let bytes = artifact
            .get_mut("consignment_bytes")
            .ok_or(Error::InvalidBackup)?
            .take();
        *artifact = serde_json::to_value(TransferArtifacts {
            consignment_bytes: serde_json::from_value(bytes).map_err(|_| Error::InvalidBackup)?,
            ..Default::default()
        })
        .map_err(|_| Error::InvalidBackup)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Value {
        json!({
            "db": {
                "backup_info": {"last_backup_timestamp":"","last_operation_timestamp":"1970-01-01T00:00:01.123Z"},
                "batch_transfers": [{"txid":"tx","status":"Failed"}]
            },
            "received_consignment_meta": {},
            "transfer_artifacts": {"tx":{"consignment_bytes":{"asset":[0,128,255]},"signed_psbt":"old"}}
        })
    }

    #[test]
    fn converts_timestamps_and_preserves_ended_consignments() {
        let mut state = fixture();
        upgrade_state(&mut state).unwrap();
        assert_eq!(state["db"]["backup_info"]["last_backup_timestamp"], "0");
        assert_eq!(
            state["db"]["backup_info"]["last_operation_timestamp"],
            "1123000000"
        );
        let artifact: TransferArtifacts =
            serde_json::from_value(state["transfer_artifacts"]["tx"].clone()).unwrap();
        assert_eq!(artifact.consignment_bytes.borrow()["asset"], [0, 128, 255]);
        assert!(artifact.signed_tx.is_none());
    }

    #[test]
    fn rejects_active_transfer_artifacts_and_unvalidated_receives() {
        let mut state = fixture();
        state["db"]["batch_transfers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"txid":"tx","status":"WaitingCounterparty"}));
        assert!(matches!(
            upgrade_state(&mut state),
            Err(Error::UnsupportedLegacyBackupState { .. })
        ));
        let mut state = fixture();
        state["received_consignment_meta"] = json!({"recipient": {}});
        assert!(matches!(
            upgrade_state(&mut state),
            Err(Error::UnsupportedLegacyBackupState { .. })
        ));
    }

    #[test]
    fn rejects_malformed_backup_clock() {
        let mut state = fixture();
        state["db"]["backup_info"]["last_operation_timestamp"] = json!("yesterday");
        assert!(matches!(
            upgrade_state(&mut state),
            Err(Error::InvalidBackup)
        ));
    }

    #[test]
    fn rejects_a_batch_from_a_newer_format() {
        let mut state = fixture();
        state["db"]["batch_transfers"][0]["unsigned_psbt"] = Value::Null;
        assert!(matches!(
            upgrade_state(&mut state),
            Err(Error::InvalidBackup)
        ));
    }
}
