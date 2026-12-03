use crate::no_wallet::{RgbRejectListInfo, inspection::genesis_info};
use crate::utils::MemStock;
use crate::{AssetSchema, ContractId, Error, Operation, RgbStore};
use serde::Deserialize;
use serde_json::Value;

pub(super) fn upgrade_assets(value: &mut Value, stock: &MemStock) -> Result<(), Error> {
    let assets = value["db"]["assets"]
        .as_array_mut()
        .ok_or(Error::InvalidBackup)?;
    for asset in assets {
        let row = asset.as_object_mut().ok_or(Error::InvalidBackup)?;
        if row.contains_key("bridge_location") || row.contains_key("reject_list") {
            return Err(Error::InvalidBackup);
        }
        let contract_id: ContractId = row
            .get("id")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidBackup)?
            .parse()
            .map_err(|_| Error::InvalidBackup)?;
        let genesis = stock
            .as_store()
            .genesis(contract_id)
            .map_err(|_| Error::InvalidBackup)?
            .ok_or(Error::InvalidBackup)?;
        let schema =
            AssetSchema::from_schema_id(genesis.schema_id).map_err(|_| Error::InvalidBackup)?;
        let saved_schema = AssetSchema::deserialize(row.get("schema").ok_or(Error::InvalidBackup)?)
            .map_err(|_| Error::InvalidBackup)?;
        if !matches!(
            saved_schema,
            AssetSchema::Nia | AssetSchema::Ifa | AssetSchema::Bfa
        ) || genesis.contract_id() != contract_id
            || saved_schema != schema
        {
            return Err(Error::InvalidBackup);
        }
        let (bridge_location, reject_list) = if schema.supports_reject_list() {
            let info =
                genesis_info(contract_id, schema, &genesis).map_err(|_| Error::InvalidBackup)?;
            (info.bridge_location, info.reject_list)
        } else {
            (None, None)
        };
        // ks.3 persisted URL lists and represented both an EVM list and no list as null.
        let legacy_url = match &reject_list {
            Some(RgbRejectListInfo::Url(url)) => Value::String(url.clone()),
            _ => Value::Null,
        };
        if row.remove("reject_list_url") != Some(legacy_url) {
            return Err(Error::InvalidBackup);
        }
        row.insert(
            "reject_list".into(),
            serde_json::to_value(reject_list).map_err(|_| Error::InvalidBackup)?,
        );
        row.insert(
            "bridge_location".into(),
            serde_json::to_value(bridge_location).map_err(|_| Error::InvalidBackup)?,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Contract, FILE_MAX_LEN, MemRgbStore, StreamReader, StrictDecode};
    use serde_json::json;

    fn fixture(schema: &str, data: &[u8], url: Value) -> (Value, MemStock) {
        assert_eq!(&data[..7], b"RGB\0VCO");
        let contract =
            Contract::strict_read(StreamReader::new::<FILE_MAX_LEN>(&data[7..])).unwrap();
        let mut store = MemRgbStore::default();
        store.put_genesis(&contract.genesis).unwrap();
        let value = json!({"db": {"assets": [{
            "id": contract.genesis.contract_id().to_string(), "schema": schema, "reject_list_url": url,
            "known_circulating_supply": "42"
        }]}});
        (value, MemStock::with(store))
    }

    const BFA: &[u8] = include_bytes!("../../../tests/fixtures/inspection/issuance_bfa.rgbc");
    const IFA: &[u8] = include_bytes!("../../../tests/fixtures/inspection/issuance_ifa.rgbc");
    const NIA: &[u8] = include_bytes!("../../../tests/fixtures/inspection/issuance_nia.rgbc");
    const URL: &str = "http://example.com/reject-list";

    #[test]
    fn recovers_bfa_bridge_and_contract_reject_list_from_genesis() {
        let (mut value, stock) = fixture("Bfa", BFA, Value::Null);
        upgrade_assets(&mut value, &stock).unwrap();
        let asset = &value["db"]["assets"][0];
        let evm = crate::no_wallet::RgbEvmContractInfo {
            chain_id: 31337,
            address: "0x5fbdb2315678afecb367f032d93f642f64180aa3".into(),
        };
        assert_eq!(asset["bridge_location"], json!({ "Evm": evm }));
        assert_eq!(asset["reject_list"], json!({ "Evm": evm }));
        assert_eq!(asset["known_circulating_supply"], "42");
    }

    #[test]
    fn preserves_ifa_url_and_empty_nia_locations() {
        for (schema, contract, url, expected_list) in [
            ("Ifa", IFA, json!(URL), json!({"Url": URL})),
            ("Nia", NIA, Value::Null, Value::Null),
        ] {
            let (mut value, stock) = fixture(schema, contract, url);
            upgrade_assets(&mut value, &stock).unwrap();
            let asset = &value["db"]["assets"][0];
            assert_eq!(asset["reject_list"], expected_list);
            assert_eq!(asset["bridge_location"], Value::Null);
            assert!(asset.get("reject_list_url").is_none());
            assert_eq!(asset["known_circulating_supply"], "42");
        }
    }

    #[test]
    fn refuses_inconsistent_legacy_metadata_or_missing_genesis() {
        for (schema, contract, url) in [
            ("Ifa", IFA, Value::Null),
            ("Ifa", IFA, json!("http://example.com/different")),
            ("Bfa", BFA, json!(URL)),
            ("Nia", BFA, Value::Null),
        ] {
            let (mut value, stock) = fixture(schema, contract, url);
            assert!(matches!(
                upgrade_assets(&mut value, &stock),
                Err(Error::InvalidBackup)
            ));
        }
        let (mut value, _) = fixture("Ifa", IFA, json!(URL));
        assert!(matches!(
            upgrade_assets(&mut value, &MemStock::default()),
            Err(Error::InvalidBackup)
        ));
    }
}
