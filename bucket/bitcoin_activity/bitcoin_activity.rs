// Lens: bitcoin_activity
//
// One transaction input or output in, at most one activity row out, in the exchange's activity shape.
//
// Sources, read by the exchange as one stream ordered by block; block rows give no rows:
//   Bitcoin__Mainnet__Block { hash blockNumber }
//   Bitcoin__Mainnet__TxInput { txid blockNumber inputIndex coinbase prevoutAddress prevoutValueSat }
//   Bitcoin__Mainnet__TxOutput { txid blockNumber n valueSat scriptPubKeyAddress }
//
// Rows emitted:
//   - kind "input": coins spent from an address (from = the address); skipped for coinbase inputs
//   - kind "output": coins received by an address (to = the address)
// Inputs or outputs with no address (e.g. OP_RETURN) or no value are skipped, as are documents without
// the fields a row id and checkpoint need (txid, blockNumber, n or inputIndex).
//
// Arguments:
//   chain            e.g. "Bitcoin__Mainnet"; the start of every row id
//   native_currency  e.g. "BTC"
//
// Transform protocol:
//   - each transform() pulls documents with next() until one gives a row or the input ends
//   - it never returns "nothing", since DefraDB counts a nil result as a row
//
// Results are written with this crate's to_mem and nil_ptr, not lens_sdk 0.7's: those free the memory
// they point at before DefraDB reads it, which gives null rows or, when the length is misread, runs
// DefraDB out of memory. The kept buffers are dropped when DefraDB resets the instance after each query.

use std::collections::HashMap;
use std::sync::RwLock;
use std::{error, fmt};

#[cfg(target_arch = "wasm32")]
use lens_sdk::StreamOption;
use serde::Deserialize;
use serde_json::{json, Value};

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "lens")]
extern "C" {
    fn next() -> *mut u8;
}

#[derive(Deserialize, Clone)]
pub struct Parameters {
    pub chain: String,
    pub native_currency: String,
}

static PARAMETERS: RwLock<Option<Parameters>> = RwLock::new(None);

static NIL: u8 = 0;

fn nil_ptr() -> *mut u8 {
    &NIL as *const u8 as *mut u8
}

// to_mem writes an item (type id, then length and bytes unless it is end of stream) into memory it keeps alive for DefraDB to read.
fn to_mem(type_id: i8, message: &[u8]) -> *mut u8 {
    let mut item = vec![type_id as u8];
    if type_id != lens_sdk::EOS_TYPE_ID {
        item.extend_from_slice(&(message.len() as u32).to_le_bytes());
        item.extend_from_slice(message);
    }
    let mut item = std::mem::ManuallyDrop::new(item);
    item.as_mut_ptr()
}

#[derive(Clone, Debug)]
struct ParametersNotSet;

impl fmt::Display for ParametersNotSet {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("parameters have not been set")
    }
}
impl error::Error for ParametersNotSet {}

#[no_mangle]
pub extern "C" fn alloc(size: usize) -> *mut u8 {
    lens_sdk::alloc(size)
}

#[no_mangle]
pub extern "C" fn set_param(ptr: *mut u8) -> *mut u8 {
    match try_set_param(ptr) {
        Ok(_) => nil_ptr(),
        Err(e) => to_mem(lens_sdk::ERROR_TYPE_ID, e.to_string().as_bytes()),
    }
}

fn try_set_param(ptr: *mut u8) -> Result<(), Box<dyn error::Error>> {
    let parameters = lens_sdk::try_from_mem::<Parameters>(ptr)?.ok_or(ParametersNotSet)?;
    *PARAMETERS.write()? = Some(parameters);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn transform() -> *mut u8 {
    match try_transform() {
        Ok(StreamOption::Some(json)) => to_mem(lens_sdk::JSON_TYPE_ID, &json),
        // try_transform never returns None; ending the stream is safer than a nil row if it ever does.
        Ok(StreamOption::None) | Ok(StreamOption::EndOfStream) => to_mem(lens_sdk::EOS_TYPE_ID, &[]),
        Err(e) => to_mem(lens_sdk::ERROR_TYPE_ID, e.to_string().as_bytes()),
    }
}

#[cfg(target_arch = "wasm32")]
fn try_transform() -> Result<StreamOption<Vec<u8>>, Box<dyn error::Error>> {
    loop {
        let ptr = unsafe { next() };
        match lens_sdk::try_from_mem::<HashMap<String, Value>>(ptr)? {
            StreamOption::Some(document) => {
                let parameters = PARAMETERS.read()?.clone().ok_or(ParametersNotSet)?;
                if let Some(row) = activity(&document, &parameters) {
                    return Ok(StreamOption::Some(serde_json::to_vec(&row)?));
                }
            }
            StreamOption::None => {}
            StreamOption::EndOfStream => return Ok(StreamOption::EndOfStream),
        }
    }
}

/// activity turns one input or output into its activity row, if it moved coins to or from an address.
pub fn activity(document: &HashMap<String, Value>, parameters: &Parameters) -> Option<Value> {
    let (kind, index, address, value) = if document.contains_key("scriptPubKeyAddress") {
        ("output", document.get("n"), document.get("scriptPubKeyAddress"), document.get("valueSat"))
    } else {
        if !string_field(document.get("coinbase")).is_empty() {
            return None;
        }
        ("input", document.get("inputIndex"), document.get("prevoutAddress"), document.get("prevoutValueSat"))
    };
    let address = string_field(address);
    let value = value.and_then(Value::as_i64).unwrap_or(0);
    if address.is_empty() || value <= 0 {
        return None;
    }

    let txid = string_field(document.get("txid"));
    let index = index.and_then(Value::as_i64)?;
    let block_number = document.get("blockNumber").and_then(Value::as_i64)?;
    if txid.is_empty() {
        return None;
    }
    let (from, to) = if kind == "input" { (address.clone(), String::new()) } else { (String::new(), address.clone()) };
    Some(json!({
        "id": format!("{}:{}:{}:{}:{}", parameters.chain, txid, kind, index, address),
        "chain": parameters.chain,
        "blockNumber": block_number,
        "transactionHash": txid,
        "kind": kind,
        "address": address,
        "from": from,
        "to": to,
        "amount": value.to_string(),
        "currency": parameters.native_currency,
        "tokenAddress": "",
        "payload": "{}",
    }))
}

fn string_field(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameters() -> Parameters {
        Parameters { chain: "Bitcoin__Mainnet".to_string(), native_currency: "BTC".to_string() }
    }

    fn document(value: Value) -> HashMap<String, Value> {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn output_is_a_receipt_for_its_address() {
        let output = document(json!({
            "txid": "f4184fc5", "blockNumber": 170, "n": 1, "valueSat": 4000000000i64,
            "scriptPubKeyAddress": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        }));
        let row = activity(&output, &parameters()).unwrap();
        assert_eq!(row["id"], "Bitcoin__Mainnet:f4184fc5:output:1:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh");
        assert_eq!(row["kind"], "output");
        assert_eq!(row["address"], "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh");
        assert_eq!(row["from"], "");
        assert_eq!(row["to"], "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh");
        assert_eq!(row["amount"], "4000000000");
        assert_eq!(row["currency"], "BTC");
        assert_eq!(row["blockNumber"], 170);
    }

    #[test]
    fn input_is_a_spend_from_its_address() {
        let input = document(json!({
            "txid": "f4184fc5", "blockNumber": 170, "inputIndex": 0,
            "prevoutAddress": "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "prevoutValueSat": 5000000000i64
        }));
        let row = activity(&input, &parameters()).unwrap();
        assert_eq!(row["id"], "Bitcoin__Mainnet:f4184fc5:input:0:12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S");
        assert_eq!(row["kind"], "input");
        assert_eq!(row["from"], "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S");
        assert_eq!(row["to"], "");
        assert_eq!(row["amount"], "5000000000");
    }

    #[test]
    fn skips_coinbase_inputs_addressless_and_empty_outputs() {
        let coinbase = document(json!({"txid": "a", "inputIndex": 0, "coinbase": "04ffff001d0104"}));
        let op_return = document(json!({"txid": "a", "n": 0, "valueSat": 0, "scriptPubKeyAddress": null}));
        let no_value = document(json!({"txid": "a", "n": 1, "valueSat": 0, "scriptPubKeyAddress": "bc1q"}));
        let unknown_prevout = document(json!({"txid": "a", "inputIndex": 0, "prevoutAddress": null, "prevoutValueSat": null}));
        for skipped in [coinbase, op_return, no_value, unknown_prevout] {
            assert!(activity(&skipped, &parameters()).is_none());
        }
    }

    #[test]
    fn documents_missing_id_or_checkpoint_fields_give_no_row() {
        let output = json!({"txid": "a", "blockNumber": 1, "n": 0, "valueSat": 10, "scriptPubKeyAddress": "bc1q"});
        assert!(activity(&document(output.clone()), &parameters()).is_some());
        for field in ["txid", "blockNumber", "n"] {
            let mut missing = output.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(activity(&document(missing), &parameters()).is_none(), "without {}", field);
        }
    }

    #[test]
    fn to_mem_writes_a_lasting_item() {
        let message = br#"{"id":"x"}"#;
        let ptr = to_mem(lens_sdk::JSON_TYPE_ID, message);
        let item = unsafe { std::slice::from_raw_parts(ptr, 5 + message.len()) };
        assert_eq!(item[0] as i8, lens_sdk::JSON_TYPE_ID);
        assert_eq!(u32::from_le_bytes([item[1], item[2], item[3], item[4]]) as usize, message.len());
        assert_eq!(&item[5..], message);
    }
}
