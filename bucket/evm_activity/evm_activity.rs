// Lens: evm_activity
//
// Fan-out lens: one transaction or one log in, N activity rows out, in the exchange's activity shape.
//
// Sources, read by the exchange as one stream ordered by block; block rows give no rows:
//   Ethereum__Mainnet__Block { hash blockNumber }
//   Ethereum__Mainnet__Transaction { hash from to value status blockNumber }
//   Ethereum__Mainnet__Log { address topics data logIndex blockNumber transactionHash }
// A transaction that also carries nested logs gives the rows of both.
//
// Rows emitted, one per address involved:
//   - kind "transaction": a native transfer, for the sender and the receiver; skipped when value is 0
//     or the transaction reverted (status false). A contract creation has no `to`, so only the sender gets a row.
//   - kind "log": an ERC-20 Transfer, for the sender and the receiver; skipped when the amount is 0
// Documents without the fields a row id and checkpoint need (hash, blockNumber, logIndex) give no rows.
//
// Arguments:
//   chain            e.g. "Ethereum__Mainnet"; the start of every row id
//   native_currency  e.g. "ETH"
//   tokens           JSON object (or a string of one) of token address to symbol; unknown tokens use their address
// set_param reads them once per lens instance, so tokens is parsed once, not per document.
//
// Fan-out protocol:
//   - each transform() returns a buffered row if there is one, otherwise pulls documents with next()
//     until one gives rows or the input ends
//   - it never returns "nothing", since DefraDB counts a nil result as a row
//
// Results are written with this crate's to_mem and nil_ptr, not lens_sdk 0.7's: those free the memory
// they point at before DefraDB reads it, which gives null rows or, when the length is misread, runs
// DefraDB out of memory. The kept buffers are dropped when DefraDB resets the instance after each query.

use std::collections::HashMap;
#[cfg(target_arch = "wasm32")]
use std::collections::VecDeque;
use std::sync::RwLock;
use std::{error, fmt};

#[cfg(target_arch = "wasm32")]
use lens_sdk::StreamOption;
use serde::Deserialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

const TRANSFER_TOPIC: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "lens")]
extern "C" {
    fn next() -> *mut u8;
}

// Clone is required by lens_sdk::try_from_mem.
#[derive(Deserialize, Clone)]
struct Parameters {
    chain: String,
    native_currency: String,
    #[serde(default)]
    tokens: Value,
}

/// Settings are the lens arguments, with tokens read into a map keyed by lowercase address.
pub struct Settings {
    pub chain: String,
    pub native_currency: String,
    pub tokens: HashMap<String, String>,
}

impl Settings {
    fn from_parameters(parameters: Parameters) -> Result<Self, Box<dyn error::Error>> {
        Ok(Settings {
            tokens: token_symbols(&parameters.tokens)?,
            chain: parameters.chain,
            native_currency: parameters.native_currency,
        })
    }
}

static SETTINGS: RwLock<Option<Settings>> = RwLock::new(None);
#[cfg(target_arch = "wasm32")]
static OUTPUT: RwLock<VecDeque<Vec<u8>>> = RwLock::new(VecDeque::new());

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
    *SETTINGS.write()? = Some(Settings::from_parameters(parameters)?);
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
        if let Some(row) = OUTPUT.write()?.pop_front() {
            return Ok(StreamOption::Some(row));
        }
        let ptr = unsafe { next() };
        match lens_sdk::try_from_mem::<HashMap<String, Value>>(ptr)? {
            StreamOption::Some(document) => {
                let settings = SETTINGS.read()?;
                let settings = settings.as_ref().ok_or(ParametersNotSet)?;
                for row in activities(&document, settings)? {
                    OUTPUT.write()?.push_back(serde_json::to_vec(&row)?);
                }
            }
            StreamOption::None => {}
            StreamOption::EndOfStream => return Ok(StreamOption::EndOfStream),
        }
    }
}

/// activities turns one transaction (with any nested logs) or one log into activity rows.
pub fn activities(document: &HashMap<String, Value>, settings: &Settings) -> Result<Vec<Value>, Box<dyn error::Error>> {
    let mut rows = Vec::new();
    let Some(block_number) = document.get("blockNumber").and_then(Value::as_i64) else {
        return Ok(rows);
    };

    if document.contains_key("topics") {
        let hash = string_field(document.get("transactionHash"));
        if hash.is_empty() {
            return Ok(rows);
        }
        if let Some(transfer) = erc20_transfer(&serde_json::to_value(document)?, &settings.tokens) {
            push_rows(&mut rows, settings, &hash, block_number, &transfer);
        }
        return Ok(rows);
    }

    let transaction = document;
    let hash = string_field(transaction.get("hash"));
    if hash.is_empty() {
        return Ok(rows);
    }

    let value = string_field(transaction.get("value"));
    let reverted = transaction.get("status").and_then(Value::as_bool) == Some(false);
    if is_positive_amount(&value) && !reverted {
        let transfer = Transfer {
            kind: "transaction",
            index: 0,
            from: string_field(transaction.get("from")),
            to: string_field(transaction.get("to")),
            amount: value,
            currency: settings.native_currency.clone(),
            token_address: String::new(),
        };
        push_rows(&mut rows, settings, &hash, block_number, &transfer);
    }

    for log in transaction.get("logs").and_then(Value::as_array).into_iter().flatten() {
        if let Some(transfer) = erc20_transfer(log, &settings.tokens) {
            push_rows(&mut rows, settings, &hash, block_number, &transfer);
        }
    }
    Ok(rows)
}

struct Transfer {
    kind: &'static str,
    index: i64,
    from: String,
    to: String,
    amount: String,
    currency: String,
    token_address: String,
}

// push_rows adds one row per distinct, non-empty address of the transfer.
fn push_rows(rows: &mut Vec<Value>, settings: &Settings, hash: &str, block_number: i64, transfer: &Transfer) {
    let mut addresses = vec![transfer.from.as_str()];
    if transfer.to != transfer.from {
        addresses.push(transfer.to.as_str());
    }
    for address in addresses.into_iter().filter(|address| !address.is_empty()) {
        rows.push(json!({
            "id": format!("{}:{}:{}:{}:{}", settings.chain, hash, transfer.kind, transfer.index, address),
            "chain": settings.chain,
            "blockNumber": block_number,
            "transactionHash": hash,
            "kind": transfer.kind,
            "address": address,
            "from": transfer.from,
            "to": transfer.to,
            "amount": transfer.amount,
            "currency": transfer.currency,
            "tokenAddress": transfer.token_address,
            "payload": "{}",
        }));
    }
}

// erc20_transfer reads an ERC-20 Transfer log; ERC-721 Transfers share the topic but index a fourth topic, so they are skipped.
fn erc20_transfer(log: &Value, tokens: &HashMap<String, String>) -> Option<Transfer> {
    let topics: Vec<&str> = log.get("topics")?.as_array()?.iter().filter_map(Value::as_str).collect();
    if topics.len() != 3 || !topics[0].eq_ignore_ascii_case(TRANSFER_TOPIC) {
        return None;
    }
    let data = hex::decode(string_field(log.get("data")).trim_start_matches("0x")).ok()?;
    if data.len() != 32 {
        return None;
    }
    let amount = uint256_to_decimal(&data);
    if amount == "0" {
        return None;
    }
    let token_address = string_field(log.get("address"));
    let currency = tokens.get(&token_address.to_lowercase()).cloned().unwrap_or_else(|| token_address.clone());
    Some(Transfer {
        kind: "log",
        index: log.get("logIndex").and_then(Value::as_i64)?,
        from: topic_address(topics[1])?,
        to: topic_address(topics[2])?,
        amount,
        currency,
        token_address,
    })
}

// token_symbols accepts the tokens argument as a JSON object or as a string holding one, keyed by lowercase address.
fn token_symbols(tokens: &Value) -> Result<HashMap<String, String>, Box<dyn error::Error>> {
    let object = match tokens {
        Value::Null => return Ok(HashMap::new()),
        Value::String(text) if text.is_empty() => return Ok(HashMap::new()),
        Value::String(text) => serde_json::from_str::<Value>(text)?,
        other => other.clone(),
    };
    let object = object.as_object().ok_or("tokens must be a JSON object of address to symbol")?;
    Ok(object
        .iter()
        .filter_map(|(address, symbol)| Some((address.to_lowercase(), symbol.as_str()?.to_string())))
        .collect())
}

// topic_address takes the last 20 bytes of a 32-byte topic and writes them the way the chain stores addresses (EIP-55).
fn topic_address(topic: &str) -> Option<String> {
    let clean = topic.trim_start_matches("0x");
    if clean.len() != 64 {
        return None;
    }
    Some(checksum_address(&clean[24..]))
}

// checksum_address writes a 40-hex-character address with EIP-55 mixed-case checksum.
fn checksum_address(address: &str) -> String {
    let lower = address.to_lowercase();
    let hash = hex::encode(Keccak256::digest(lower.as_bytes()));
    let mut checksummed = String::from("0x");
    for (character, nibble) in lower.chars().zip(hash.chars()) {
        if character.is_ascii_alphabetic() && nibble.to_digit(16).unwrap_or(0) >= 8 {
            checksummed.push(character.to_ascii_uppercase());
        } else {
            checksummed.push(character);
        }
    }
    checksummed
}

// uint256_to_decimal converts a big-endian unsigned integer of any width to its decimal string.
fn uint256_to_decimal(bytes: &[u8]) -> String {
    let mut number = bytes.to_vec();
    let mut digits = Vec::new();
    while number.iter().any(|byte| *byte != 0) {
        let mut remainder = 0u32;
        for byte in number.iter_mut() {
            let current = (remainder << 8) | u32::from(*byte);
            *byte = (current / 10) as u8;
            remainder = current % 10;
        }
        digits.push(char::from(b'0' + remainder as u8));
    }
    if digits.is_empty() {
        return "0".to_string();
    }
    digits.iter().rev().collect()
}

// is_positive_amount is true for a decimal integer above zero; zero, empty or non-decimal values give no row.
fn is_positive_amount(amount: &str) -> bool {
    !amount.is_empty() && amount.bytes().all(|byte| byte.is_ascii_digit()) && amount.bytes().any(|byte| byte != b'0')
}

fn string_field(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameters() -> Settings {
        Settings::from_parameters(Parameters {
            chain: "Ethereum__Mainnet".to_string(),
            native_currency: "ETH".to_string(),
            tokens: Value::String(r#"{"0xdAC17F958D2ee523a2206206994597C13D831ec7": "USDT"}"#.to_string()),
        })
        .unwrap()
    }

    fn transaction(value: &str, logs: Value) -> HashMap<String, Value> {
        serde_json::from_value(json!({
            "hash": "0xabc",
            "blockNumber": 26495733,
            "from": "0xBbE7b62F61351BF70CF6F277d99d6af0Cec859CC",
            "to": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
            "value": value,
            "logs": logs,
        }))
        .unwrap()
    }

    fn usdt_transfer() -> Value {
        json!({
            "address": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
            "data": "00000000000000000000000000000000000000000000000000000000013d3c2b",
            "logIndex": 67,
            "topics": [
                TRANSFER_TOPIC,
                "0x0000000000000000000000002e7c9d695634f88b624432e712026efd30a73c8c",
                "0x000000000000000000000000282fb83344e36e7b906c4bfb615ad8f8351fb644"
            ]
        })
    }

    #[test]
    fn native_transfer_gives_a_row_per_address() {
        let rows = activities(&transaction("14652790000000000", json!([])), &parameters()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["address"], "0xBbE7b62F61351BF70CF6F277d99d6af0Cec859CC");
        assert_eq!(rows[1]["address"], "0xdAC17F958D2ee523a2206206994597C13D831ec7");
        assert_eq!(rows[0]["id"], "Ethereum__Mainnet:0xabc:transaction:0:0xBbE7b62F61351BF70CF6F277d99d6af0Cec859CC");
        assert_eq!(rows[0]["amount"], "14652790000000000");
        assert_eq!(rows[0]["currency"], "ETH");
        assert_eq!(rows[0]["tokenAddress"], "");
    }

    #[test]
    fn zero_value_transaction_gives_only_token_rows() {
        let rows = activities(&transaction("0", json!([usdt_transfer()])), &parameters()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["kind"], "log");
        assert_eq!(rows[0]["address"], "0x2E7c9d695634F88b624432E712026eFd30a73c8C");
        assert_eq!(rows[1]["address"], "0x282FB83344E36E7B906c4bfB615ad8F8351FB644");
        assert_eq!(rows[0]["id"], "Ethereum__Mainnet:0xabc:log:67:0x2E7c9d695634F88b624432E712026eFd30a73c8C");
        assert_eq!(rows[0]["amount"], "20790315");
        assert_eq!(rows[0]["currency"], "USDT");
        assert_eq!(rows[0]["tokenAddress"], "0xdAC17F958D2ee523a2206206994597C13D831ec7");
    }

    #[test]
    fn native_and_token_transfers_in_one_transaction() {
        let rows = activities(&transaction("1", json!([usdt_transfer()])), &parameters()).unwrap();
        let kinds: Vec<&str> = rows.iter().map(|row| row["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["transaction", "transaction", "log", "log"]);
    }

    #[test]
    fn log_document_gives_token_rows_like_a_nested_log() {
        let mut log: HashMap<String, Value> = serde_json::from_value(usdt_transfer()).unwrap();
        log.insert("transactionHash".to_string(), json!("0xabc"));
        log.insert("blockNumber".to_string(), json!(26495733));
        let from_log = activities(&log, &parameters()).unwrap();
        let from_transaction = activities(&transaction("0", json!([usdt_transfer()])), &parameters()).unwrap();
        assert_eq!(from_log, from_transaction);
    }

    #[test]
    fn unknown_token_uses_its_address_as_currency() {
        let mut log = usdt_transfer();
        log["address"] = json!("0x514910771AF9Ca656af840dff83E8264EcF986CA");
        let rows = activities(&transaction("0", json!([log])), &parameters()).unwrap();
        assert_eq!(rows[0]["currency"], "0x514910771AF9Ca656af840dff83E8264EcF986CA");
    }

    #[test]
    fn skips_other_events_nfts_and_zero_amounts() {
        let mut other_event = usdt_transfer();
        other_event["topics"][0] = json!("0x07f9fd3abde557fc7ea425264b035b05ab97e76177aa5cd0dc2abeac687a6ef2");
        let mut nft = usdt_transfer();
        nft["topics"].as_array_mut().unwrap().push(json!("0x01"));
        nft["data"] = json!("");
        let mut zero = usdt_transfer();
        zero["data"] = json!("0000000000000000000000000000000000000000000000000000000000000000");
        let rows = activities(&transaction("0", json!([other_event, nft, zero])), &parameters()).unwrap();
        assert!(rows.is_empty());
    }

    #[test]
    fn zero_or_unreadable_native_values_give_no_rows() {
        for value in ["0", "00", "", "0x0", "-5"] {
            assert!(activities(&transaction(value, json!([])), &parameters()).unwrap().is_empty(), "value {:?}", value);
        }
    }

    #[test]
    fn reverted_transaction_gives_no_native_rows() {
        let mut transaction = transaction("5", json!([]));
        transaction.insert("status".to_string(), json!(false));
        assert!(activities(&transaction, &parameters()).unwrap().is_empty());
        transaction.insert("status".to_string(), json!(true));
        assert_eq!(activities(&transaction, &parameters()).unwrap().len(), 2);
    }

    #[test]
    fn documents_missing_id_or_checkpoint_fields_give_no_rows() {
        let mut no_block = transaction("5", json!([]));
        no_block.remove("blockNumber");
        let mut no_hash = transaction("5", json!([]));
        no_hash.remove("hash");
        let mut no_log_index = usdt_transfer();
        no_log_index.as_object_mut().unwrap().remove("logIndex");
        for document in [no_block, no_hash, transaction("0", json!([no_log_index]))] {
            assert!(activities(&document, &parameters()).unwrap().is_empty());
        }
    }

    #[test]
    fn tokens_given_as_an_object_work_like_a_string() {
        let settings = Settings::from_parameters(Parameters {
            chain: "Ethereum__Mainnet".to_string(),
            native_currency: "ETH".to_string(),
            tokens: json!({"0xDAC17F958D2EE523A2206206994597C13D831EC7": "USDT"}),
        })
        .unwrap();
        let rows = activities(&transaction("0", json!([usdt_transfer()])), &settings).unwrap();
        assert_eq!(rows[0]["currency"], "USDT");
    }

    #[test]
    fn self_transfer_gives_one_row() {
        let mut transaction = transaction("5", json!([]));
        transaction.insert("to".to_string(), transaction["from"].clone());
        let rows = activities(&transaction, &parameters()).unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn contract_creation_has_no_receiver_row() {
        let mut transaction = transaction("5", json!([]));
        transaction.insert("to".to_string(), Value::Null);
        let rows = activities(&transaction, &parameters()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["to"], "");
    }

    #[test]
    fn to_mem_writes_a_lasting_item() {
        let message = br#"{"id":"x"}"#;
        let ptr = to_mem(lens_sdk::JSON_TYPE_ID, message);
        let item = unsafe { std::slice::from_raw_parts(ptr, 5 + message.len()) };
        assert_eq!(item[0] as i8, lens_sdk::JSON_TYPE_ID);
        assert_eq!(u32::from_le_bytes([item[1], item[2], item[3], item[4]]) as usize, message.len());
        assert_eq!(&item[5..], message);
        let end = unsafe { *to_mem(lens_sdk::EOS_TYPE_ID, &[]) };
        assert_eq!(end as i8, lens_sdk::EOS_TYPE_ID);
    }

    #[test]
    fn decodes_amounts_wider_than_u128() {
        assert_eq!(uint256_to_decimal(&[0xff; 32]), "115792089237316195423570985008687907853269984665640564039457584007913129639935");
        assert_eq!(uint256_to_decimal(&[0; 32]), "0");
    }

    #[test]
    fn checksums_like_eip55() {
        assert_eq!(checksum_address("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    }
}
