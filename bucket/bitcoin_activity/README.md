# bitcoin_activity

Turns Bitcoin transaction inputs and outputs into the exchange's activity rows: at most one row per input or output.

## Input

The exchange's stream for a block range, ordered by block, with each row tagged with its collection in `_source`:

```
Bitcoin__Mainnet__Block     { hash blockNumber }
Bitcoin__Mainnet__TxInput   { txid blockNumber inputIndex coinbase prevoutAddress prevoutValueSat }
Bitcoin__Mainnet__TxOutput  { txid blockNumber n valueSat scriptPubKeyAddress }
```

Block rows give no rows.

## Output

```json
{
  "id": "Bitcoin__Mainnet:<txid>:output:0:bc1q...",
  "chain": "Bitcoin__Mainnet",
  "blockNumber": 800000,
  "transactionHash": "<txid>",
  "kind": "output",
  "address": "bc1q...",
  "from": "",
  "to": "bc1q...",
  "amount": "150000",
  "currency": "BTC",
  "tokenAddress": "",
  "payload": "{}"
}
```

- `input`: coins spent from an address (`from` is the address). Coinbase inputs are skipped.
- `output`: coins received by an address (`to` is the address).

Inputs and outputs with no address (e.g. OP_RETURN) or no value are skipped.

## Parameters

| Field | Type | Description |
|-------|------|-------------|
| `chain` | String | The chain's name, e.g. `Bitcoin__Mainnet`; the start of every row id |
| `native_currency` | String | e.g. `BTC` |

## Build

```bash
cargo test --lib
cargo build --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/bitcoin_activity.wasm .
```
