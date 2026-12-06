# evm_activity

Turns EVM transactions and logs into the exchange's activity rows: one row per address involved in a native transfer or an ERC-20 Transfer.

## Input

The exchange's stream for a block range, ordered by block, with each row tagged with its collection in `_source`:

```
Ethereum__Mainnet__Block        { hash blockNumber }
Ethereum__Mainnet__Transaction  { hash from to value status blockNumber }
Ethereum__Mainnet__Log          { address topics data logIndex blockNumber transactionHash }
```

A row with `topics` is read as a log, anything else as a transaction. Block rows give no rows.

## Output

```json
{
  "id": "Ethereum__Mainnet:0xabc...:log:67:0x2E7c...",
  "chain": "Ethereum__Mainnet",
  "blockNumber": 11,
  "transactionHash": "0xabc...",
  "kind": "log",
  "address": "0x2E7c...",
  "from": "0x2E7c...",
  "to": "0x282f...",
  "amount": "20790315",
  "currency": "USDT",
  "tokenAddress": "0xdAC1...",
  "payload": "{}"
}
```

- `transaction`: a native transfer, for the sender and the receiver. Skipped when the value is 0 or the transaction reverted; a contract creation gives only the sender's row.
- `log`: an ERC-20 Transfer, for the sender and the receiver. Skipped when the amount is 0.

Addresses are checksummed.

## Parameters

| Field | Type | Description |
|-------|------|-------------|
| `chain` | String | The chain's name, e.g. `Ethereum__Mainnet`; the start of every row id |
| `native_currency` | String | e.g. `ETH` |
| `tokens` | Object | Token address to symbol; unknown tokens use their address |

## Build

```bash
cargo test --lib
cargo build --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/evm_activity.wasm .
```
