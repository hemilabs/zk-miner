//! The tx-inclusion builder (type 1, ABI v1): for the `hemiprove-tx-inclusion` statement, the block
//! `B`'s RLP header and a transactions-trie proof for each pinned `(position, hash)`.
//!
//! `builderParams` = `abi.encode(uint64 chainId, bytes32 B, uint64 k, (uint64 i, bytes32 h) × k)`;
//! capability 0 must be `evm-rpc/v1` for `chainId`, method set `state-read`.
//!
//! One request: `eth_getBlockByHash(B, true)`. The header is RLP-encoded with the SDK's encoder and
//! refused unless it hashes to `B`; every transaction is EIP-2718-encoded from the node's fields
//! (`hemiprove_tx_inclusion::txenc`) and the trie rebuilt from all of them must have the header's
//! transactions root (`build_witness`). Then the statement runs over the `W` it built, so a node
//! that lies fails the builder, with the reason in the log, instead of the guest. Nothing here is
//! trusted by the guest.

use hemiprove_builder_sdk::{self as sdk, eth, json, rpc, Error, EvmRpcConfig};
use hemiprove_eth_prelude::keccak::keccak256;
use hemiprove_tx_inclusion::txenc::{self, AccessItem, Authorization, TxFields};
use hemiprove_tx_inclusion::{build_witness, run as run_statement, Statement};

sdk::entry!(build);

fn bad(what: &'static str) -> Error {
    Error::Other(what)
}

/// A quantity member as a 256-bit big-endian word (absent or null: 0).
fn word(obj: &[u8], key: &str) -> Result<[u8; 32], Error> {
    match json::get(obj, key)? {
        Some(v) if v != b"null" => Ok(json::quantity_u256(json::as_str(v)?)?),
        _ => Ok([0; 32]),
    }
}

/// A quantity member as a u64 (absent or null: 0).
fn quantity(obj: &[u8], key: &str) -> Result<u64, Error> {
    match json::get(obj, key)? {
        Some(v) if v != b"null" => Ok(json::quantity_u64(json::as_str(v)?)?),
        _ => Ok(0),
    }
}

fn address(s: &str) -> Result<[u8; 20], Error> {
    json::hex_bytes(s)?.try_into().map_err(|_| bad("an address is not 20 bytes"))
}

fn fixed32(s: &str) -> Result<[u8; 32], Error> {
    Ok(json::bytes32(s)?)
}

fn fields(t: &[u8]) -> Result<TxFields, Error> {
    let tx_type = u8::try_from(quantity(t, "type")?).map_err(|_| bad("a transaction type above 255"))?;
    let to = match json::get(t, "to")? {
        Some(v) if v != b"null" => Some(address(json::as_str(v)?)?),
        _ => None,
    };
    let mut access_list = Vec::new();
    if let Some(list) = json::get(t, "accessList")?.filter(|v| *v != b"null") {
        for a in json::elements(list)? {
            let mut storage_keys = Vec::new();
            for k in json::elements(json::required(a, "storageKeys")?)? {
                storage_keys.push(fixed32(json::as_str(k)?)?);
            }
            access_list.push(AccessItem { address: address(json::str_member(a, "address")?)?, storage_keys });
        }
    }
    let mut blob_versioned_hashes = Vec::new();
    if let Some(list) = json::get(t, "blobVersionedHashes")?.filter(|v| *v != b"null") {
        for h in json::elements(list)? {
            blob_versioned_hashes.push(fixed32(json::as_str(h)?)?);
        }
    }
    let mut authorization_list = Vec::new();
    if let Some(list) = json::get(t, "authorizationList")?.filter(|v| *v != b"null") {
        for a in json::elements(list)? {
            authorization_list.push(Authorization {
                chain_id: word(a, "chainId")?,
                address: address(json::str_member(a, "address")?)?,
                nonce: quantity(a, "nonce")?,
                y_parity: quantity(a, "yParity")?,
                r: word(a, "r")?,
                s: word(a, "s")?,
            });
        }
    }
    let deposit = tx_type == 0x7e;
    Ok(TxFields {
        tx_type,
        chain_id: quantity(t, "chainId")?,
        nonce: quantity(t, "nonce")?,
        gas_price: word(t, "gasPrice")?,
        max_priority_fee_per_gas: word(t, "maxPriorityFeePerGas")?,
        max_fee_per_gas: word(t, "maxFeePerGas")?,
        gas: quantity(t, "gas")?,
        to,
        value: word(t, "value")?,
        input: json::hex_bytes(json::str_member(t, "input")?)?,
        access_list,
        max_fee_per_blob_gas: word(t, "maxFeePerBlobGas")?,
        blob_versioned_hashes,
        authorization_list,
        v: word(t, "v")?,
        // Typed transactions report yParity (and a v equal to it); legacy ones only v.
        y_parity: if json::get(t, "yParity")?.is_some_and(|v| v != b"null") { quantity(t, "yParity")? } else { quantity(t, "v")? },
        r: word(t, "r")?,
        s: word(t, "s")?,
        source_hash: if deposit { fixed32(json::str_member(t, "sourceHash")?)? } else { [0; 32] },
        from: if deposit { address(json::str_member(t, "from")?)? } else { [0; 20] },
        mint: word(t, "mint")?,
        is_system_tx: json::get(t, "isSystemTx")? == Some(b"true".as_slice()),
    })
}

fn build() -> Result<(), Error> {
    let ctx = sdk::context()?;
    let source = ctx.sources.first().ok_or(bad("the job declares no capability 0"))?;
    if source.class != sdk::CLASS_EVM_RPC_V1 {
        return Err(bad("capability 0 is not evm-rpc/v1"));
    }
    let config = EvmRpcConfig::decode(&source.config)?;
    let (chain_id, statement) = Statement::from_builder_params(&ctx.builder_params)
        .map_err(|_| bad("builderParams: abi.encode(uint64 chainId, bytes32 B, uint64 k, (uint64, bytes32) x k)"))?;
    if config.chain_id != chain_id {
        return Err(bad("capability 0 serves another chain than builderParams names"));
    }

    let block = rpc::call(0, "eth_getBlockByHash", &format!("[\"{}\",true]", json::to_hex(&statement.block_hash)))?;
    if block == b"null" {
        return Err(bad("the node does not have block B"));
    }
    let header = eth::header(&block)?.encode().map_err(|_| bad("the block's header fields are no known fork's"))?;
    if keccak256(&header) != statement.block_hash {
        return Err(bad("the node's header for B does not hash to B"));
    }
    let mut txs = Vec::new();
    for (i, t) in json::elements(json::required(&block, "transactions")?)?.into_iter().enumerate() {
        let encoded = txenc::encode(&fields(t)?).map_err(|e| {
            sdk::log(&format!("tx-inclusion: transaction {i} has type {:#04x}, which this builder does not encode\n", e.0));
            bad("a transaction of an unknown type")
        })?;
        txs.push(encoded);
    }
    let w = build_witness(&statement, &header, &txs).map_err(|e| {
        sdk::log(&format!("tx-inclusion: {e}\n"));
        bad("the node's block does not fit the pinned transactions")
    })?;

    // The guest's own check, over a placeholder prefix: the builder fails here, not the guest.
    let mut input = vec![0u8; 64];
    input.extend_from_slice(&w);
    run_statement(&input).map_err(|e| {
        sdk::log(&format!("tx-inclusion: the statement refuses this W: {e}\n"));
        bad("the statement refuses the witness this builder wrote")
    })?;
    sdk::write_witness(&w).map_err(|_| bad("W is larger than maxWitnessBytes"))?;
    Ok(())
}
