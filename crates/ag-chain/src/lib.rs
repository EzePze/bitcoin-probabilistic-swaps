use ag_crypto::{CryptoError, SessionId, nums_internal_point, point_to_xonly, scalar_to_bytes};
use bitcoin::{
    Amount, EcdsaSighashType, Network, OutPoint, PrivateKey, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness, absolute,
    address::{Address, KnownHrp},
    blockdata::{locktime::absolute::LockTime, opcodes, script::Builder, transaction::Version},
    ecdsa,
    hashes::Hash,
    key::{Secp256k1, TapTweak, XOnlyPublicKey},
    secp256k1::{Keypair, Message, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder},
};
use bitcoincore_rpc::{Auth, Client, RpcApi};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid x-only public key")]
    InvalidXOnlyKey,
    #[error("taproot construction failed")]
    TaprootBuild,
    #[error("sighash failed")]
    Sighash,
    #[error("secp256k1 error: {0}")]
    Secp256k1(#[from] bitcoin::secp256k1::Error),
    #[error("rpc error: {0}")]
    Rpc(#[from] bitcoincore_rpc::Error),
    #[error("fee must be less than spend value")]
    FeeExceedsValue,
    #[error("spend output would be dust")]
    DustOutput,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockOutput {
    pub script_pubkey: ScriptBuf,
    pub output_key: [u8; 32],
    pub leaf_script: ScriptBuf,
    pub control_block: Vec<u8>,
    pub tapleaf_hash: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SplitLockOutput {
    pub script_pubkey: ScriptBuf,
    pub output_key: [u8; 32],
    pub claim_leaf_script: ScriptBuf,
    pub claim_control_block: Vec<u8>,
    pub claim_tapleaf_hash: [u8; 32],
    pub refund_leaf_script: ScriptBuf,
    pub refund_control_block: Vec<u8>,
    pub refund_tapleaf_hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct BuiltOutput {
    pub txout: TxOut,
    pub lock: LockOutput,
}

#[derive(Clone, Debug)]
pub struct BuiltSplitOutput {
    pub txout: TxOut,
    pub lock: SplitLockOutput,
}

#[derive(Clone, Debug)]
pub struct SpendContext {
    pub prevout: TxOut,
    pub outpoint: OutPoint,
    pub leaf_script: ScriptBuf,
    pub control_block: ControlBlock,
    pub tapleaf_hash: TapLeafHash,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RpcAuthConfig {
    None,
    UserPass { user: String, pass: String },
    CookieFile { path: PathBuf },
}

impl RpcAuthConfig {
    pub fn none() -> Self {
        Self::None
    }

    pub fn user_pass(user: impl Into<String>, pass: impl Into<String>) -> Self {
        Self::UserPass {
            user: user.into(),
            pass: pass.into(),
        }
    }

    pub fn cookie_file(path: impl Into<PathBuf>) -> Self {
        Self::CookieFile { path: path.into() }
    }

    pub fn to_auth(&self) -> Auth {
        match self {
            Self::None => Auth::None,
            Self::UserPass { user, pass } => Auth::UserPass(user.clone(), pass.clone()),
            Self::CookieFile { path } => Auth::CookieFile(path.clone()),
        }
    }

    pub fn basic_auth_pair(&self) -> Result<Option<(String, String)>, ChainError> {
        let (user, pass) = self.to_auth().get_user_pass()?;
        Ok(user.zip(pass))
    }
}

impl Default for RpcAuthConfig {
    fn default() -> Self {
        Self::user_pass("user", "pass")
    }
}

#[derive(Debug)]
pub struct RegtestRpc {
    pub client: Client,
}

impl RegtestRpc {
    pub fn new(url: &str, rpc_auth: &RpcAuthConfig) -> Result<Self, ChainError> {
        Ok(Self {
            client: rpc_client(url, rpc_auth)?,
        })
    }

    pub fn block_height(&self) -> Result<u64, ChainError> {
        Ok(self.client.get_block_count()?)
    }

    pub fn send_raw_transaction(&self, tx: &Transaction) -> Result<bitcoin::Txid, ChainError> {
        Ok(self.client.send_raw_transaction(tx)?)
    }

    pub fn mine_blocks(
        &self,
        blocks: u64,
        address: &Address,
    ) -> Result<Vec<bitcoin::BlockHash>, ChainError> {
        Ok(self.client.generate_to_address(blocks, address)?)
    }

    pub fn log_height(&self) -> Result<(), ChainError> {
        info!(height = self.block_height()?, "regtest height");
        Ok(())
    }
}

pub fn rpc_client(url: &str, rpc_auth: &RpcAuthConfig) -> Result<Client, ChainError> {
    Ok(Client::new(url, rpc_auth.to_auth())?)
}

pub fn secp() -> Secp256k1<bitcoin::secp256k1::All> {
    Secp256k1::new()
}

pub fn xonly_from_projective(point: &k256::ProjectivePoint) -> Result<XOnlyPublicKey, ChainError> {
    XOnlyPublicKey::from_slice(&point_to_xonly(point)).map_err(|_| ChainError::InvalidXOnlyKey)
}

pub fn p2tr_script_pubkey(point: &k256::ProjectivePoint) -> Result<ScriptBuf, ChainError> {
    let xonly = xonly_from_projective(point)?;
    Ok(ScriptBuf::new_p2tr(&secp(), xonly, None))
}

pub fn p2tr_address(point: &k256::ProjectivePoint) -> Result<Address, ChainError> {
    p2tr_address_for_network(point, Network::Regtest)
}

pub fn p2tr_address_for_network(
    point: &k256::ProjectivePoint,
    network: Network,
) -> Result<Address, ChainError> {
    let xonly = xonly_from_projective(point)?;
    let hrp = match network {
        Network::Bitcoin => KnownHrp::Mainnet,
        Network::Testnet | Network::Testnet4 | Network::Signet => KnownHrp::Testnets,
        Network::Regtest => KnownHrp::Regtest,
    };
    Ok(Address::p2tr(&secp(), xonly, None, hrp))
}

pub fn build_lock_leaf(
    pktmp: &k256::ProjectivePoint,
    lock_height: u32,
    refund_key: &k256::ProjectivePoint,
) -> Result<ScriptBuf, ChainError> {
    let pktmp_xonly = xonly_from_projective(pktmp)?;
    let refund_xonly = xonly_from_projective(refund_key)?;
    Ok(Builder::new()
        .push_opcode(opcodes::all::OP_IF)
        .push_x_only_key(&pktmp_xonly)
        .push_opcode(opcodes::all::OP_CHECKSIG)
        .push_opcode(opcodes::all::OP_ELSE)
        .push_int(lock_height as i64)
        .push_opcode(opcodes::all::OP_CLTV)
        .push_opcode(opcodes::all::OP_DROP)
        .push_x_only_key(&refund_xonly)
        .push_opcode(opcodes::all::OP_CHECKSIG)
        .push_opcode(opcodes::all::OP_ENDIF)
        .into_script())
}

pub fn build_claim_leaf(pktmp: &k256::ProjectivePoint) -> Result<ScriptBuf, ChainError> {
    let pktmp_xonly = xonly_from_projective(pktmp)?;
    Ok(Builder::new()
        .push_x_only_key(&pktmp_xonly)
        .push_opcode(opcodes::all::OP_CHECKSIG)
        .into_script())
}

pub fn build_refund_leaf(
    lock_height: u32,
    refund_key: &k256::ProjectivePoint,
) -> Result<ScriptBuf, ChainError> {
    let refund_xonly = xonly_from_projective(refund_key)?;
    Ok(Builder::new()
        .push_int(lock_height as i64)
        .push_opcode(opcodes::all::OP_CLTV)
        .push_opcode(opcodes::all::OP_DROP)
        .push_x_only_key(&refund_xonly)
        .push_opcode(opcodes::all::OP_CHECKSIG)
        .into_script())
}

pub fn build_protocol_output(
    sid: &SessionId,
    pktmp: &k256::ProjectivePoint,
    refund_key: &k256::ProjectivePoint,
    lock_height: u32,
    value_sat: u64,
) -> Result<BuiltOutput, ChainError> {
    let leaf_script = build_lock_leaf(pktmp, lock_height, refund_key)?;
    let internal_point = nums_internal_point(sid);
    let internal_key = xonly_from_projective(&internal_point)?;
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, leaf_script.clone())
        .map_err(|_| ChainError::TaprootBuild)?
        .finalize(&secp(), internal_key)
        .map_err(|_| ChainError::TaprootBuild)?;
    let script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
    let control_block = spend_info
        .control_block(&(leaf_script.clone(), LeafVersion::TapScript))
        .ok_or(ChainError::TaprootBuild)?;
    let tapleaf_hash = TapLeafHash::from_script(&leaf_script, LeafVersion::TapScript);
    Ok(BuiltOutput {
        txout: TxOut {
            value: Amount::from_sat(value_sat),
            script_pubkey: script_pubkey.clone(),
        },
        lock: LockOutput {
            script_pubkey,
            output_key: spend_info.output_key().to_x_only_public_key().serialize(),
            leaf_script,
            control_block: control_block.serialize(),
            tapleaf_hash: tapleaf_hash.to_byte_array(),
        },
    })
}

pub fn build_split_protocol_output(
    sid: &SessionId,
    pktmp: &k256::ProjectivePoint,
    refund_key: &k256::ProjectivePoint,
    lock_height: u32,
    value_sat: u64,
) -> Result<BuiltSplitOutput, ChainError> {
    let claim_leaf_script = build_claim_leaf(pktmp)?;
    let refund_leaf_script = build_refund_leaf(lock_height, refund_key)?;
    let internal_point = nums_internal_point(sid);
    let internal_key = xonly_from_projective(&internal_point)?;
    let spend_info = TaprootBuilder::new()
        .add_leaf(1, claim_leaf_script.clone())
        .map_err(|_| ChainError::TaprootBuild)?
        .add_leaf(1, refund_leaf_script.clone())
        .map_err(|_| ChainError::TaprootBuild)?
        .finalize(&secp(), internal_key)
        .map_err(|_| ChainError::TaprootBuild)?;
    let script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
    let claim_control_block = spend_info
        .control_block(&(claim_leaf_script.clone(), LeafVersion::TapScript))
        .ok_or(ChainError::TaprootBuild)?;
    let refund_control_block = spend_info
        .control_block(&(refund_leaf_script.clone(), LeafVersion::TapScript))
        .ok_or(ChainError::TaprootBuild)?;
    let claim_tapleaf_hash = TapLeafHash::from_script(&claim_leaf_script, LeafVersion::TapScript);
    let refund_tapleaf_hash = TapLeafHash::from_script(&refund_leaf_script, LeafVersion::TapScript);
    Ok(BuiltSplitOutput {
        txout: TxOut {
            value: Amount::from_sat(value_sat),
            script_pubkey: script_pubkey.clone(),
        },
        lock: SplitLockOutput {
            script_pubkey,
            output_key: spend_info.output_key().to_x_only_public_key().serialize(),
            claim_leaf_script,
            claim_control_block: claim_control_block.serialize(),
            claim_tapleaf_hash: claim_tapleaf_hash.to_byte_array(),
            refund_leaf_script,
            refund_control_block: refund_control_block.serialize(),
            refund_tapleaf_hash: refund_tapleaf_hash.to_byte_array(),
        },
    })
}

pub fn spend_context(
    outpoint: OutPoint,
    prevout: TxOut,
    lock: &LockOutput,
) -> Result<SpendContext, ChainError> {
    let control_block =
        ControlBlock::decode(&lock.control_block).map_err(|_| ChainError::TaprootBuild)?;
    let tapleaf_hash = TapLeafHash::from_byte_array(lock.tapleaf_hash);
    Ok(SpendContext {
        prevout,
        outpoint,
        leaf_script: lock.leaf_script.clone(),
        control_block,
        tapleaf_hash,
    })
}

pub fn split_claim_spend_context(
    outpoint: OutPoint,
    prevout: TxOut,
    lock: &SplitLockOutput,
) -> Result<SpendContext, ChainError> {
    let control_block =
        ControlBlock::decode(&lock.claim_control_block).map_err(|_| ChainError::TaprootBuild)?;
    let tapleaf_hash = TapLeafHash::from_byte_array(lock.claim_tapleaf_hash);
    Ok(SpendContext {
        prevout,
        outpoint,
        leaf_script: lock.claim_leaf_script.clone(),
        control_block,
        tapleaf_hash,
    })
}

pub fn split_refund_spend_context(
    outpoint: OutPoint,
    prevout: TxOut,
    lock: &SplitLockOutput,
) -> Result<SpendContext, ChainError> {
    let control_block =
        ControlBlock::decode(&lock.refund_control_block).map_err(|_| ChainError::TaprootBuild)?;
    let tapleaf_hash = TapLeafHash::from_byte_array(lock.refund_tapleaf_hash);
    Ok(SpendContext {
        prevout,
        outpoint,
        leaf_script: lock.refund_leaf_script.clone(),
        control_block,
        tapleaf_hash,
    })
}

pub fn build_funding_transaction(outpoint: OutPoint, protocol_output: TxOut) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        }],
        output: vec![protocol_output],
    }
}

pub fn build_p2wpkh_funding_transaction(
    outpoint: OutPoint,
    prevout: &TxOut,
    protocol_output: TxOut,
    change_script_pubkey: ScriptBuf,
    fee_sat: u64,
) -> Result<Transaction, ChainError> {
    let spend_value = prevout.value.to_sat();
    let output_value = protocol_output.value.to_sat();
    let change_value = spend_value
        .checked_sub(output_value)
        .and_then(|remaining| remaining.checked_sub(fee_sat))
        .filter(|value| *value > 0)
        .ok_or(ChainError::FeeExceedsValue)?;
    let mut output = vec![protocol_output];
    let change_amount = Amount::from_sat(change_value);
    if change_amount >= change_script_pubkey.minimal_non_dust() {
        output.push(TxOut {
            value: change_amount,
            script_pubkey: change_script_pubkey,
        });
    }
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        }],
        output,
    })
}

pub fn build_claim_transaction(
    context: &SpendContext,
    recipient: &k256::ProjectivePoint,
    fee_sat: u64,
) -> Result<Transaction, ChainError> {
    let script_pubkey = p2tr_script_pubkey(recipient)?;
    let output_value = spend_output_value(context.prevout.value, fee_sat, &script_pubkey)?;
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: context.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: output_value,
            script_pubkey,
        }],
    })
}

pub fn build_refund_transaction(
    context: &SpendContext,
    recipient: &k256::ProjectivePoint,
    fee_sat: u64,
    lock_height: u32,
) -> Result<Transaction, ChainError> {
    let script_pubkey = p2tr_script_pubkey(recipient)?;
    let output_value = spend_output_value(context.prevout.value, fee_sat, &script_pubkey)?;
    Ok(Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::from_consensus(lock_height),
        input: vec![TxIn {
            previous_output: context.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: output_value,
            script_pubkey,
        }],
    })
}

fn spend_output_value(
    spend_value: Amount,
    fee_sat: u64,
    script_pubkey: &ScriptBuf,
) -> Result<Amount, ChainError> {
    let output_sat = spend_value
        .to_sat()
        .checked_sub(fee_sat)
        .filter(|value| *value > 0)
        .ok_or(ChainError::FeeExceedsValue)?;
    let output_value = Amount::from_sat(output_sat);
    if output_value < script_pubkey.minimal_non_dust() {
        return Err(ChainError::DustOutput);
    }
    Ok(output_value)
}

pub fn taproot_script_spend_message(
    tx: &Transaction,
    input_index: usize,
    context: &SpendContext,
) -> Result<[u8; 32], ChainError> {
    let prevouts = Prevouts::All(std::slice::from_ref(&context.prevout));
    let mut cache = SighashCache::new(tx);
    let sighash = cache
        .taproot_script_spend_signature_hash(
            input_index,
            &prevouts,
            context.tapleaf_hash,
            TapSighashType::Default,
        )
        .map_err(|_| ChainError::Sighash)?;
    Ok(sighash.to_byte_array())
}

pub fn taproot_key_spend_message(
    tx: &Transaction,
    input_index: usize,
    prevout: &TxOut,
) -> Result<[u8; 32], ChainError> {
    let prevouts = Prevouts::All(std::slice::from_ref(prevout));
    let mut cache = SighashCache::new(tx);
    let sighash = cache
        .taproot_key_spend_signature_hash(input_index, &prevouts, TapSighashType::Default)
        .map_err(|_| ChainError::Sighash)?;
    Ok(sighash.to_byte_array())
}

pub fn sign_key_path_taproot(
    message: &[u8; 32],
    secret: &k256::Scalar,
) -> Result<[u8; 64], ChainError> {
    let secp_secret = SecretKey::from_slice(&scalar_to_bytes(secret))?;
    let keypair = Keypair::from_secret_key(&secp(), &secp_secret).tap_tweak(&secp(), None);
    let sig = secp()
        .sign_schnorr_no_aux_rand(&Message::from_digest_slice(message)?, &keypair.to_keypair());
    let mut out = [0u8; 64];
    out.copy_from_slice(sig.as_ref());
    Ok(out)
}

pub fn sign_script_path_schnorr(
    message: &[u8; 32],
    secret: &k256::Scalar,
) -> Result<[u8; 64], ChainError> {
    let secp_secret = SecretKey::from_slice(&scalar_to_bytes(secret))?;
    let keypair = Keypair::from_secret_key(&secp(), &secp_secret);
    let sig = secp().sign_schnorr_no_aux_rand(&Message::from_digest_slice(message)?, &keypair);
    let mut out = [0u8; 64];
    out.copy_from_slice(sig.as_ref());
    Ok(out)
}

pub fn attach_key_spend_witness(tx: &mut Transaction, input_index: usize, signature: &[u8; 64]) {
    let mut witness = Witness::new();
    witness.push(signature.as_slice());
    tx.input[input_index].witness = witness;
}

pub fn sign_p2wpkh_input(
    tx: &mut Transaction,
    input_index: usize,
    prevout: &TxOut,
    private_key: &PrivateKey,
) -> Result<(), ChainError> {
    let mut cache = SighashCache::new(&*tx);
    let sighash = cache
        .p2wpkh_signature_hash(
            input_index,
            &prevout.script_pubkey,
            prevout.value,
            EcdsaSighashType::All,
        )
        .map_err(|_| ChainError::Sighash)?;
    let signature = secp().sign_ecdsa(
        &Message::from_digest_slice(sighash.as_byte_array())?,
        &private_key.inner,
    );
    let bitcoin_signature = ecdsa::Signature::sighash_all(signature);
    tx.input[input_index].witness =
        Witness::p2wpkh(&bitcoin_signature, &private_key.public_key(&secp()).inner);
    Ok(())
}

pub fn attach_cooperative_script_witness(
    tx: &mut Transaction,
    input_index: usize,
    signature: &[u8; 64],
    context: &SpendContext,
) {
    let mut witness = Witness::new();
    witness.push(signature.as_slice());
    witness.push([1u8].as_slice());
    witness.push(context.leaf_script.as_bytes());
    witness.push(context.control_block.serialize().as_slice());
    tx.input[input_index].witness = witness;
}

pub fn attach_claim_script_witness(
    tx: &mut Transaction,
    input_index: usize,
    signature: &[u8; 64],
    context: &SpendContext,
) {
    let mut witness = Witness::new();
    witness.push(signature.as_slice());
    witness.push(context.leaf_script.as_bytes());
    witness.push(context.control_block.serialize().as_slice());
    tx.input[input_index].witness = witness;
}

pub fn attach_refund_script_witness(
    tx: &mut Transaction,
    input_index: usize,
    signature: &[u8; 64],
    context: &SpendContext,
) {
    let mut witness = Witness::new();
    witness.push(signature.as_slice());
    witness.push(&[] as &[u8]);
    witness.push(context.leaf_script.as_bytes());
    witness.push(context.control_block.serialize().as_slice());
    tx.input[input_index].witness = witness;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ag_crypto::{aggregate_public_key, point_from_scalar, sample_scalar};
    use rand_core::OsRng;

    #[test]
    fn protocol_output_builds() {
        let mut rng = OsRng;
        let pktmp = aggregate_public_key(&[
            point_from_scalar(&sample_scalar(&mut rng)),
            point_from_scalar(&sample_scalar(&mut rng)),
        ])
        .unwrap();
        let refund = point_from_scalar(&sample_scalar(&mut rng));
        let built = build_protocol_output(&[3u8; 32], &pktmp, &refund, 144, 50_000).unwrap();
        assert!(built.txout.script_pubkey.is_p2tr());
        assert_eq!(built.lock.tapleaf_hash.len(), 32);
    }

    #[test]
    fn split_protocol_output_builds_distinct_claim_and_refund_paths() {
        let mut rng = OsRng;
        let pktmp = aggregate_public_key(&[
            point_from_scalar(&sample_scalar(&mut rng)),
            point_from_scalar(&sample_scalar(&mut rng)),
        ])
        .unwrap();
        let refund = point_from_scalar(&sample_scalar(&mut rng));
        let built = build_split_protocol_output(&[4u8; 32], &pktmp, &refund, 144, 50_000).unwrap();
        assert!(built.txout.script_pubkey.is_p2tr());
        assert_ne!(
            built.lock.claim_tapleaf_hash,
            built.lock.refund_tapleaf_hash
        );
        let claim =
            split_claim_spend_context(OutPoint::default(), built.txout.clone(), &built.lock)
                .unwrap();
        let refund =
            split_refund_spend_context(OutPoint::default(), built.txout.clone(), &built.lock)
                .unwrap();
        assert_ne!(claim.leaf_script, refund.leaf_script);
    }

    #[test]
    fn script_spend_message_has_length_32() {
        let mut rng = OsRng;
        let pktmp = aggregate_public_key(&[
            point_from_scalar(&sample_scalar(&mut rng)),
            point_from_scalar(&sample_scalar(&mut rng)),
        ])
        .unwrap();
        let refund = point_from_scalar(&sample_scalar(&mut rng));
        let built = build_protocol_output(&[5u8; 32], &pktmp, &refund, 50, 100_000).unwrap();
        let context = spend_context(OutPoint::default(), built.txout.clone(), &built.lock).unwrap();
        let recipient = point_from_scalar(&sample_scalar(&mut rng));
        let tx = build_claim_transaction(&context, &recipient, 500).unwrap();
        let msg = taproot_script_spend_message(&tx, 0, &context).unwrap();
        assert_eq!(msg.len(), 32);
    }

    #[test]
    fn spend_builders_reject_fees_that_consume_output() {
        let mut rng = OsRng;
        let pktmp = aggregate_public_key(&[
            point_from_scalar(&sample_scalar(&mut rng)),
            point_from_scalar(&sample_scalar(&mut rng)),
        ])
        .unwrap();
        let refund = point_from_scalar(&sample_scalar(&mut rng));
        let built = build_protocol_output(&[8u8; 32], &pktmp, &refund, 50, 100_000).unwrap();
        let context = spend_context(OutPoint::default(), built.txout.clone(), &built.lock).unwrap();
        let recipient = point_from_scalar(&sample_scalar(&mut rng));

        assert!(matches!(
            build_claim_transaction(&context, &recipient, 100_000),
            Err(ChainError::FeeExceedsValue)
        ));
        assert!(matches!(
            build_refund_transaction(&context, &recipient, 100_000, 50),
            Err(ChainError::FeeExceedsValue)
        ));
    }

    #[test]
    fn spend_builders_reject_dust_outputs() {
        let mut rng = OsRng;
        let pktmp = aggregate_public_key(&[
            point_from_scalar(&sample_scalar(&mut rng)),
            point_from_scalar(&sample_scalar(&mut rng)),
        ])
        .unwrap();
        let refund = point_from_scalar(&sample_scalar(&mut rng));
        let built = build_protocol_output(&[9u8; 32], &pktmp, &refund, 50, 1_000).unwrap();
        let context = spend_context(OutPoint::default(), built.txout.clone(), &built.lock).unwrap();
        let recipient = point_from_scalar(&sample_scalar(&mut rng));
        let dust_fee = 1_000
            - p2tr_script_pubkey(&recipient)
                .unwrap()
                .minimal_non_dust()
                .to_sat()
            + 1;

        assert!(matches!(
            build_claim_transaction(&context, &recipient, dust_fee),
            Err(ChainError::DustOutput)
        ));
        assert!(matches!(
            build_refund_transaction(&context, &recipient, dust_fee, 50),
            Err(ChainError::DustOutput)
        ));
    }
}
