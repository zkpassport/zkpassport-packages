//! The chains the core supports: where each chain's registry is read and which files it is
//! served. The table of chains is generated from `networks.ts` in `@zkpassport/registry`, so
//! the prover and the verifier see the same roots and files.

use crate::networks_gen::{CHAIN_IDS, NETWORKS, STARKNET_CHAIN_IDS};

/// The ID a proof bound to `chain` holds, `chain` being the chain's name as the SDK sends it
/// (e.g. "ethereum_sepolia"). `getIdFromChain` in `@zkpassport/utils`.
pub fn chain_id(chain: &str) -> Result<u64, String> {
    CHAIN_IDS
        .iter()
        .find(|(name, _)| *name == chain)
        .map(|(_, id)| *id)
        .ok_or_else(|| format!("Unsupported chain: {chain}"))
}

/// The bytes a proof bound to `chain` holds its ID as: big-endian without leading zeros, as
/// `formatBoundData` in `@zkpassport/utils` writes them. Unlike `chain_id`, takes the Starknet
/// networks, whose IDs do not all fit a u64.
pub fn chain_id_bytes(chain: &str) -> Result<Vec<u8>, String> {
    let id = match STARKNET_CHAIN_IDS.iter().find(|(name, _)| *name == chain) {
        Some((_, id)) => *id,
        None => chain_id(chain)?.into(),
    };
    Ok(id.to_be_bytes().into_iter().skip_while(|&byte| byte == 0).collect())
}

/// `getChainFromId` in `@zkpassport/utils`.
pub fn chain_name(chain_id: u64) -> Result<&'static str, String> {
    CHAIN_IDS
        .iter()
        .find(|(_, id)| *id == chain_id)
        .map(|(name, _)| *name)
        .ok_or_else(|| format!("Unsupported chain ID: {chain_id}"))
}

/// A chain with a registry of certificate, circuit and sanctions roots.
pub struct Network {
    pub chain_id: u64,
    pub registry_kind: RegistryKind,
    /// The JSON-RPC URL of an EVM node, or of an Aztec node.
    pub rpc_url: &'static str,
    /// The address of the contract holding the roots.
    pub root_registry: &'static str,
    /// The folder of the packaged certificates of each certificate root.
    pub certificates_url: &'static str,
    /// The folder of the circuit manifests and packaged circuits.
    pub circuits_url: &'static str,
    /// The folder of the serialised sanctions tree of each sanctions root.
    pub sanctions_url: &'static str,
}

impl Network {
    /// The network of a chain, or an error for a chain the core does not support.
    pub fn of_chain(chain_id: u64) -> Result<&'static Network, String> {
        NETWORKS
            .iter()
            .find(|network| network.chain_id == chain_id)
            .ok_or_else(|| format!("unsupported chain {chain_id}"))
    }
}

/// The contract holding a chain's roots.
pub enum RegistryKind {
    /// The Root Registry contract on an EVM chain.
    Evm,
    /// The ZKPassportRegistry contract on an Aztec network.
    Aztec,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mainnet_is_served_the_mainnet_files() {
        for id in [1, 8453, 4663, chain_id("aztec").unwrap()] {
            let network = Network::of_chain(id).unwrap();

            assert!(network.certificates_url.ends_with("/mainnet"));
            assert!(network.circuits_url.ends_with("/mainnet"));
            assert!(network.sanctions_url.ends_with("/mainnet"));
        }
    }

    #[test]
    fn only_the_local_chain_is_served_from_localhost() {
        for network in &NETWORKS {
            let is_local = network.chain_id == 31337;

            assert_eq!(network.rpc_url.starts_with("http://localhost"), is_local);
            assert_eq!(network.circuits_url.starts_with("http://localhost"), is_local);
        }
    }

    #[test]
    fn an_aztec_network_has_an_aztec_registry() {
        for id in [chain_id("aztec").unwrap(), chain_id("aztec_testnet").unwrap()] {
            let network = Network::of_chain(id).unwrap();

            assert!(matches!(network.registry_kind, RegistryKind::Aztec));
        }
    }

    #[test]
    fn every_network_is_a_chain_a_proof_can_be_bound_to() {
        for network in &NETWORKS {
            assert!(CHAIN_IDS.iter().any(|(_, id)| *id == network.chain_id));
        }
    }

    #[test]
    fn a_starknet_networks_id_is_its_name_in_ascii() {
        assert_eq!(chain_id_bytes("starknet").unwrap(), b"SN_MAIN");
        assert_eq!(chain_id_bytes("starknet_sepolia").unwrap(), b"SN_SEPOLIA");
    }

    #[test]
    fn a_chain_without_a_registry_is_unsupported() {
        assert!(Network::of_chain(84532).is_err());
    }
}
