//! The chains the core supports: where each chain's registry is read and which files it is
//! served. The table of chains is generated from `networks.ts` in `@zkpassport/registry`, so
//! the prover and the verifier see the same roots and files.

use crate::networks_gen::NETWORKS;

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
    use crate::aztec_registry::{AZTEC_CHAIN_ID, AZTEC_TESTNET_CHAIN_ID};

    #[test]
    fn every_mainnet_is_served_the_mainnet_files() {
        for chain_id in [1, 8453, 4663, AZTEC_CHAIN_ID] {
            let network = Network::of_chain(chain_id).unwrap();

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
        for chain_id in [AZTEC_CHAIN_ID, AZTEC_TESTNET_CHAIN_ID] {
            let network = Network::of_chain(chain_id).unwrap();

            assert!(matches!(network.registry_kind, RegistryKind::Aztec));
        }
    }

    #[test]
    fn a_chain_without_a_registry_is_unsupported() {
        assert!(Network::of_chain(84532).is_err());
    }
}
