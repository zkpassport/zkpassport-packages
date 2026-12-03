//! The chains the core supports: where each chain's registry is read and which files it is
//! served. Port of `networks.ts` in `@zkpassport/registry`, so the prover and the verifier see
//! the same roots and files.

use crate::aztec_registry::{AZTEC_CHAIN_ID, AZTEC_TESTNET_CHAIN_ID};

/// A chain with a registry of certificate, circuit and sanctions roots.
pub struct Network {
    pub chain_id: u64,
    pub network_type: NetworkType,
    pub registry_kind: RegistryKind,
    /// The JSON-RPC URL of an EVM node, or of an Aztec node.
    pub rpc_url: &'static str,
    /// The address of the contract holding the roots.
    pub root_registry: &'static str,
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

/// What a network is used for, which picks the CDN folder its files are served from.
pub enum NetworkType {
    Mainnet,
    Testnet,
    Dev,
}

impl NetworkType {
    /// The folder of the packaged certificates of each certificate root.
    pub fn certificates_url(&self) -> &'static str {
        match self {
            Self::Mainnet => "https://certificates.zkpassport.id/mainnet",
            Self::Testnet => "https://certificates.zkpassport.id/testnet",
            Self::Dev => "http://localhost:8000/root",
        }
    }

    /// The folder of the serialised sanctions tree of each sanctions root.
    pub fn sanctions_url(&self) -> &'static str {
        match self {
            Self::Mainnet => "https://sanctions.zkpassport.id/mainnet",
            Self::Testnet => "https://sanctions.zkpassport.id/testnet",
            Self::Dev => "http://localhost:8000/sanctions",
        }
    }

    /// The folder of the circuit manifests and packaged circuits.
    pub fn circuits_url(&self) -> &'static str {
        match self {
            Self::Mainnet => "https://circuits2.zkpassport.id/mainnet",
            Self::Testnet => "https://circuits2.zkpassport.id/testnet",
            Self::Dev => "http://localhost:8000",
        }
    }
}

/// The address of the Root Registry on every public EVM chain.
const ROOT_REGISTRY: &str = "0x1D0000020038d6E40E1d98e09fA1bb3A7DAA8B70";

const NETWORKS: [Network; 7] = [
    Network {
        chain_id: 1,
        network_type: NetworkType::Mainnet,
        registry_kind: RegistryKind::Evm,
        rpc_url: "https://eth-mainnet.g.alchemy.com/v2/in6UjcATST36yyKuk83yb1yukKs65u8G",
        root_registry: ROOT_REGISTRY,
    },
    Network {
        chain_id: 8453,
        network_type: NetworkType::Mainnet,
        registry_kind: RegistryKind::Evm,
        rpc_url: "https://base-mainnet.g.alchemy.com/v2/in6UjcATST36yyKuk83yb1yukKs65u8G",
        root_registry: ROOT_REGISTRY,
    },
    Network {
        chain_id: 4663,
        network_type: NetworkType::Mainnet,
        registry_kind: RegistryKind::Evm,
        rpc_url: "https://rpc.mainnet.chain.robinhood.com",
        root_registry: ROOT_REGISTRY,
    },
    Network {
        chain_id: AZTEC_CHAIN_ID,
        network_type: NetworkType::Mainnet,
        registry_kind: RegistryKind::Aztec,
        rpc_url: "https://aztec-mainnet.drpc.org",
        root_registry: "0x1478d06759c62f151751aa08e2ce8950dd49e9891c40b9a93774a4686000e8fc",
    },
    Network {
        chain_id: 11155111,
        network_type: NetworkType::Testnet,
        registry_kind: RegistryKind::Evm,
        rpc_url: "https://eth-sepolia.g.alchemy.com/v2/in6UjcATST36yyKuk83yb1yukKs65u8G",
        root_registry: ROOT_REGISTRY,
    },
    Network {
        chain_id: AZTEC_TESTNET_CHAIN_ID,
        network_type: NetworkType::Testnet,
        registry_kind: RegistryKind::Aztec,
        rpc_url: "https://aztec-testnet.drpc.org",
        root_registry: "0x019de2b2c83e178733dce20707949a17ec3465caba6ccd24b3d861f151bf0f30",
    },
    Network {
        chain_id: 31337,
        network_type: NetworkType::Dev,
        registry_kind: RegistryKind::Evm,
        rpc_url: "http://localhost:8545",
        root_registry: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mainnet_is_served_the_mainnet_files() {
        for chain_id in [1, 8453, 4663, AZTEC_CHAIN_ID] {
            let network = Network::of_chain(chain_id).unwrap();

            assert!(network.network_type.certificates_url().ends_with("/mainnet"));
            assert!(network.network_type.circuits_url().ends_with("/mainnet"));
        }
    }

    #[test]
    fn only_the_local_chain_is_served_from_localhost() {
        for network in &NETWORKS {
            let is_local = network.chain_id == 31337;

            assert_eq!(network.rpc_url.starts_with("http://localhost"), is_local);
            assert_eq!(network.network_type.circuits_url().starts_with("http://localhost"), is_local);
        }
    }

    #[test]
    fn a_chain_without_a_registry_is_unsupported() {
        assert!(Network::of_chain(84532).is_err());
    }
}
