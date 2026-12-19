//! Bounded multi-contract dependency-graph discovery (`sentinel deps`).
//!
//! Soroban protocols keep references to dependent contracts (tokens, oracles,
//! factories) inside `ContractInstance` storage. This use case walks those
//! references breadth-first from a root contract, deduplicating nodes and
//! marking edges that close a cycle, so operators can see the whole
//! dependency tree — and which nodes are at TTL risk — in one pass.
//!
//! There is no `domain::contract_refs` module yet (issue #243), so contract
//! references are extracted here with a depth-bounded `ScVal` walker over the
//! instance storage map's keys and values.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use stellar_xdr::curr::{LedgerEntry, LedgerEntryData, ReadXdr, ScAddress, ScVal};

use crate::adapters::{derive_contract_instance_key, parse_contract_id, safe_xdr_limits};
use crate::domain::{calculate_remaining_ledgers, evaluate_risk, RiskLevel, ThresholdConfig};
use crate::error::{SentinelError, SentinelResult};
use crate::ports::reader::LedgerReader;

/// Default traversal depth (hops from the root contract).
pub const DEFAULT_DEPS_DEPTH: u32 = 2;
/// Maximum traversal depth accepted by `sentinel deps`.
pub const MAX_DEPS_DEPTH: u32 = 5;
/// Maximum nesting depth walked inside a single storage `ScVal`.
const MAX_SCVAL_WALK_DEPTH: usize = 32;

/// Validates a requested traversal depth without touching the network.
///
/// Depths of `0` or above [`MAX_DEPS_DEPTH`] are rejected so callers can map
/// the error to `EXIT_INVALID_ARGS` before making any RPC call.
pub fn validate_deps_depth(depth: u32) -> SentinelResult<()> {
    if depth == 0 || depth > MAX_DEPS_DEPTH {
        return Err(SentinelError::InvalidArgument(format!(
            "depth must be between 1 and {MAX_DEPS_DEPTH}, got {depth}"
        )));
    }
    Ok(())
}

/// Request parameters for dependency-graph discovery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DepsRequest {
    /// Root contract address encoded as a Stellar Strkey (`C...`).
    pub contract_id: String,
    /// Maximum hops to traverse from the root (1..=[`MAX_DEPS_DEPTH`]).
    pub depth: u32,
    /// Whether to classify each node's instance-entry TTL risk. Requires one
    /// extra `getLatestLedger` call; when disabled (or that call fails) nodes
    /// carry no risk status.
    pub include_ttl_risk: bool,
    /// Thresholds used to classify TTL risk when `include_ttl_risk` is set.
    pub threshold_config: ThresholdConfig,
}

impl DepsRequest {
    /// Creates a request with the default depth and TTL risk enabled.
    pub fn new(contract_id: impl Into<String>) -> Self {
        Self {
            contract_id: contract_id.into(),
            depth: DEFAULT_DEPS_DEPTH,
            include_ttl_risk: true,
            threshold_config: ThresholdConfig::default(),
        }
    }

    /// Sets the traversal depth.
    pub fn with_depth(mut self, depth: u32) -> Self {
        self.depth = depth;
        self
    }

    /// Enables or disables per-node TTL risk classification.
    pub fn with_ttl_risk(mut self, include_ttl_risk: bool) -> Self {
        self.include_ttl_risk = include_ttl_risk;
        self
    }

    /// Sets the thresholds used for TTL risk classification.
    pub fn with_threshold_config(mut self, threshold_config: ThresholdConfig) -> Self {
        self.threshold_config = threshold_config;
        self
    }
}

/// One contract discovered during traversal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DependencyNode {
    /// Contract address as a Stellar Strkey (`C...`).
    pub contract_id: String,
    /// Hops from the root contract (the root itself is depth 0).
    pub depth: u32,
    /// Whether the contract's instance entry was found on the ledger.
    pub found: bool,
    /// Whether this node's own references were traversed. Nodes sitting at
    /// the depth limit are fetched (for TTL status) but not expanded, so
    /// their `dependencies` list is empty rather than unknown-but-listed.
    pub expanded: bool,
    /// Live-until ledger of the instance entry, when found.
    pub live_until_ledger_seq: Option<u32>,
    /// Ledgers remaining until the instance entry expires, when both the
    /// entry and the latest ledger are known.
    pub remaining_ledgers: Option<i64>,
    /// TTL risk classification, when requested and classifiable. A missing
    /// instance entry classifies as [`RiskLevel::Archived`].
    pub ttl_risk: Option<RiskLevel>,
    /// Direct contract references found in this node's instance storage,
    /// sorted and deduplicated. Empty when not `expanded`.
    pub dependencies: Vec<String>,
}

/// A directed reference from one contract to a dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    /// Referencing contract Strkey.
    pub from: String,
    /// Referenced contract Strkey.
    pub to: String,
    /// Whether this edge closes a cycle (the target can already reach the
    /// source through previously discovered edges, or references itself).
    pub cycle: bool,
}

/// The discovered dependency graph, nodes in breadth-first discovery order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DependencyGraph {
    /// Root contract Strkey the traversal started from.
    pub root: String,
    /// Depth limit the traversal ran with.
    pub max_depth: u32,
    /// Latest ledger sequence used for TTL risk, when known.
    pub latest_ledger: Option<u32>,
    /// Whether any edge closes a cycle.
    pub has_cycle: bool,
    /// Discovered contracts, deduplicated, in BFS order.
    pub nodes: Vec<DependencyNode>,
    /// Discovered references, in BFS order.
    pub edges: Vec<DependencyEdge>,
    /// Non-fatal problems (e.g. one node's entry failed to decode, or the
    /// latest-ledger lookup failed so TTL risk is unavailable).
    pub warnings: Vec<String>,
}

/// Extracts contract references from a `ContractInstance` ledger entry.
///
/// Accepts base64 XDR of either a full `LedgerEntry` or bare
/// `LedgerEntryData`, matching the other instance-entry extractors. Walks
/// storage map keys and values recursively (bounded by
/// `MAX_SCVAL_WALK_DEPTH`) collecting `ScVal::Address(ScAddress::Contract(_))`
/// values; account addresses are ignored. Results are sorted and
/// deduplicated. Entries that are not contract instances yield an empty vec.
pub fn extract_contract_refs(entry_xdr_base64: &str) -> SentinelResult<Vec<String>> {
    let entry_data = if let Ok(entry) =
        LedgerEntry::from_xdr_base64(entry_xdr_base64, safe_xdr_limits())
    {
        entry.data
    } else {
        LedgerEntryData::from_xdr_base64(entry_xdr_base64, safe_xdr_limits()).map_err(|e| {
            SentinelError::InvalidXdrKey(format!("Failed to decode base64 instance entry XDR: {e}"))
        })?
    };

    let mut refs: BTreeSet<[u8; 32]> = BTreeSet::new();
    if let LedgerEntryData::ContractData(contract_data) = entry_data {
        if let ScVal::ContractInstance(instance) = contract_data.val {
            if let Some(storage) = instance.storage {
                for entry in storage.0.iter() {
                    collect_contract_refs(&entry.key, 0, &mut refs);
                    collect_contract_refs(&entry.val, 0, &mut refs);
                }
            }
        }
    }
    Ok(refs
        .into_iter()
        .map(|hash| stellar_strkey::Contract(hash).to_string())
        .collect())
}

/// Depth-bounded recursive `ScVal` walker collecting contract addresses.
fn collect_contract_refs(val: &ScVal, depth: usize, refs: &mut BTreeSet<[u8; 32]>) {
    if depth > MAX_SCVAL_WALK_DEPTH {
        return;
    }
    match val {
        ScVal::Address(ScAddress::Contract(hash)) => {
            refs.insert(hash.0);
        }
        ScVal::Vec(Some(vec)) => {
            for item in vec.0.iter() {
                collect_contract_refs(item, depth + 1, refs);
            }
        }
        ScVal::Map(Some(map)) => {
            for entry in map.0.iter() {
                collect_contract_refs(&entry.key, depth + 1, refs);
                collect_contract_refs(&entry.val, depth + 1, refs);
            }
        }
        ScVal::ContractInstance(instance) => {
            if let Some(storage) = &instance.storage {
                for entry in storage.0.iter() {
                    collect_contract_refs(&entry.key, depth + 1, refs);
                    collect_contract_refs(&entry.val, depth + 1, refs);
                }
            }
        }
        _ => {}
    }
}

/// Whether `target` is reachable from `start` through `edges` (including
/// `start == target`, i.e. a self-reference).
fn reaches(edges: &[DependencyEdge], start: &str, target: &str) -> bool {
    if start == target {
        return true;
    }
    let mut seen: HashSet<&str> = HashSet::from([start]);
    let mut stack: Vec<&str> = vec![start];
    while let Some(current) = stack.pop() {
        for edge in edges.iter().filter(|e| e.from == current) {
            if edge.to == target {
                return true;
            }
            if seen.insert(edge.to.as_str()) {
                stack.push(edge.to.as_str());
            }
        }
    }
    false
}

/// Use case orchestrating bounded BFS dependency discovery over a
/// [`LedgerReader`].
pub struct DepsUseCase<R> {
    reader: R,
}

impl<R: LedgerReader> DepsUseCase<R> {
    /// Creates the use case over the given ledger reader.
    pub fn new(reader: R) -> Self {
        Self { reader }
    }

    /// Returns a reference to the underlying reader.
    pub fn reader(&self) -> &R {
        &self.reader
    }

    /// Traverses contract references breadth-first from the request root.
    ///
    /// Instance entries are fetched one BFS level per `getLedgerEntries`
    /// batch. Each contract is fetched and expanded at most once, so cycles
    /// (including self-references) terminate; the edge closing a cycle is
    /// still reported, marked `cycle: true`. Nodes at the depth limit are
    /// fetched for TTL status but not expanded.
    ///
    /// Depth and root-address validation happen before any reader call.
    pub async fn execute(&self, request: DepsRequest) -> SentinelResult<DependencyGraph> {
        validate_deps_depth(request.depth)?;
        let root_bytes = parse_contract_id(&request.contract_id)?;
        if request.include_ttl_risk {
            request.threshold_config.validate()?;
        }

        let mut warnings: Vec<String> = Vec::new();
        let latest_ledger = if request.include_ttl_risk {
            match self.reader.get_latest_ledger().await {
                Ok(info) => Some(info.sequence),
                Err(error) => {
                    warnings.push(format!(
                        "TTL risk unavailable: latest ledger lookup failed: {error}"
                    ));
                    None
                }
            }
        } else {
            None
        };

        let mut nodes: Vec<DependencyNode> = Vec::new();
        let mut edges: Vec<DependencyEdge> = Vec::new();
        let mut visited: HashMap<String, usize> = HashMap::new();
        let mut queue: VecDeque<(String, [u8; 32], u32)> = VecDeque::new();

        visited.insert(request.contract_id.clone(), 0);
        nodes.push(DependencyNode {
            contract_id: request.contract_id.clone(),
            depth: 0,
            found: false,
            expanded: false,
            live_until_ledger_seq: None,
            remaining_ledgers: None,
            ttl_risk: None,
            dependencies: Vec::new(),
        });
        queue.push_back((request.contract_id.clone(), root_bytes, 0));

        while let Some(&(_, _, level)) = queue.front() {
            // Drain one BFS level so its instance entries are one batch call.
            let mut batch: Vec<(String, [u8; 32], u32)> = Vec::new();
            while let Some(front) = queue.front() {
                if front.2 != level {
                    break;
                }
                batch.push(queue.pop_front().expect("front checked above"));
            }

            let mut keys: Vec<String> = Vec::with_capacity(batch.len());
            for (_, bytes, _) in &batch {
                keys.push(derive_contract_instance_key(bytes)?);
            }
            let entries = self.reader.get_ledger_entries(&keys).await?;
            let by_key: HashMap<&str, &crate::ports::reader::RawLedgerEntry> = entries
                .iter()
                .map(|entry| (entry.key_xdr_base64.as_str(), entry))
                .collect();

            for ((contract_id, _, depth), key) in batch.iter().zip(keys.iter()) {
                let idx = visited[contract_id.as_str()];
                let entry = by_key.get(key.as_str()).copied();
                {
                    let node = &mut nodes[idx];
                    node.found = entry.is_some();
                    node.live_until_ledger_seq = entry.map(|e| e.live_until_ledger_seq);
                    node.remaining_ledgers = match (entry, latest_ledger) {
                        (Some(e), Some(latest)) => {
                            Some(calculate_remaining_ledgers(e.live_until_ledger_seq, latest))
                        }
                        _ => None,
                    };
                    node.ttl_risk = if !request.include_ttl_risk {
                        None
                    } else if entry.is_none() {
                        Some(RiskLevel::Archived)
                    } else {
                        node.remaining_ledgers
                            .map(|remaining| evaluate_risk(remaining, &request.threshold_config))
                    };
                }

                if *depth >= request.depth {
                    continue;
                }
                nodes[idx].expanded = true;
                let Some(entry) = entry else {
                    continue;
                };
                let refs = match extract_contract_refs(&entry.entry_xdr_base64) {
                    Ok(refs) => refs,
                    Err(error) => {
                        warnings.push(format!(
                            "could not extract dependencies of {contract_id}: {error}"
                        ));
                        Vec::new()
                    }
                };
                nodes[idx].dependencies = refs.clone();
                for dep in refs {
                    let cycle = reaches(&edges, &dep, contract_id);
                    edges.push(DependencyEdge {
                        from: contract_id.clone(),
                        to: dep.clone(),
                        cycle,
                    });
                    if !visited.contains_key(&dep) {
                        // Extracted refs are Strkeys we encoded ourselves, so
                        // this parse cannot fail in practice; skip defensively.
                        let Ok(dep_bytes) = parse_contract_id(&dep) else {
                            continue;
                        };
                        visited.insert(dep.clone(), nodes.len());
                        nodes.push(DependencyNode {
                            contract_id: dep.clone(),
                            depth: depth + 1,
                            found: false,
                            expanded: false,
                            live_until_ledger_seq: None,
                            remaining_ledgers: None,
                            ttl_risk: None,
                            dependencies: Vec::new(),
                        });
                        queue.push_back((dep, dep_bytes, depth + 1));
                    }
                }
            }
        }

        let has_cycle = edges.iter().any(|edge| edge.cycle);
        Ok(DependencyGraph {
            root: request.contract_id,
            max_depth: request.depth,
            latest_ledger,
            has_cycle,
            nodes,
            edges,
            warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::mock::MockLedgerReader;
    use crate::ports::reader::RawLedgerEntry;
    use stellar_xdr::curr::{
        AccountId, ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint,
        Hash, PublicKey, ScContractInstance, ScMap, ScMapEntry, ScSymbol, ScVec, Uint256, WriteXdr,
    };

    fn strkey(byte: u8) -> String {
        stellar_strkey::Contract([byte; 32]).to_string()
    }

    fn sym(s: &str) -> ScVal {
        ScVal::Symbol(ScSymbol(s.try_into().unwrap()))
    }

    fn contract_addr(byte: u8) -> ScVal {
        ScVal::Address(ScAddress::Contract(Hash([byte; 32])))
    }

    /// Instance entry whose storage references `refs` (plus one account
    /// address that must be ignored), with refs nested in a vec/map to
    /// exercise the walker.
    fn instance_entry(byte: u8, refs: &[u8], live_until: u32) -> RawLedgerEntry {
        let nested = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: sym("nested"),
                val: ScVal::Vec(Some(ScVec(
                    refs.iter()
                        .map(|r| contract_addr(*r))
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap(),
                ))),
            }]
            .try_into()
            .unwrap(),
        )));
        let storage = ScMap(
            vec![
                ScMapEntry {
                    key: sym("DEPS"),
                    val: nested,
                },
                ScMapEntry {
                    key: sym("ADMIN"),
                    val: ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256([7u8; 32])),
                    ))),
                },
            ]
            .try_into()
            .unwrap(),
        );
        let xdr = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(Hash([byte; 32])),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::Wasm(Hash([1u8; 32])),
                storage: Some(storage),
            }),
        })
        .to_xdr_base64(stellar_xdr::curr::Limits::none())
        .unwrap();
        RawLedgerEntry::new(
            derive_contract_instance_key(&[byte; 32]).unwrap(),
            xdr,
            live_until,
            100,
        )
    }

    fn reader(entries: Vec<RawLedgerEntry>) -> MockLedgerReader {
        MockLedgerReader::new()
            .with_latest_ledger(1_000, 22)
            .with_entries(entries)
    }

    #[test]
    fn depth_validation_bounds() {
        assert!(validate_deps_depth(0).is_err());
        assert!(validate_deps_depth(1).is_ok());
        assert!(validate_deps_depth(MAX_DEPS_DEPTH).is_ok());
        assert!(validate_deps_depth(MAX_DEPS_DEPTH + 1).is_err());
    }

    #[tokio::test]
    async fn invalid_depth_rejected_before_reader_calls() {
        // The mock errors on every call; a depth error must win, proving
        // validation happens before any RPC.
        let mock = MockLedgerReader::new()
            .with_error(SentinelError::RpcConnectionTimeout("boom".to_string()));
        let err = DepsUseCase::new(mock)
            .execute(DepsRequest::new(strkey(1)).with_depth(0))
            .await
            .unwrap_err();
        assert!(matches!(err, SentinelError::InvalidArgument(_)));
    }

    #[tokio::test]
    async fn multi_hop_traversal_respects_depth_limit() {
        // 1 -> 2 -> 3 -> 4, depth 2: node 3 is fetched but not expanded,
        // node 4 is never discovered.
        let mock = reader(vec![
            instance_entry(1, &[2], 1_000_000),
            instance_entry(2, &[3], 1_000_000),
            instance_entry(3, &[4], 1_000_000),
            instance_entry(4, &[], 1_000_000),
        ]);
        let graph = DepsUseCase::new(mock)
            .execute(DepsRequest::new(strkey(1)).with_depth(2))
            .await
            .unwrap();
        let ids: Vec<&str> = graph.nodes.iter().map(|n| n.contract_id.as_str()).collect();
        assert_eq!(ids, vec![strkey(1), strkey(2), strkey(3)]);
        assert_eq!(graph.edges.len(), 2);
        assert!(!graph.has_cycle);
        let leaf = &graph.nodes[2];
        assert_eq!(leaf.depth, 2);
        assert!(leaf.found);
        assert!(!leaf.expanded);
        assert!(leaf.dependencies.is_empty());
        assert_eq!(leaf.ttl_risk, Some(RiskLevel::Ok));
        assert_eq!(graph.nodes[0].dependencies, vec![strkey(2)]);
    }

    #[tokio::test]
    async fn cycle_terminates_and_is_marked() {
        // 1 -> 2 -> 1 plus a self-reference on 2.
        let mock = reader(vec![
            instance_entry(1, &[2], 1_000_000),
            instance_entry(2, &[1, 2], 1_000_000),
        ]);
        let graph = DepsUseCase::new(mock)
            .execute(DepsRequest::new(strkey(1)).with_depth(5))
            .await
            .unwrap();
        assert_eq!(graph.nodes.len(), 2, "nodes must be deduplicated");
        assert!(graph.has_cycle);
        let back = graph
            .edges
            .iter()
            .find(|e| e.from == strkey(2) && e.to == strkey(1))
            .unwrap();
        assert!(back.cycle);
        let self_edge = graph
            .edges
            .iter()
            .find(|e| e.from == strkey(2) && e.to == strkey(2))
            .unwrap();
        assert!(self_edge.cycle);
        let forward = graph
            .edges
            .iter()
            .find(|e| e.from == strkey(1) && e.to == strkey(2))
            .unwrap();
        assert!(!forward.cycle);
    }

    #[tokio::test]
    async fn diamond_dedupes_without_false_cycle() {
        // 1 -> {2, 3}, 2 -> 4, 3 -> 4: shared dep fetched once, no cycle.
        let mock = reader(vec![
            instance_entry(1, &[2, 3], 1_000_000),
            instance_entry(2, &[4], 1_000_000),
            instance_entry(3, &[4], 1_000_000),
            instance_entry(4, &[], 1_000_000),
        ]);
        let graph = DepsUseCase::new(mock)
            .execute(DepsRequest::new(strkey(1)).with_depth(3))
            .await
            .unwrap();
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.edges.len(), 4);
        assert!(!graph.has_cycle);
    }

    #[tokio::test]
    async fn ttl_risk_and_missing_node_classification() {
        // Root expires soon (critical); its dep 2 has no instance entry.
        let mock = reader(vec![instance_entry(1, &[2], 2_000)]);
        let graph = DepsUseCase::new(mock)
            .execute(DepsRequest::new(strkey(1)))
            .await
            .unwrap();
        assert_eq!(graph.latest_ledger, Some(1_000));
        assert_eq!(graph.nodes[0].remaining_ledgers, Some(1_000));
        assert_eq!(graph.nodes[0].ttl_risk, Some(RiskLevel::Critical));
        let missing = &graph.nodes[1];
        assert!(!missing.found);
        assert_eq!(missing.ttl_risk, Some(RiskLevel::Archived));

        // With TTL risk off, no classification and no latest-ledger lookup.
        let mock = reader(vec![instance_entry(1, &[2], 2_000)]);
        let graph = DepsUseCase::new(mock)
            .execute(DepsRequest::new(strkey(1)).with_ttl_risk(false))
            .await
            .unwrap();
        assert_eq!(graph.latest_ledger, None);
        assert!(graph.nodes.iter().all(|n| n.ttl_risk.is_none()));
    }

    #[test]
    fn extract_refs_ignores_accounts_and_dedupes() {
        let entry = instance_entry(1, &[2, 2, 3], 1_000_000);
        let refs = extract_contract_refs(&entry.entry_xdr_base64).unwrap();
        assert_eq!(refs, vec![strkey(2), strkey(3)]);
        assert!(extract_contract_refs("not-xdr").is_err());
    }
}
