//! `sentinel deps` — multi-contract dependency graph discovery.
//!
//! Traverses `ContractInstance` storage references breadth-first from a root
//! contract (see `sentinel_core::usecases::deps`) and renders the graph as
//! text, JSON, Mermaid, or Graphviz DOT, with optional per-node TTL risk.

use std::collections::{HashMap, HashSet};

use sentinel_core::usecases::{validate_deps_depth, DependencyGraph, DepsRequest, DepsUseCase};
use sentinel_core::{parse_contract_id, SentinelError, SorobanRpcClient};

use crate::args::DepsArgs;
use crate::commands::{
    resolve_rpc_url, resolve_threshold_config, EXIT_INVALID_ARGS, EXIT_OK, EXIT_RPC_FAILURE,
};

pub async fn run_deps(args: DepsArgs) -> i32 {
    // Reject out-of-range depths before resolving anything or touching RPC.
    if let Err(error) = validate_deps_depth(args.depth) {
        eprintln!("Error: {error}");
        return EXIT_INVALID_ARGS;
    }
    if let Err(error) = parse_contract_id(&args.contract_id) {
        eprintln!("Error: {error}");
        return EXIT_INVALID_ARGS;
    }
    let rpc_url = match resolve_rpc_url(&args.network, args.rpc_url.as_deref()) {
        Ok(url) => url,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };
    let threshold_config =
        match resolve_threshold_config(args.warning_threshold, args.critical_threshold) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        };

    let request = DepsRequest::new(args.contract_id.clone())
        .with_depth(args.depth)
        .with_ttl_risk(!args.no_ttl_risk)
        .with_threshold_config(threshold_config);
    let graph = match DepsUseCase::new(SorobanRpcClient::new(rpc_url))
        .execute(request)
        .await
    {
        Ok(graph) => graph,
        Err(
            error @ (SentinelError::InvalidArgument(_)
            | SentinelError::InvalidContractAddress(_)
            | SentinelError::InvalidThresholdConfig(_)
            | SentinelError::InvalidRpcUrl(_)),
        ) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
        Err(error) => {
            eprintln!("Error: dependency discovery RPC failed: {error}");
            return EXIT_RPC_FAILURE;
        }
    };

    match args.format.as_str() {
        "json" => println!("{}", render_json(&graph)),
        "mermaid" => print!("{}", render_mermaid(&graph)),
        "dot" => print!("{}", render_dot(&graph)),
        _ => print!("{}", render_text(&graph)),
    }
    EXIT_OK
}

/// Short per-node annotation for the text renderer.
fn node_annotation(node: &sentinel_core::usecases::DependencyNode) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !node.found {
        parts.push("not found".to_string());
    }
    if let Some(risk) = node.ttl_risk {
        parts.push(format!("ttl_risk={risk}"));
    }
    if let Some(remaining) = node.remaining_ledgers {
        parts.push(format!("remaining_ledgers={remaining}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", parts.join(" "))
    }
}

fn render_json(graph: &DependencyGraph) -> String {
    serde_json::to_string_pretty(graph).unwrap_or_else(|_| "{}".to_string())
}

/// Indented tree from the root. Each node is expanded once; repeat visits
/// (shared dependencies and cycles) are shown as leaf lines so the tree
/// always terminates.
fn render_text(graph: &DependencyGraph) -> String {
    let mut out = format!(
        "Dependency graph for {} (depth {}, {} node(s), {} edge(s){})\n",
        graph.root,
        graph.max_depth,
        graph.nodes.len(),
        graph.edges.len(),
        if graph.has_cycle {
            ", cycle detected"
        } else {
            ""
        }
    );
    let by_id: HashMap<&str, &sentinel_core::usecases::DependencyNode> = graph
        .nodes
        .iter()
        .map(|node| (node.contract_id.as_str(), node))
        .collect();
    let mut shown: HashSet<&str> = HashSet::new();
    render_text_node(graph, &by_id, &graph.root, 0, &mut shown, &mut out);
    for warning in &graph.warnings {
        out.push_str(&format!("Warning: {warning}\n"));
    }
    out
}

fn render_text_node<'a>(
    graph: &'a DependencyGraph,
    by_id: &HashMap<&str, &'a sentinel_core::usecases::DependencyNode>,
    contract_id: &'a str,
    indent: usize,
    shown: &mut HashSet<&'a str>,
    out: &mut String,
) {
    let node = by_id[contract_id];
    out.push_str(&format!(
        "{}{}{}\n",
        "  ".repeat(indent),
        contract_id,
        node_annotation(node)
    ));
    if !shown.insert(contract_id) {
        return;
    }
    for edge in graph.edges.iter().filter(|e| e.from == contract_id) {
        if edge.cycle {
            out.push_str(&format!(
                "{}-> {} (cycle)\n",
                "  ".repeat(indent + 1),
                edge.to
            ));
        } else if shown.contains(edge.to.as_str()) {
            out.push_str(&format!(
                "{}-> {} (already shown)\n",
                "  ".repeat(indent + 1),
                edge.to
            ));
        } else {
            render_text_node(graph, by_id, &edge.to, indent + 1, shown, out);
        }
    }
}

/// Mermaid flowchart. Cycle edges are dashed and labelled.
fn render_mermaid(graph: &DependencyGraph) -> String {
    let mut out = String::from("graph TD\n");
    let ids: HashMap<&str, String> = graph
        .nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (node.contract_id.as_str(), format!("n{i}")))
        .collect();
    for node in &graph.nodes {
        let label = match node.ttl_risk {
            Some(risk) => format!("{}<br/>{risk}", node.contract_id),
            None if !node.found => format!("{}<br/>not found", node.contract_id),
            None => node.contract_id.clone(),
        };
        out.push_str(&format!(
            "    {}[\"{}\"]\n",
            ids[node.contract_id.as_str()],
            label
        ));
    }
    for edge in &graph.edges {
        if edge.cycle {
            out.push_str(&format!(
                "    {} -.->|cycle| {}\n",
                ids[edge.from.as_str()],
                ids[edge.to.as_str()]
            ));
        } else {
            out.push_str(&format!(
                "    {} --> {}\n",
                ids[edge.from.as_str()],
                ids[edge.to.as_str()]
            ));
        }
    }
    for warning in &graph.warnings {
        out.push_str(&format!("    %% Warning: {warning}\n"));
    }
    out
}

/// Graphviz DOT digraph. Cycle edges are dashed and labelled.
fn render_dot(graph: &DependencyGraph) -> String {
    let mut out = String::from("digraph deps {\n    rankdir=LR;\n");
    for node in &graph.nodes {
        let label = match node.ttl_risk {
            Some(risk) => format!("{}\\n{risk}", node.contract_id),
            None if !node.found => format!("{}\\nnot found", node.contract_id),
            None => node.contract_id.clone(),
        };
        out.push_str(&format!(
            "    \"{}\" [label=\"{}\"];\n",
            node.contract_id, label
        ));
    }
    for edge in &graph.edges {
        if edge.cycle {
            out.push_str(&format!(
                "    \"{}\" -> \"{}\" [style=dashed, label=\"cycle\"];\n",
                edge.from, edge.to
            ));
        } else {
            out.push_str(&format!("    \"{}\" -> \"{}\";\n", edge.from, edge.to));
        }
    }
    for warning in &graph.warnings {
        out.push_str(&format!("    // Warning: {warning}\n"));
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::usecases::{DependencyEdge, DependencyNode};
    use sentinel_core::RiskLevel;

    fn node(id: &str, depth: u32) -> DependencyNode {
        DependencyNode {
            contract_id: id.to_string(),
            depth,
            found: true,
            expanded: true,
            live_until_ledger_seq: Some(1_000_000),
            remaining_ledgers: Some(999_000),
            ttl_risk: Some(RiskLevel::Ok),
            dependencies: Vec::new(),
        }
    }

    fn cyclic_graph() -> DependencyGraph {
        DependencyGraph {
            root: "CA".to_string(),
            max_depth: 2,
            latest_ledger: Some(1_000),
            has_cycle: true,
            nodes: vec![node("CA", 0), node("CB", 1)],
            edges: vec![
                DependencyEdge {
                    from: "CA".to_string(),
                    to: "CB".to_string(),
                    cycle: false,
                },
                DependencyEdge {
                    from: "CB".to_string(),
                    to: "CA".to_string(),
                    cycle: true,
                },
            ],
            warnings: Vec::new(),
        }
    }

    #[test]
    fn text_tree_marks_cycle_and_terminates() {
        let text = render_text(&cyclic_graph());
        assert!(text.contains("cycle detected"));
        assert!(text.contains("CA [ttl_risk=OK"));
        assert!(text.contains("-> CA (cycle)"));
    }

    #[test]
    fn mermaid_and_dot_mark_cycle_edges() {
        let mermaid = render_mermaid(&cyclic_graph());
        assert!(mermaid.starts_with("graph TD\n"));
        assert!(mermaid.contains("n0 --> n1"));
        assert!(mermaid.contains("n1 -.->|cycle| n0"));

        let dot = render_dot(&cyclic_graph());
        assert!(dot.starts_with("digraph deps {"));
        assert!(dot.contains("\"CA\" -> \"CB\";"));
        assert!(dot.contains("\"CB\" -> \"CA\" [style=dashed, label=\"cycle\"];"));
    }

    #[test]
    fn json_round_trips_graph_fields() {
        let value: serde_json::Value = serde_json::from_str(&render_json(&cyclic_graph())).unwrap();
        assert_eq!(value["root"], "CA");
        assert_eq!(value["has_cycle"], true);
        assert_eq!(value["nodes"][0]["ttl_risk"], "OK");
        assert_eq!(value["edges"][1]["cycle"], true);
    }
}
