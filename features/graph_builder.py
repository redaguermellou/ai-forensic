"""
Process Hierarchy Directed Acyclic Graph (DAG) & PyTorch Geometric (PyG) Builder.
Transforms process creation parent-child relationships and memory injections into
NetworkX DAGs and formats adjacency matrices and node feature vectors ready for GNN inference.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import networkx as nx
import numpy as np
import pandas as pd

from parsers.evtx_parser import ProcessCreationEvent
from parsers.memory_parser import MemoryArtifactCollection
from features.tabular import extract_tabular_features


class ProcessDAGBuilder:
    """
    Constructs an investigative Directed Acyclic Graph (DAG) representing the process execution tree,
    enriching nodes with topological metrics (depth, fanout, centrality) and preparing PyG tensors.
    """
    def __init__(self):
        self.graph = nx.DiGraph()
        self.node_to_idx: Dict[str, int] = {}
        self.idx_to_node: Dict[int, str] = {}
        self.node_features: List[List[float]] = []
        self.edge_index: List[List[int]] = [[], []]

    def build_graph(
        self,
        events: List[ProcessCreationEvent],
        memory_artifacts: Optional[MemoryArtifactCollection] = None,
    ) -> nx.DiGraph:
        """
        Builds a NetworkX DiGraph from events and volatile memory injections.
        """
        self.graph.clear()
        df_features, backpointers = extract_tabular_features(events, memory_artifacts)

        # 1. Add nodes with attributes
        for idx, bp in enumerate(backpointers):
            node_key = f"PID:{bp['pid']}_{bp['image_name']}"
            features_dict = df_features.iloc[idx].to_dict()

            node_attrs = {
                "pid": bp["pid"],
                "ppid": bp["ppid"],
                "image_name": bp["image_name"],
                "image_path": bp["image"],
                "command_line": bp["command_line"],
                "user": bp["user"],
                "timestamp": bp["timestamp"],
                "event_record_id": bp["event_record_id"],
                "physical_offset": bp["physical_offset"],
                "rwx_detected": bp["rwx_detected"],
                "network_active": bp["network_active"],
                **features_dict,
            }
            self.graph.add_node(node_key, **node_attrs)

        # Map PID to node_key for edge resolution
        pid_map: Dict[int, str] = {}
        for n, data in self.graph.nodes(data=True):
            pid_map[data["pid"]] = n

        # 2. Add Parent -> Child execution edges
        for n, data in list(self.graph.nodes(data=True)):
            ppid = data["ppid"]
            if ppid in pid_map:
                parent_key = pid_map[ppid]
                self.graph.add_edge(parent_key, n, edge_type="process_spawn", weight=1.0)
            else:
                # Root process or external parent
                external_parent = f"PPID:{ppid}_External"
                if not self.graph.has_node(external_parent):
                    self.graph.add_node(
                        external_parent,
                        pid=ppid,
                        ppid=0,
                        image_name=f"External_Parent_{ppid}",
                        image_path="System/Unknown",
                        command_line="External/Pre-existing Process",
                        user="System",
                        timestamp="Pre-capture",
                        event_record_id=0,
                        physical_offset="N/A",
                        rwx_detected=False,
                        network_active=False,
                        cmdline_entropy=0.0,
                        is_typosquat=0.0,
                        is_path_anomalous=0.0,
                        rwx_pages_count=0.0,
                        shannon_entropy=0.0,
                        levenshtein_dist=0.0,
                        delta_t_sec=0.0,
                        cmd_length=0.0,
                        is_lolbin=0.0,
                        abnormal_parent=0.0,
                        special_char_ratio=0.0,
                        is_encoded_flag=0.0,
                        is_rwx_memory=0.0,
                    )
                self.graph.add_edge(external_parent, n, edge_type="process_spawn", weight=1.0)

        # 3. Add Volatile Memory Injection edges (e.g., malfind RWX injections)
        if memory_artifacts:
            for m in memory_artifacts.malfind:
                if m.pid in pid_map:
                    target_key = pid_map[m.pid]
                    # Find potential injector (suspicious child or sibling with high entropy)
                    # Heuristic: link suspicious parents to injected target
                    for src_key, src_data in self.graph.nodes(data=True):
                        if (
                            src_key != target_key
                            and src_data.get("is_typosquat", 0) == 1
                            or src_data.get("cmdline_entropy", 0) > 4.5
                        ):
                            self.graph.add_edge(
                                src_key,
                                target_key,
                                edge_type="memory_injection",
                                address=m.vad_address,
                                weight=2.0,
                            )
                            break

        # Compute topological centrality metrics
        in_degrees = dict(self.graph.in_degree())
        out_degrees = dict(self.graph.out_degree())
        degree_centrality = nx.degree_centrality(self.graph)

        for n in self.graph.nodes:
            self.graph.nodes[n]["in_degree"] = in_degrees.get(n, 0)
            self.graph.nodes[n]["out_degree"] = out_degrees.get(n, 0)
            self.graph.nodes[n]["centrality"] = degree_centrality.get(n, 0.0)

        return self.graph

    def export_pyg_data(self) -> Dict[str, Any]:
        """
        Exports the NetworkX DAG into standard PyTorch Geometric (PyG) format:
        - edge_index: [2, num_edges] long integer list
        - x: [num_nodes, num_features] float matrix
        - node_ids: list of node identifiers matching index ordering
        - edge_types: string categorical edge attributes
        """
        nodes = list(self.graph.nodes())
        self.node_to_idx = {n: i for i, n in enumerate(nodes)}
        self.idx_to_node = {i: n for i, n in enumerate(nodes)}

        # Standard numeric features extracted for each node
        feature_keys = [
            "cmdline_entropy",
            "cmdline_length",
            "arg_to_path_ratio",
            "suspicious_keyword_count",
            "is_typosquat",
            "is_path_anomalous",
            "temporal_delta_sec",
            "is_unusual_parent",
            "rwx_pages_count",
            "network_socket_count",
            "in_degree",
            "out_degree",
            "centrality",
        ]

        x_matrix: List[List[float]] = []
        feature_keys_6 = [
            "shannon_entropy",
            "levenshtein_dist",
            "delta_t_sec",
            "cmd_length",
            "is_lolbin",
            "abnormal_parent",
        ]
        x_6_matrix: List[List[float]] = []

        for n in nodes:
            data = self.graph.nodes[n]
            vec = [float(data.get(k, 0.0)) for k in feature_keys]
            x_matrix.append(vec)
            vec_6 = [float(data.get(k, 0.0)) for k in feature_keys_6]
            x_6_matrix.append(vec_6)

        src_indices: List[int] = []
        dst_indices: List[int] = []
        edge_types: List[str] = []

        for u, v, edata in self.graph.edges(data=True):
            src_indices.append(self.node_to_idx[u])
            dst_indices.append(self.node_to_idx[v])
            edge_types.append(edata.get("edge_type", "process_spawn"))

        edge_index = [src_indices, dst_indices]

        self.node_features = x_matrix
        self.edge_index = edge_index

        return {
            "x": x_matrix,
            "x_6": x_6_matrix,
            "edge_index": edge_index,
            "num_nodes": len(nodes),
            "num_edges": len(src_indices),
            "feature_dim": len(feature_keys),
            "feature_names": feature_keys,
            "feature_names_6": feature_keys_6,
            "node_to_idx": self.node_to_idx,
            "idx_to_node": self.idx_to_node,
            "edge_types": edge_types,
        }

    def export_pyg_json(self, output_path: Union[str, Path]) -> str:
        """Saves PyG tensor dictionary to a JSON file."""
        data = self.export_pyg_data()
        p = Path(output_path).resolve()
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return str(p)


def build_process_graph(
    events: List[ProcessCreationEvent],
    memory_artifacts: Optional[MemoryArtifactCollection] = None,
) -> nx.DiGraph:
    """Convenience function to build process hierarchy NetworkX graph."""
    builder = ProcessDAGBuilder()
    return builder.build_graph(events, memory_artifacts)


def export_pyg_tensors(
    events: List[ProcessCreationEvent],
    memory_artifacts: Optional[MemoryArtifactCollection] = None,
) -> Dict[str, Any]:
    """Convenience function returning PyTorch Geometric compatible data tensors."""
    builder = ProcessDAGBuilder()
    builder.build_graph(events, memory_artifacts)
    return builder.export_pyg_data()

