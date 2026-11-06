"""
PyTorch Geometric (PyG) GNN Architecture & Training Pipeline.
Demonstrates how to build, train, and export a Graph Convolutional Network (GCN)
or Graph Attention Network (GAT) using the adjacency matrices (edge_index) and
node feature vectors (x) exported by features/graph_builder.py.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Any

from parsers.evtx_parser import parse_evtx_telemetry
from parsers.memory_parser import parse_volatility_data
from features.graph_builder import export_pyg_tensors

# Model definition blueprint for PyTorch Geometric
GNN_PYTORCH_BLUEPRINT = """
# GNN Process Classifier Architecture (PyTorch Geometric)
# Prerequisites: pip install torch torch_geometric

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GCNConv, GATConv

class ForensicGCN(nn.Module):
    def __init__(self, in_channels: int = 13, hidden_channels: int = 32, num_classes: int = 2):
        super().__init__()
        self.conv1 = GCNConv(in_channels, hidden_channels)
        self.conv2 = GCNConv(hidden_channels, hidden_channels)
        self.classifier = nn.Linear(hidden_channels, num_classes)
        self.dropout = nn.Dropout(p=0.2)

    def forward(self, x, edge_index):
        # Layer 1: Graph convolution + ReLU + Dropout
        h = self.conv1(x, edge_index)
        h = F.relu(h)
        h = self.dropout(h)
        
        # Layer 2: Neighborhood aggregation
        h = self.conv2(h, edge_index)
        h = F.relu(h)
        
        # Node classification logits
        logits = self.classifier(h)
        return logits, F.softmax(logits, dim=-1)

class ForensicGAT(nn.Module):
    \"\"\"Graph Attention Network with multi-head attention over process lineages.\"\"\"
    def __init__(self, in_channels: int = 13, hidden_channels: int = 16, heads: int = 2, num_classes: int = 2):
        super().__init__()
        self.gat1 = GATConv(in_channels, hidden_channels, heads=heads)
        self.gat2 = GATConv(hidden_channels * heads, hidden_channels, heads=1)
        self.classifier = nn.Linear(hidden_channels, num_classes)

    def forward(self, x, edge_index):
        h = F.elu(self.gat1(x, edge_index))
        h = F.elu(self.gat2(h, edge_index))
        logits = self.classifier(h)
        return logits, F.softmax(logits, dim=-1)
"""


def export_gnn_training_dataset():
    """Extracts PyG data tensors and saves them to models/gnn_dataset.json."""
    print("[1/3] Extracting PyG graph tensors from forensic sample data...")
    events = parse_evtx_telemetry("sample_data/evtx_sample.json")
    mem_artifacts = parse_volatility_data(
        "sample_data/volatility_pslist.json",
        "sample_data/volatility_malfind.json",
        "sample_data/volatility_netscan.json",
    )

    pyg_data = export_pyg_tensors(events, mem_artifacts)
    out_dir = Path("models")
    out_dir.mkdir(exist_ok=True)
    out_path = out_dir / "gnn_dataset.json"

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(pyg_data, f, indent=2)

    print(f"[2/3] PyG Dataset exported to: {out_path.resolve()}")
    print(f"      - Num Nodes: {pyg_data['num_nodes']}")
    print(f"      - Num Edges: {pyg_data['num_edges']}")
    print(f"      - Feature Dim: {pyg_data['feature_dim']}")
    print(f"      - Feature Names: {', '.join(pyg_data['feature_names'][:5])}...")

    # Write the PyTorch architecture blueprint file
    blueprint_path = out_dir / "gnn_architecture.py"
    with open(blueprint_path, "w", encoding="utf-8") as f:
        f.write(GNN_PYTORCH_BLUEPRINT.strip() + "\n")

    print(f"[3/3] PyTorch Geometric GCN/GAT blueprint saved to: {blueprint_path.resolve()}")
    print("      Use this blueprint to train your GNN and export TorchScript weights to models/gnn_weights.pt!")


if __name__ == "__main__":
    export_gnn_training_dataset()

