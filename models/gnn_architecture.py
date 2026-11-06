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
    """Graph Attention Network with multi-head attention over process lineages."""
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
