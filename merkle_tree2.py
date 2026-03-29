#!/usr/bin/env python3
"""Merkle tree for data integrity verification."""
import sys, hashlib, math

class MerkleNode:
    def __init__(self, hash_val, left=None, right=None, data=None):
        self.hash = hash_val; self.left = left; self.right = right; self.data = data

def hash_data(data):
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()

class MerkleTree:
    def __init__(self, data_blocks):
        self.blocks = data_blocks; self.leaves = []; self.root = None
        self._build()

    def _build(self):
        self.leaves = [MerkleNode(hash_data(d), data=d) for d in self.blocks]
        if not self.leaves: self.root = MerkleNode(hash_data("")); return
        level = self.leaves[:]
        while len(level) > 1:
            if len(level) % 2: level.append(level[-1])  # duplicate last
            next_level = []
            for i in range(0, len(level), 2):
                combined = hash_data(level[i].hash + level[i+1].hash)
                next_level.append(MerkleNode(combined, level[i], level[i+1]))
            level = next_level
        self.root = level[0]

    def get_proof(self, index):
        proof = []; level = self.leaves[:]
        idx = index
        while len(level) > 1:
            if len(level) % 2: level.append(level[-1])
            sibling = idx ^ 1; side = "right" if idx % 2 == 0 else "left"
            if sibling < len(level): proof.append((side, level[sibling].hash))
            next_level = []
            for i in range(0, len(level), 2):
                combined = hash_data(level[i].hash + level[i+1].hash)
                next_level.append(MerkleNode(combined, level[i], level[i+1]))
            level = next_level; idx //= 2
        return proof

    @staticmethod
    def verify_proof(data, proof, root_hash):
        current = hash_data(data)
        for side, sibling_hash in proof:
            if side == "right": current = hash_data(current + sibling_hash)
            else: current = hash_data(sibling_hash + current)
        return current == root_hash

    def display(self, node=None, level=0):
        node = node or self.root
        if node is None: return
        prefix = "  " * level
        label = f" [{node.data}]" if node.data else ""
        print(f"{prefix}{node.hash[:16]}...{label}")
        if node.left: self.display(node.left, level + 1)
        if node.right and node.right != node.left: self.display(node.right, level + 1)

def main():
    blocks = [f"block_{i}" for i in range(8)]
    print("=== Merkle Tree ===")
    tree = MerkleTree(blocks)
    print(f"Root: {tree.root.hash[:32]}...")
    tree.display()
    print(f"\nProof for block_3:")
    proof = tree.get_proof(3)
    for side, h in proof: print(f"  {side}: {h[:16]}...")
    valid = MerkleTree.verify_proof("block_3", proof, tree.root.hash)
    print(f"Valid: {valid}")
    tampered = MerkleTree.verify_proof("block_3_tampered", proof, tree.root.hash)
    print(f"Tampered: {tampered}")

if __name__ == "__main__": main()
