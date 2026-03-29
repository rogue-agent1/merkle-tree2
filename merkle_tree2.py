#!/usr/bin/env python3
"""merkle_tree2 - Merkle tree with inclusion proofs."""
import argparse, hashlib, json

def hash_leaf(data): return hashlib.sha256(b'\x00' + data.encode()).hexdigest()
def hash_node(left, right): return hashlib.sha256(b'\x01' + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()

class MerkleTree:
    def __init__(self, leaves):
        self.leaves = [hash_leaf(l) for l in leaves]
        self.layers = [self.leaves[:]]
        self._build()
    def _build(self):
        layer = self.leaves[:]
        while len(layer) > 1:
            next_layer = []
            for i in range(0, len(layer), 2):
                left = layer[i]
                right = layer[i+1] if i+1 < len(layer) else layer[i]
                next_layer.append(hash_node(left, right))
            self.layers.append(next_layer)
            layer = next_layer
        self.root = layer[0] if layer else None
    def proof(self, index):
        proof = []
        for layer in self.layers[:-1]:
            sibling = index ^ 1
            if sibling < len(layer):
                proof.append(("right" if index % 2 == 0 else "left", layer[sibling]))
            index //= 2
        return proof
    @staticmethod
    def verify(leaf_data, proof, root):
        h = hash_leaf(leaf_data)
        for direction, sibling in proof:
            if direction == "right": h = hash_node(h, sibling)
            else: h = hash_node(sibling, h)
        return h == root

def main():
    p = argparse.ArgumentParser(description="Merkle tree")
    p.add_argument("leaves", nargs="+")
    p.add_argument("--verify", type=int, help="Verify leaf at index")
    args = p.parse_args()
    tree = MerkleTree(args.leaves)
    print(f"Root: {tree.root}")
    print(f"Leaves: {len(tree.leaves)}, Layers: {len(tree.layers)}")
    if args.verify is not None:
        idx = args.verify
        proof = tree.proof(idx)
        valid = MerkleTree.verify(args.leaves[idx], proof, tree.root)
        print(f"\nProof for leaf {idx} ('{args.leaves[idx]}'):")
        for d, h in proof: print(f"  {d}: {h[:20]}...")
        print(f"Valid: {valid}")

if __name__ == "__main__":
    main()
