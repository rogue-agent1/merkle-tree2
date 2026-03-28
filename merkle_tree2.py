#!/usr/bin/env python3
"""merkle_tree2 - Merkle tree implementation."""
import sys, hashlib
class MerkleTree:
    def __init__(self, data):
        self.leaves=[self._hash(d) for d in data]
        self.tree=self._build(self.leaves)
    def _hash(self, data):
        if isinstance(data,str): data=data.encode()
        return hashlib.sha256(data).hexdigest()
    def _build(self, nodes):
        if len(nodes)==0: return [""]
        layers=[nodes]
        while len(layers[-1])>1:
            level=layers[-1]
            if len(level)%2: level=level+[level[-1]]
            parent=[self._hash(level[i]+level[i+1]) for i in range(0,len(level),2)]
            layers.append(parent)
        return layers
    @property
    def root(self): return self.tree[-1][0] if self.tree[-1] else ""
    def proof(self, index):
        proof=[]; idx=index
        for layer in self.tree[:-1]:
            if idx%2==0: sibling=layer[idx+1] if idx+1<len(layer) else layer[idx]
            else: sibling=layer[idx-1]
            proof.append(("right" if idx%2==0 else "left", sibling))
            idx//=2
        return proof
    def verify(self, data, index, proof):
        h=self._hash(data)
        for side, sibling in proof:
            if side=="right": h=self._hash(h+sibling)
            else: h=self._hash(sibling+h)
        return h==self.root
if __name__=="__main__":
    data=["tx1","tx2","tx3","tx4","tx5","tx6","tx7","tx8"]
    tree=MerkleTree(data)
    print(f"Root: {tree.root[:16]}...")
    print(f"Leaves: {len(tree.leaves)}, Layers: {len(tree.tree)}")
    idx=3; proof=tree.proof(idx)
    valid=tree.verify(data[idx], idx, proof)
    print(f"Proof for '{data[idx]}': valid={valid}")
    print(f"Tampered: valid={tree.verify('fake', idx, proof)}")
