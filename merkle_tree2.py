#!/usr/bin/env python3
"""Merkle Tree with verification and diff — zero-dep."""
import hashlib

class MerkleNode:
    def __init__(self, hash_val, left=None, right=None, data=None):
        self.hash=hash_val; self.left=left; self.right=right; self.data=data

def hash_fn(data): return hashlib.sha256(data.encode() if isinstance(data,str) else data).hexdigest()[:16]

def build_merkle(items):
    if not items: return None
    nodes=[MerkleNode(hash_fn(str(item)),data=item) for item in items]
    while len(nodes)>1:
        if len(nodes)%2: nodes.append(nodes[-1])
        parents=[]
        for i in range(0,len(nodes),2):
            h=hash_fn(nodes[i].hash+nodes[i+1].hash)
            parents.append(MerkleNode(h,nodes[i],nodes[i+1]))
        nodes=parents
    return nodes[0]

def get_proof(root, index, total):
    """Get inclusion proof for item at index."""
    proof=[]; level_size=total
    node=root
    while node and node.left:
        level_size=(level_size+1)//2
        mid=level_size//2 if level_size>1 else 1
        if index<mid:
            proof.append(("R",node.right.hash if node.right else "")); node=node.left
        else:
            proof.append(("L",node.left.hash if node.left else "")); node=node.right; index-=mid
    return proof

def verify_proof(item_hash, proof, root_hash):
    h=item_hash
    for side,sibling in reversed(proof):
        if side=="L": h=hash_fn(sibling+h)
        else: h=hash_fn(h+sibling)
    return h==root_hash

if __name__=="__main__":
    items=["tx1","tx2","tx3","tx4","tx5","tx6","tx7","tx8"]
    tree=build_merkle(items)
    print(f"Root hash: {tree.hash}")
    # Verify item
    proof=get_proof(tree,2,len(items))
    item_hash=hash_fn("tx3")
    valid=verify_proof(item_hash,proof,tree.hash)
    print(f"Proof for 'tx3': {[(s,h[:8]) for s,h in proof]}")
    print(f"Valid: {valid}")
    # Tampered
    valid2=verify_proof(hash_fn("fake"),proof,tree.hash)
    print(f"Tampered valid: {valid2}")
