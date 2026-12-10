// Copyright (c) 2011 Vince Durham
// Copyright (c) 2014-2023 Daniel Kraft
// Copyright (c) 2026 The Aurum Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_AUXPOW_H
#define BITCOIN_AUXPOW_H

#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>

#include <vector>

/** Merge-mining magic in the parent coinbase script. */
static const unsigned char pchMergedMiningHeader[] = {0xfa, 0xbe, 'm', 'm'};

/** AuxPoW flag in the block version. Chain id lives in the high 16 bits. */
static const int32_t AUXPOW_VERSION_BIT = 0x100;
static const int32_t AUXPOW_CHAIN_ID_SHIFT = 16;
/** ACG merge-mine chain id ('AC'). Serialization treats only this id as auxpow. */
static const int32_t ACG_AUXPOW_CHAIN_ID = 0x4143;

inline bool VersionIsAuxpow(int32_t nVersion)
{
    return (nVersion & AUXPOW_VERSION_BIT) && ((nVersion >> AUXPOW_CHAIN_ID_SHIFT) == ACG_AUXPOW_CHAIN_ID);
}

inline int32_t VersionChainId(int32_t nVersion)
{
    return nVersion >> AUXPOW_CHAIN_ID_SHIFT;
}

/**
 * Parent-chain proof that this block's hash was merge-mined.
 * Serialization matches the long-standing Namecoin/Dogecoin auxpow encoding:
 * parent coinbase, unused hashBlock, coinbase merkle branch, index 0,
 * chain merkle branch, chain index, 80-byte parent header.
 */
class CAuxPow
{
public:
    CMutableTransaction coinbaseTx;
    std::vector<uint256> vMerkleBranch;
    std::vector<uint256> vChainMerkleBranch;
    int nChainIndex;

    int32_t parentVersion;
    uint256 parentHashPrevBlock;
    uint256 parentHashMerkleRoot;
    uint32_t parentTime;
    uint32_t parentBits;
    uint32_t parentNonce;

    CAuxPow()
    {
        SetNull();
    }

    void SetNull()
    {
        coinbaseTx = CMutableTransaction();
        vMerkleBranch.clear();
        vChainMerkleBranch.clear();
        nChainIndex = 0;
        parentVersion = 0;
        parentHashPrevBlock.SetNull();
        parentHashMerkleRoot.SetNull();
        parentTime = 0;
        parentBits = 0;
        parentNonce = 0;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        uint256 hashBlock;
        int nIndex = 0;
        READWRITE(coinbaseTx);
        READWRITE(hashBlock);
        READWRITE(vMerkleBranch);
        READWRITE(nIndex);
        READWRITE(vChainMerkleBranch);
        READWRITE(nChainIndex);
        READWRITE(parentVersion);
        READWRITE(parentHashPrevBlock);
        READWRITE(parentHashMerkleRoot);
        READWRITE(parentTime);
        READWRITE(parentBits);
        READWRITE(parentNonce);
    }

    uint256 GetParentBlockHash() const;

    /** Merkle links and chain-id slot. Does not check parent proof of work. */
    bool Check(const uint256& hashAuxBlock, int nChainId) const;

    static int GetExpectedIndex(uint32_t nNonce, int nChainId, unsigned h);
    static uint256 CheckMerkleBranch(uint256 hash, const std::vector<uint256>& branch, int index);
};

#endif // BITCOIN_AUXPOW_H
