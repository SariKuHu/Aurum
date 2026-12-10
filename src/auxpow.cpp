// Copyright (c) 2011 Vince Durham
// Copyright (c) 2014-2023 Daniel Kraft
// Copyright (c) 2026 The Aurum Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <auxpow.h>

#include <hash.h>
#include <version.h>

#include <algorithm>

namespace {

uint32_t DecodeLE32(const unsigned char* bytes)
{
    uint32_t res = 0;
    for (int i = 0; i < 4; ++i) {
        res |= static_cast<uint32_t>(bytes[i]) << (8 * i);
    }
    return res;
}

} // namespace

uint256 CAuxPow::GetParentBlockHash() const
{
    CHashWriter ss(SER_GETHASH, PROTOCOL_VERSION);
    ss << parentVersion << parentHashPrevBlock << parentHashMerkleRoot << parentTime << parentBits << parentNonce;
    return ss.GetHash();
}

uint256 CAuxPow::CheckMerkleBranch(uint256 hash, const std::vector<uint256>& branch, int index)
{
    if (index == -1)
        return uint256();
    for (const uint256& node : branch) {
        if (index & 1)
            hash = Hash(node.begin(), node.end(), hash.begin(), hash.end());
        else
            hash = Hash(hash.begin(), hash.end(), node.begin(), node.end());
        index >>= 1;
    }
    return hash;
}

int CAuxPow::GetExpectedIndex(uint32_t nNonce, int nChainId, unsigned h)
{
    const uint32_t mod = 1u << h;
    uint64_t rand = nNonce;
    rand = rand * 1103515245ull + 12345ull;
    rand %= mod;
    rand += static_cast<uint64_t>(nChainId);
    rand = rand * 1103515245ull + 12345ull;
    rand %= mod;
    return static_cast<int>(rand);
}

bool CAuxPow::Check(const uint256& hashAuxBlock, int nChainId) const
{
    if (VersionChainId(parentVersion) == nChainId)
        return false;
    if (vChainMerkleBranch.size() > 30)
        return false;

    const uint256 nRootHash = CheckMerkleBranch(hashAuxBlock, vChainMerkleBranch, nChainIndex);
    std::vector<unsigned char> vchRootHash(nRootHash.begin(), nRootHash.end());
    std::reverse(vchRootHash.begin(), vchRootHash.end());

    if (CheckMerkleBranch(coinbaseTx.GetHash(), vMerkleBranch, 0) != parentHashMerkleRoot)
        return false;
    if (coinbaseTx.vin.empty())
        return false;

    const CScript script = coinbaseTx.vin[0].scriptSig;
    const unsigned char* const mmBegin = pchMergedMiningHeader;
    const unsigned char* const mmEnd = mmBegin + sizeof(pchMergedMiningHeader);
    CScript::const_iterator pcHead = std::search(script.begin(), script.end(), mmBegin, mmEnd);
    CScript::const_iterator pc = std::search(script.begin(), script.end(), vchRootHash.begin(), vchRootHash.end());
    if (pc == script.end())
        return false;

    if (pcHead != script.end()) {
        if (std::search(pcHead + 1, script.end(), mmBegin, mmEnd) != script.end())
            return false;
        if (pcHead + static_cast<std::ptrdiff_t>(sizeof(pchMergedMiningHeader)) != pc)
            return false;
    } else if (pc - script.begin() > 20) {
        return false;
    }

    pc += vchRootHash.size();
    if (script.end() - pc < 8)
        return false;

    unsigned char tail[8];
    std::copy(pc, pc + 8, tail);
    const uint32_t nSize = DecodeLE32(tail);
    const unsigned merkleHeight = vChainMerkleBranch.size();
    if (nSize != (1u << merkleHeight))
        return false;

    const uint32_t nNonce = DecodeLE32(tail + 4);
    if (nChainIndex != GetExpectedIndex(nNonce, nChainId, merkleHeight))
        return false;

    return true;
}
