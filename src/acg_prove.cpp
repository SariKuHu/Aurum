// Header proof for the 2.5.0 rules. Not part of the node.
// Reads lines written by contrib/acg-prove-data.py:
//   HEADER <height> <80-byte header hex> <hash> <bits> <chainwork>
//   BLOCK <full block hex>
//   REJECTBITS <full block hex whose nBits was replaced>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/validation.h>
#include <pow.h>
#include <primitives/block.h>
#include <streams.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

namespace {

CBlockHeader HeaderFrom80(const std::vector<unsigned char>& raw)
{
    CDataStream ss(raw, SER_NETWORK, PROTOCOL_VERSION);
    CBlockHeader hdr;
    ss >> hdr.nVersion >> hdr.hashPrevBlock >> hdr.hashMerkleRoot >> hdr.nTime >> hdr.nBits >> hdr.nNonce;
    return hdr;
}

CBlock BlockFromHex(const std::string& hex)
{
    std::vector<unsigned char> raw = ParseHex(hex);
    CDataStream ss(raw, SER_NETWORK, PROTOCOL_VERSION);
    CBlock block;
    ss >> block;
    return block;
}

struct HeaderRec {
    int height;
    CBlockHeader hdr;
    uint256 hash;
    uint256 chainwork;
};

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "usage: acg-prove <vectors>\n";
        return 2;
    }
    SelectParams(CBaseChainParams::MAIN);
    const Consensus::Params& params = Params().GetConsensus();

    std::map<int, HeaderRec> headers;
    std::vector<std::string> blocks;
    std::vector<std::string> rejects;
    std::ifstream in(argv[1]);
    if (!in) {
        std::cerr << "cannot open " << argv[1] << "\n";
        return 2;
    }
    std::string kind;
    int mismatches = 0;
    while (in >> kind) {
        if (kind == "HEADER") {
            HeaderRec rec;
            std::string hex, hash, bits, work;
            in >> rec.height >> hex >> hash >> bits >> work;
            rec.hdr = HeaderFrom80(ParseHex(hex));
            rec.hash = uint256S(hash);
            rec.chainwork = uint256S(work);
            if (rec.hdr.GetHash() != rec.hash) {
                std::cerr << "hash mismatch height " << rec.height << " got " << rec.hdr.GetHash().ToString() << "\n";
                ++mismatches;
            }
            const unsigned int expectBits = static_cast<unsigned int>(std::stoul(bits, nullptr, 16));
            if (rec.hdr.nBits != expectBits) {
                std::cerr << "header bits mismatch height " << rec.height << "\n";
                ++mismatches;
            }
            headers[rec.height] = rec;
        } else if (kind == "BLOCK") {
            std::string hex;
            in >> hex;
            blocks.push_back(hex);
        } else if (kind == "REJECTBITS") {
            std::string hex;
            in >> hex;
            rejects.push_back(hex);
        } else {
            std::cerr << "unknown record " << kind << "\n";
            return 2;
        }
    }

    for (const auto& item : headers) {
        const int height = item.first;
        if (height < params.nASERTHeight)
            continue;
        auto prev = headers.find(height - 1);
        auto prev2 = headers.find(height - 2);
        if (prev == headers.end() || prev2 == headers.end())
            continue;
        CBlockIndex indexPrev;
        CBlockIndex indexPrev2;
        indexPrev2.nHeight = height - 2;
        indexPrev2.nTime = prev2->second.hdr.nTime;
        indexPrev2.nBits = prev2->second.hdr.nBits;
        indexPrev.nHeight = height - 1;
        indexPrev.nTime = prev->second.hdr.nTime;
        indexPrev.nBits = prev->second.hdr.nBits;
        indexPrev.pprev = &indexPrev2;
        const unsigned int got = GetNextWorkRequired(&indexPrev, &item.second.hdr, params);
        if (got != item.second.hdr.nBits) {
            std::cerr << "nBits mismatch height " << height
                      << " computed " << std::hex << got
                      << " header " << item.second.hdr.nBits << std::dec << "\n";
            ++mismatches;
        }
    }

    arith_uint256 work;
    bool haveWork = false;
    int workFrom = 0;
    for (const auto& item : headers) {
        if (!haveWork) {
            work = UintToArith256(item.second.chainwork);
            haveWork = true;
            workFrom = item.first;
            continue;
        }
        if (item.first != workFrom + 1) {
            work = UintToArith256(item.second.chainwork);
            workFrom = item.first;
            continue;
        }
        CBlockIndex idx;
        idx.nBits = item.second.hdr.nBits;
        idx.nTime = item.second.hdr.nTime;
        idx.nHeight = item.first;
        work += GetBlockProof(idx);
        workFrom = item.first;
        if (work != UintToArith256(item.second.chainwork)) {
            std::cerr << "chainwork mismatch height " << item.first << "\n";
            ++mismatches;
            work = UintToArith256(item.second.chainwork);
        }
    }

    for (const std::string& hex : blocks) {
        CBlock block = BlockFromHex(hex);
        CValidationState state;
        if (!CheckBlock(block, state, params, true, true)) {
            std::cerr << "block rejected " << block.GetHash().ToString() << " " << state.GetRejectReason() << "\n";
            ++mismatches;
            continue;
        }
        if (block.IsAuxpow()) {
            CValidationState powState;
            CBlockHeader child = block.GetBlockHeader();
            if (CheckProofOfWork(child.GetHash(), child.nBits, params)) {
                std::cerr << "auxpow child hash unexpectedly met the target " << child.GetHash().ToString() << "\n";
                ++mismatches;
            }
            std::cout << "accepted auxpow " << block.GetHash().ToString()
                      << " parent " << block.auxpow->GetParentBlockHash().ToString()
                      << " bits " << std::hex << block.nBits << std::dec << "\n";
        } else {
            std::cout << "accepted block " << block.GetHash().ToString() << "\n";
        }
    }

    for (const std::string& hex : rejects) {
        CBlock block = BlockFromHex(hex);
        CValidationState state;
        if (CheckBlock(block, state, params, true, true)) {
            std::cerr << "old bits were accepted for " << block.GetHash().ToString() << "\n";
            ++mismatches;
        } else {
            std::cout << "rejected old bits " << state.GetRejectReason() << "\n";
        }
    }

    const int activation = params.nASERTHeight;
    if (!headers.count(activation - 1) || !headers.count(activation)) {
        std::cerr << "missing activation headers\n";
        ++mismatches;
    } else {
        std::cout << "height " << (activation - 1) << " hash " << headers[activation - 1].hash.ToString() << "\n";
        std::cout << "height " << activation << " hash " << headers[activation].hash.ToString()
                  << " bits " << std::hex << headers[activation].hdr.nBits << std::dec << "\n";
    }
    std::cout << "headers " << headers.size() << " mismatches " << mismatches << "\n";
    return mismatches == 0 ? 0 : 1;
}
