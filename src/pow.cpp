// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2018 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util.h>



static arith_uint256 CalculateASERT(const arith_uint256& refTarget, int64_t nTimeDiff, const Consensus::Params& params)
{
    const arith_uint256 powLimit = UintToArith256(params.powLimit);
    static_assert(int64_t(-1) >> 1 == int64_t(-1), "ASERT needs an arithmetic right shift");

    // new_target = old_target * 2^((dt - spacing) / halflife), aserti3-2d integer form.
    // Anchor is the previous block only, so one slow interval does not cheapen every later block.
    const int64_t num = (nTimeDiff - params.nASERTSpacing) * 65536;
    const int64_t exponent = num / params.nASERTHalfLife;
    int64_t shifts = exponent >> 16;
    const uint16_t frac = static_cast<uint16_t>(exponent & 0xffff);
    const uint32_t factor = 65536u + static_cast<uint32_t>((
        195766423245049ull * frac
        + 971821376ull * frac * frac
        + 5127ull * frac * frac * frac
        + (1ull << 47)) >> 48);

    arith_uint256 next;
    if (refTarget.bits() > 240) {
        next = powLimit;
    } else {
        next = refTarget;
        next *= factor;
    }

    shifts -= 16;
    if (shifts <= 0) {
        const int64_t right = -shifts;
        if (right >= 256)
            next = arith_uint256(1);
        else
            next >>= static_cast<unsigned int>(right);
    } else {
        const unsigned int left = static_cast<unsigned int>(shifts);
        if (left >= 256 || next.bits() + left > 256)
            next = powLimit;
        else
            next <<= left;
    }

    if (next == 0)
        next = arith_uint256(1);
    else if (next > powLimit)
        next = powLimit;
    return next;
}

static unsigned int GetNextASERTWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader* pblock, const Consensus::Params& params)
{
    const int64_t dtOwn = static_cast<int64_t>(pblock->nTime) - static_cast<int64_t>(pindexLast->nTime);
    // The first completed 15-minute step is what turns a long wait into an easier block.
    // Shorter gaps keep the ordinary one-block-lag ASERT adjustment.
    const int64_t stallAt = params.nStallDelay + params.nStallStep;

    arith_uint256 refTarget;
    refTarget.SetCompact(pindexLast->nBits);

    // Ordinary adjustment always uses the previous block's own solve time.
    // A long wait then eases that result: one doubling per completed 15 minutes after the first hour.
    const CBlockIndex* pindexPrev = pindexLast->pprev;
    const int64_t dtPrev = pindexPrev
        ? static_cast<int64_t>(pindexLast->nTime) - static_cast<int64_t>(pindexPrev->nTime)
        : params.nASERTSpacing;
    arith_uint256 next = CalculateASERT(refTarget, dtPrev, params);
    if (dtOwn >= stallAt) {
        const int64_t steps = (dtOwn - params.nStallDelay) / params.nStallStep;
        if (steps > 0) {
            const arith_uint256 powLimit = UintToArith256(params.powLimit);
            const unsigned int left = static_cast<unsigned int>(steps);
            if (steps >= 256 || next.bits() + left > 256)
                next = powLimit;
            else
                next <<= left;
            if (next > powLimit)
                next = powLimit;
        }
    }

    arith_uint256 floorTarget;
    floorTarget.SetCompact(params.nMinDifficultyBits);
    if (next > floorTarget)
        next = floorTarget;
    return next.GetCompact();
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
//    assert(pindexLast != nullptr);

    if (pindexLast->nHeight + 1 >= params.nASERTHeight)
        return GetNextASERTWorkRequired(pindexLast, pblock, params);

    if (pindexLast->nHeight + 1 < params.nDGW2Height) {
        return DarkGravityWave(pindexLast, params);
    }

    else if (pindexLast->nHeight + 1 < params.nDGW3Height) {
        return DarkGravityWave2(pindexLast, params);
    }

    else if (pindexLast->nHeight + 1 < params.nDGW4Height) {
        return DarkGravityWave3(pindexLast, params);
    }

    else if (pindexLast->nHeight + 1 < params.nDGW5Height) {
        return DarkGravityWave4(pindexLast, params);
    }

    return DarkGravityWave5(pindexLast,params);

    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Genesis block
    if (pindexLast == NULL)
        return nProofOfWorkLimit; 

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then allow mining of a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    // Aurum Crypto Gold: This fixes an issue where a 51% attack can change difficulty at will.
    // Go back the full period unless it's the first retarget after genesis. Code courtesy of Art Forz
    int blockstogoback = params.DifficultyAdjustmentInterval()-1;
    if ((pindexLast->nHeight+1) != params.DifficultyAdjustmentInterval())
        blockstogoback = params.DifficultyAdjustmentInterval();

    // Go back by what we want to be 14 days worth of blocks
    const CBlockIndex* pindexFirst = pindexLast;
    for (int i = 0; pindexFirst && i < blockstogoback; i++)
        pindexFirst = pindexFirst->pprev;

    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    arith_uint256 bnNew;
    arith_uint256 bnOld;
    bnNew.SetCompact(pindexLast->nBits);
    bnOld = bnNew;
    // Aurum Crypto Gold: intermediate uint256 can overflow by 1 bit
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    bool fShift = bnNew.bits() > bnPowLimit.bits() - 1;
    if (fShift)
        bnNew >>= 1;
    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;
    if (fShift)
        bnNew <<= 1;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(params.powLimit))
        return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}

unsigned int static DarkGravityWave(const CBlockIndex* pindexLast, const Consensus::Params& params) {
    /* current difficulty formula, dash - DarkGravity v3, written by Evan Duffield - evan@dash.org */
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    int64_t nPastBlocks = 24;
    // make sure we have at least (nPastBlocks + 1) blocks, otherwise just return powLimit
    if (!pindexLast || pindexLast->nHeight < nPastBlocks) {
        return bnPowLimit.GetCompact();
    }
    const CBlockIndex *pindex = pindexLast;
    arith_uint256 bnPastTargetAvg;
    for (unsigned int nCountBlocks = 1; nCountBlocks <= nPastBlocks; nCountBlocks++) {
        arith_uint256 bnTarget = arith_uint256().SetCompact(pindex->nBits);
        if (nCountBlocks == 1) {
            bnPastTargetAvg = bnTarget;
        } else {
            // NOTE: thats not an average really...
            bnPastTargetAvg = (bnPastTargetAvg * nCountBlocks + bnTarget) / (nCountBlocks + 1);
        }

        if(nCountBlocks != nPastBlocks) {
            assert(pindex->pprev); // should never fail
            pindex = pindex->pprev;
        }
    }

    arith_uint256 bnNew(bnPastTargetAvg);
    int64_t nActualTimespan = pindexLast->GetBlockTime() - pindex->GetBlockTime();
    // NOTE: is this accurate? nActualTimespan counts it for (nPastBlocks - 1) blocks only...

    int64_t nTargetTimespan = nPastBlocks * params.nPowTargetSpacing;

    if (nActualTimespan < nTargetTimespan/3)
        nActualTimespan = nTargetTimespan/3;
    if (nActualTimespan > nTargetTimespan*3)
        nActualTimespan = nTargetTimespan*3;

    // Retarget
    bnNew *= nActualTimespan;
    bnNew /= nTargetTimespan;
    if (bnNew > bnPowLimit) {
        bnNew = bnPowLimit;

    }
    return bnNew.GetCompact();
}

unsigned int static DarkGravityWave2(const CBlockIndex* pindexLast, const Consensus::Params& params) {
    /* modifier version of DarkGravity v3, written by Evan Duffield - evan@dash.org */
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    int64_t nPastBlocks = 2.5;
    // make sure we have at least (nPastBlocks + 1) blocks, otherwise just return powLimit
    if (!pindexLast || pindexLast->nHeight < nPastBlocks) {
        return bnPowLimit.GetCompact();
    }
    const CBlockIndex *pindex = pindexLast;
    arith_uint256 bnPastTargetAvg;
    for (unsigned int nCountBlocks = 1; nCountBlocks <= nPastBlocks; nCountBlocks++) {
        arith_uint256 bnTarget = arith_uint256().SetCompact(pindex->nBits);
        if (nCountBlocks == 1) {
            bnPastTargetAvg = bnTarget;
        } else {
            // NOTE: thats not an average really...
            bnPastTargetAvg = (bnPastTargetAvg * nCountBlocks + bnTarget) / (nCountBlocks + 1);
        }

        if(nCountBlocks != nPastBlocks) {
            assert(pindex->pprev); // should never fail
            pindex = pindex->pprev;
        }
    }

    arith_uint256 bnNew(bnPastTargetAvg);
    int64_t nActualTimespan = pindexLast->GetBlockTime() - pindex->GetBlockTime();
    // NOTE: is this accurate? nActualTimespan counts it for (nPastBlocks - 1) blocks only...

    int64_t nTargetTimespan = nPastBlocks * params.nPowTargetSpacing;

    if (nActualTimespan < nTargetTimespan/1.5)
        nActualTimespan = nTargetTimespan/1.5;
    if (nActualTimespan > nTargetTimespan*1.5)
        nActualTimespan = nTargetTimespan*1.5;

    // Retarget
    bnNew *= nActualTimespan;
    bnNew /= nTargetTimespan;
    if (bnNew > bnPowLimit) {
        bnNew = bnPowLimit;

    }
    return bnNew.GetCompact();
}



unsigned int static DarkGravityWave3(const CBlockIndex* pindexLast, const Consensus::Params& params) {
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    int64_t nPastBlocks = 12;
    // make sure we have at least (nPastBlocks + 1) blocks, otherwise just return powLimit
    if (!pindexLast || pindexLast->nHeight < nPastBlocks) {
        return bnPowLimit.GetCompact();
    }
    const CBlockIndex *pindex = pindexLast;
    arith_uint256 bnPastTargetAvg;
    for (unsigned int nCountBlocks = 1; nCountBlocks <= nPastBlocks; nCountBlocks++) {
        arith_uint256 bnTarget = arith_uint256().SetCompact(pindex->nBits);
        if (nCountBlocks == 1) {
            bnPastTargetAvg = bnTarget;
        } else {
            // NOTE: thats not an average really...
            bnPastTargetAvg = (bnPastTargetAvg * nCountBlocks + bnTarget) / (nCountBlocks + 1);
        }

        if(nCountBlocks != nPastBlocks) {
            assert(pindex->pprev); // should never fail
            pindex = pindex->pprev;
        }
    }

    arith_uint256 bnNew(bnPastTargetAvg);
    int64_t nActualTimespan = pindexLast->GetBlockTime() - pindex->GetBlockTime();
    // NOTE: is this accurate? nActualTimespan counts it for (nPastBlocks - 1) blocks only...

    int64_t nTargetTimespan = nPastBlocks * params.nPowTargetSpacing;

    if (nActualTimespan < nTargetTimespan/3)
        nActualTimespan = nTargetTimespan/3;
    if (nActualTimespan > nTargetTimespan*3)
        nActualTimespan = nTargetTimespan*3;

    // Retarget
    bnNew *= nActualTimespan;
    bnNew /= nTargetTimespan;
    if (bnNew > bnPowLimit) {
        bnNew = bnPowLimit;

    }
    return bnNew.GetCompact();
}

unsigned int static DarkGravityWave4(const CBlockIndex* pindexLast, const Consensus::Params& params) {
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    int64_t nPastBlocks = 12;
    // make sure we have at least (nPastBlocks + 1) blocks, otherwise just return powLimit
    if (!pindexLast || pindexLast->nHeight < nPastBlocks) {
        return bnPowLimit.GetCompact();
    }
    const CBlockIndex *pindex = pindexLast;
    arith_uint256 bnPastTargetAvg;
    for (unsigned int nCountBlocks = 1; nCountBlocks <= nPastBlocks; nCountBlocks++) {
        arith_uint256 bnTarget = arith_uint256().SetCompact(pindex->nBits);
        if (nCountBlocks == 1) {
            bnPastTargetAvg = bnTarget;
        } else {
            // NOTE: thats not an average really...
            bnPastTargetAvg = (bnPastTargetAvg * nCountBlocks + bnTarget) / (nCountBlocks + 1);
        }

        if(nCountBlocks != nPastBlocks) {
            assert(pindex->pprev); // should never fail
            pindex = pindex->pprev;
        }
    }

    arith_uint256 bnNew(bnPastTargetAvg);
    int64_t nActualTimespan = pindexLast->GetBlockTime() - pindex->GetBlockTime();
    // NOTE: is this accurate? nActualTimespan counts it for (nPastBlocks - 1) blocks only...

    int64_t nTargetTimespan = nPastBlocks * params.nPowTargetSpacing3;

    if (nActualTimespan < nTargetTimespan/3)
        nActualTimespan = nTargetTimespan/3;
    if (nActualTimespan > nTargetTimespan*3)
        nActualTimespan = nTargetTimespan*3;

    // Retarget
    bnNew *= nActualTimespan;
    bnNew /= nTargetTimespan;
    if (bnNew > bnPowLimit) {
        bnNew = bnPowLimit;

    }
    return bnNew.GetCompact();
}

unsigned int static DarkGravityWave5(const CBlockIndex* pindexLast, const Consensus::Params& params) {
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    int64_t nPastBlocks = 12;
    // make sure we have at least (nPastBlocks + 1) blocks, otherwise just return powLimit
    if (!pindexLast || pindexLast->nHeight < nPastBlocks) {
        return bnPowLimit.GetCompact();
    }
    const CBlockIndex *pindex = pindexLast;
    arith_uint256 bnPastTargetAvg;
    for (unsigned int nCountBlocks = 1; nCountBlocks <= nPastBlocks; nCountBlocks++) {
        arith_uint256 bnTarget = arith_uint256().SetCompact(pindex->nBits);
        if (nCountBlocks == 1) {
            bnPastTargetAvg = bnTarget;
        } else {
            // NOTE: thats not an average really...
            bnPastTargetAvg = (bnPastTargetAvg * nCountBlocks + bnTarget) / (nCountBlocks + 1);
        }

        if(nCountBlocks != nPastBlocks) {
            assert(pindex->pprev); // should never fail
            pindex = pindex->pprev;
        }
    }

    arith_uint256 bnNew(bnPastTargetAvg);
    int64_t nActualTimespan = pindexLast->GetBlockTime() - pindex->GetBlockTime();
    // NOTE: is this accurate? nActualTimespan counts it for (nPastBlocks - 1) blocks only...

    int64_t nTargetTimespan = nPastBlocks * params.nPowTargetSpacing4;

    if (nActualTimespan < nTargetTimespan/3)
        nActualTimespan = nTargetTimespan/3;
    if (nActualTimespan > nTargetTimespan*3)
        nActualTimespan = nTargetTimespan*3;

    // Retarget
    bnNew *= nActualTimespan;
    bnNew /= nTargetTimespan;
    if (bnNew > bnPowLimit) {
        bnNew = bnPowLimit;

    }
    return bnNew.GetCompact();
}


