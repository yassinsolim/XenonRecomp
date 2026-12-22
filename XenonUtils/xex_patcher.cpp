// Referenced from: https://github.com/xenia-canary/xenia-canary/blob/canary_experimental/src/xenia/cpu/xex_module.cc

/**
 ******************************************************************************
 * Xenia : Xbox 360 Emulator Research Project                                 *
 ******************************************************************************
 * Copyright 2023 Ben Vanik. All rights reserved.                             *
 * Released under the BSD license - see LICENSE in the root for more details. *
 ******************************************************************************
 */

#include "xex_patcher.h"
#include "xex.h"

#include <algorithm>
#include <bit>
#include <cassert>
#include <climits>
#include <cstddef>
#include <memory>
#include <fstream>

#include <aes.hpp>
#include <lzx.h>
#include <mspack.h>
#include <TinySHA1.hpp>

#include "memory_mapped_file.h"

struct mspack_memory_file
{
    mspack_system sys;
    void *buffer;
    size_t bufferSize;
    size_t offset;
};

static mspack_memory_file *mspack_memory_open(mspack_system *sys, void *buffer, size_t bufferSize)
{
    assert(bufferSize < INT_MAX);

    if (bufferSize >= INT_MAX)
    {
        return nullptr;
    }

    mspack_memory_file *memoryFile = (mspack_memory_file *)(std::calloc(1, sizeof(mspack_memory_file)));
    if (memoryFile == nullptr)
    {
        return memoryFile;
    }

    memoryFile->buffer = buffer;
    memoryFile->bufferSize = bufferSize;
    memoryFile->offset = 0;
    return memoryFile;
}

static void mspack_memory_close(mspack_memory_file *file)
{
    std::free(file);
}

static int mspack_memory_read(mspack_file *file, void *buffer, int chars)
{
    mspack_memory_file *memoryFile = (mspack_memory_file *)(file);
    const size_t remaining = memoryFile->bufferSize - memoryFile->offset;
    const size_t total = std::min(size_t(chars), remaining);
    std::memcpy(buffer, (uint8_t *)(memoryFile->buffer) + memoryFile->offset, total);
    memoryFile->offset += total;
    return int(total);
}

static int mspack_memory_write(mspack_file *file, void *buffer, int chars)
{
    mspack_memory_file *memoryFile = (mspack_memory_file *)(file);
    const size_t remaining = memoryFile->bufferSize - memoryFile->offset;
    const size_t total = std::min(size_t(chars), remaining);
    std::memcpy((uint8_t *)(memoryFile->buffer) + memoryFile->offset, buffer, total);
    memoryFile->offset += total;
    return int(total);
}

static void *mspack_memory_alloc(mspack_system *sys, size_t chars)
{
    return std::calloc(chars, 1);
}

static void mspack_memory_free(void *ptr)
{
    std::free(ptr);
}

static void mspack_memory_copy(void *src, void *dest, size_t chars)
{
    std::memcpy(dest, src, chars);
}

static mspack_system *mspack_memory_sys_create()
{
    auto sys = (mspack_system *)(std::calloc(1, sizeof(mspack_system)));
    if (!sys)
    {
        return nullptr;
    }

    sys->read = mspack_memory_read;
    sys->write = mspack_memory_write;
    sys->alloc = mspack_memory_alloc;
    sys->free = mspack_memory_free;
    sys->copy = mspack_memory_copy;
    return sys;
}

static void mspack_memory_sys_destroy(struct mspack_system *sys)
{
    free(sys);
}

#if defined(_WIN32)
inline bool bitScanForward(uint32_t v, uint32_t *outFirstSetIndex)
{
    return _BitScanForward((unsigned long *)(outFirstSetIndex), v) != 0;
}

inline bool bitScanForward(uint64_t v, uint32_t *outFirstSetIndex)
{
    return _BitScanForward64((unsigned long *)(outFirstSetIndex), v) != 0;
}

#else
inline bool bitScanForward(uint32_t v, uint32_t *outFirstSetIndex)
{
    int i = ffs(v);
    *outFirstSetIndex = i - 1;
    return i != 0;
}

inline bool bitScanForward(uint64_t v, uint32_t *outFirstSetIndex)
{
    int i = __builtin_ffsll(v);
    *outFirstSetIndex = i - 1;
    return i != 0;
}
#endif

int lzxDecompress(const void *lzxData, size_t lzxLength, void *dst, size_t dstLength, uint32_t windowSize, void *windowData, size_t windowDataLength)
{
    int resultCode = 1;
    uint32_t windowBits;
    if (!bitScanForward(windowSize, &windowBits)) {
        return resultCode;
    }

    if (windowSize != (1u << windowBits) || (windowData != nullptr && windowDataLength > windowSize)) {
        return resultCode;
    }

    mspack_system *sys = mspack_memory_sys_create();
    mspack_memory_file *lzxSrc = mspack_memory_open(sys, (void *)(lzxData), lzxLength);
    mspack_memory_file *lzxDst = mspack_memory_open(sys, dst, dstLength);
    lzxd_stream *lzxd = nullptr;
    if (sys != nullptr && lzxSrc != nullptr && lzxDst != nullptr) {
        lzxd = lzxd_init(sys, (mspack_file *)(lzxSrc), (mspack_file *)(lzxDst), windowBits, 0, 0x8000, dstLength, 0);
    }

    if (lzxd != nullptr) {
        if (windowData != nullptr) {
            size_t paddingLength = windowSize - windowDataLength;
            std::memset(&lzxd->window[0], 0, paddingLength);
            std::memcpy(&lzxd->window[paddingLength], windowData, windowDataLength);
            lzxd->ref_data_size = windowSize;
        }

        resultCode = lzxd_decompress(lzxd, dstLength);
        lzxd_free(lzxd);
    }

    if (lzxSrc) {
        mspack_memory_close(lzxSrc);
    }

    if (lzxDst) {
        mspack_memory_close(lzxDst);
    }

    if (sys) {
        mspack_memory_sys_destroy(sys);
    }

    return resultCode;
}

static bool isRangeInBounds(size_t offset, size_t size, size_t totalSize)
{
    return offset <= totalSize && size <= totalSize - offset;
}

bool xexDecompressNormal(const Xex2FileNormalCompressionInfo &compressionInfo, const uint8_t *src, size_t srcSize, uint8_t *dst, size_t dstSize)
{
    auto compressBuffer = std::make_unique<uint8_t[]>(srcSize);
    uint8_t *d = compressBuffer.get();

    sha1::SHA1 s;
    uint8_t blockCalcedDigest[0x14];
    const Xex2CompressedBlockInfo *block = &compressionInfo.firstBlock;
    while (block->blockSize)
    {
        const size_t blockSize = block->blockSize;
        if (blockSize < sizeof(Xex2CompressedBlockInfo) || blockSize > srcSize)
        {
            return false;
        }

        s.reset();
        s.processBytes(src, blockSize);
        s.finalize(blockCalcedDigest);
        if (memcmp(blockCalcedDigest, block->blockHash, sizeof(blockCalcedDigest)) != 0)
        {
            return false;
        }

        const uint8_t *p = src + sizeof(Xex2CompressedBlockInfo);
        const uint8_t *blockEnd = src + blockSize;
        while (blockEnd - p >= 2)
        {
            const size_t chunkSize = (p[0] << 8) | p[1];
            p += 2;

            if (chunkSize == 0)
            {
                break;
            }

            if (chunkSize > size_t(blockEnd - p))
            {
                return false;
            }

            memcpy(d, p, chunkSize);
            p += chunkSize;
            d += chunkSize;
        }

        // Each block starts with the info of the next one.
        block = (const Xex2CompressedBlockInfo *)(src);
        src += blockSize;
        srcSize -= blockSize;
    }

    return lzxDecompress(compressBuffer.get(), d - compressBuffer.get(), dst, dstSize, compressionInfo.windowSize, nullptr, 0) == 0;
}

static int lzxDeltaApplyPatch(const Xex2DeltaPatch *deltaPatch, size_t patchLength, uint32_t windowSize, uint8_t *dstData, size_t dstSize)
{
    constexpr size_t PatchHeaderSize = offsetof(Xex2DeltaPatch, patchData);

    const uint8_t *patchCursor = (const uint8_t *)(deltaPatch);
    while (patchLength >= PatchHeaderSize)
    {
        const Xex2DeltaPatch *curPatch = (const Xex2DeltaPatch *)(patchCursor);
        const size_t oldAddress = curPatch->oldAddress;
        const size_t newAddress = curPatch->newAddress;
        const size_t uncompressedLength = curPatch->uncompressedLength;
        const size_t compressedLength = curPatch->compressedLength;
        if (compressedLength == 0 && uncompressedLength == 0 && newAddress == 0 && oldAddress == 0)
        {
            // End of patch.
            break;
        }

        patchCursor += PatchHeaderSize;
        patchLength -= PatchHeaderSize;

        // The old data isn't used when setting the data to zeroes.
        if (!isRangeInBounds(newAddress, uncompressedLength, dstSize) ||
            (compressedLength != 0 && !isRangeInBounds(oldAddress, uncompressedLength, dstSize)))
        {
            return 1;
        }

        switch (compressedLength)
        {
        case 0:
            // Set the data to zeroes.
            std::memset(&dstData[newAddress], 0, uncompressedLength);
            break;
        case 1:
            // Move the data.
            std::memmove(&dstData[newAddress], &dstData[oldAddress], uncompressedLength);
            break;
        default:
            // Decompress the data into the destination.
            if (compressedLength > patchLength)
            {
                return 1;
            }

            int result = lzxDecompress(patchCursor, compressedLength, &dstData[newAddress], uncompressedLength, windowSize, &dstData[oldAddress], uncompressedLength);
            if (result != 0)
            {
                return result;
            }

            patchCursor += compressedLength;
            patchLength -= compressedLength;
            break;
        }
    }

    return 0;
}

XexPatcher::Result XexPatcher::apply(const uint8_t* xexBytes, size_t xexBytesSize, const uint8_t* patchBytes, size_t patchBytesSize, std::vector<uint8_t> &outBytes, bool skipData)
{
    // Validate headers.
    static const char Xex2Magic[] = "XEX2";
    const Xex2Header *xexHeader = (const Xex2Header *)(xexBytes);
    if (!isXexHeaderInBounds(xexBytes, xexBytesSize) || memcmp(xexBytes, Xex2Magic, 4) != 0)
    {
        return Result::XexFileInvalid;
    }

    const Xex2Header *patchHeader = (const Xex2Header *)(patchBytes);
    if (!isXexHeaderInBounds(patchBytes, patchBytesSize) || memcmp(patchBytes, Xex2Magic, 4) != 0)
    {
        return Result::PatchFileInvalid;
    }

    if ((patchHeader->moduleFlags & (XEX_MODULE_MODULE_PATCH | XEX_MODULE_PATCH_DELTA | XEX_MODULE_PATCH_FULL)) == 0)
    {
        return Result::PatchFileInvalid;
    }

    // Validate patch.
    const auto *patchDescriptor = getOptHeader<Xex2OptDeltaPatchDescriptor>(patchBytes, patchBytesSize, XEX_HEADER_DELTA_PATCH_DESCRIPTOR);
    if (patchDescriptor == nullptr)
    {
        return Result::PatchFileInvalid;
    }
    
    const auto *patchFileFormatInfo = getOptHeader<Xex2OptFileFormatInfo>(patchBytes, patchBytesSize, XEX_HEADER_FILE_FORMAT_INFO);
    if (patchFileFormatInfo == nullptr || patchFileFormatInfo->compressionType != XEX_COMPRESSION_DELTA)
    {
        return Result::PatchFileInvalid;
    }

    const auto *patchCompressionInfo = (const Xex2FileNormalCompressionInfo *)(patchFileFormatInfo + 1);
    if ((const uint8_t *)(patchCompressionInfo + 1) > patchBytes + patchBytesSize)
    {
        return Result::PatchFileInvalid;
    }

    if (patchDescriptor->sizeOfTargetHeaders > XexMaxImageSize)
    {
        return Result::PatchFileInvalid;
    }

    if (patchDescriptor->deltaHeadersSourceOffset > xexHeader->headerSize)
    {
        return Result::PatchIncompatible;
    }

    if (patchDescriptor->deltaHeadersSourceSize > (xexHeader->headerSize - patchDescriptor->deltaHeadersSourceOffset))
    {
        return Result::PatchIncompatible;
    }

    if (patchDescriptor->deltaHeadersTargetOffset > patchDescriptor->sizeOfTargetHeaders)
    {
        return Result::PatchIncompatible;
    }

    uint32_t deltaTargetSize = patchDescriptor->sizeOfTargetHeaders - patchDescriptor->deltaHeadersTargetOffset;
    if (patchDescriptor->deltaHeadersSourceSize > deltaTargetSize)
    {
        return Result::PatchIncompatible;
    }

    // Apply patch.
    const uint32_t headerTargetSize = patchDescriptor->sizeOfTargetHeaders;

    // Create the bytes for the new XEX header. Copy over the existing data.
    const uint32_t newXexHeaderSize = std::max(headerTargetSize, xexHeader->headerSize.get());
    outBytes.assign(newXexHeaderSize, 0);
    memcpy(outBytes.data(), xexBytes, xexHeader->headerSize);

    if (patchDescriptor->deltaHeadersSourceOffset > 0)
    {
        memmove(&outBytes[patchDescriptor->deltaHeadersTargetOffset], &outBytes[patchDescriptor->deltaHeadersSourceOffset], patchDescriptor->deltaHeadersSourceSize);
    }

    const size_t headerPatchSize = std::min<size_t>(patchDescriptor->size, patchBytes + patchBytesSize - (const uint8_t *)(&patchDescriptor->info));
    int resultCode = lzxDeltaApplyPatch(&patchDescriptor->info, headerPatchSize, patchCompressionInfo->windowSize, outBytes.data(), outBytes.size());
    if (resultCode != 0)
    {
        return Result::PatchFailed;
    }

    // Make the header the specified size by the patch.
    outBytes.resize(headerTargetSize);
    if (!isXexHeaderInBounds(outBytes.data(), outBytes.size()) || ((const Xex2Header *)(outBytes.data()))->headerSize != headerTargetSize)
    {
        return Result::PatchFailed;
    }

    const Xex2SecurityInfo *originalSecurityInfo = (const Xex2SecurityInfo *)(&xexBytes[xexHeader->securityOffset]);
    const Xex2SecurityInfo *patchSecurityInfo = (const Xex2SecurityInfo *)(&patchBytes[patchHeader->securityOffset]);
    const Xex2SecurityInfo *newSecurityInfo = (const Xex2SecurityInfo *)(&outBytes[((const Xex2Header *)(outBytes.data()))->securityOffset]);
    const size_t newImageSize = newSecurityInfo->imageSize;
    if (originalSecurityInfo->imageSize > XexMaxImageSize)
    {
        return Result::XexFileInvalid;
    }

    if (newImageSize > XexMaxImageSize)
    {
        return Result::PatchFailed;
    }

    // Copy the rest of the data. The base file is decompressed in place, so both images have to fit.
    const size_t baseDataSize = xexBytesSize - xexHeader->headerSize;
    const size_t exeSize = std::max({ newImageSize, size_t(originalSecurityInfo->imageSize), baseDataSize });
    outBytes.resize(headerTargetSize + exeSize);
    newSecurityInfo = (const Xex2SecurityInfo *)(&outBytes[((const Xex2Header *)(outBytes.data()))->securityOffset]);
    uint8_t *outExe = outBytes.data() + headerTargetSize;
    memcpy(outExe, &xexBytes[xexHeader->headerSize], baseDataSize);
    
    // Decrypt the keys and validate that the patch is compatible with the base file.
    constexpr uint32_t KeySize = 16;
    uint8_t decryptedOriginalKey[KeySize];
    uint8_t decryptedNewKey[KeySize];
    uint8_t decryptedPatchKey[KeySize];
    uint8_t decrpytedImageKeySource[KeySize];
    memcpy(decryptedOriginalKey, originalSecurityInfo->aesKey, KeySize);
    memcpy(decryptedNewKey, newSecurityInfo->aesKey, KeySize);
    memcpy(decryptedPatchKey, patchSecurityInfo->aesKey, KeySize);
    memcpy(decrpytedImageKeySource, patchDescriptor->imageKeySource, KeySize);

    AES_ctx aesContext;
    AES_init_ctx_iv(&aesContext, Xex2RetailKey, AESBlankIV);
    AES_CBC_decrypt_buffer(&aesContext, decryptedOriginalKey, KeySize);

    AES_ctx_set_iv(&aesContext, AESBlankIV);
    AES_CBC_decrypt_buffer(&aesContext, decryptedNewKey, KeySize);

    AES_init_ctx_iv(&aesContext, decryptedNewKey, AESBlankIV);
    AES_CBC_decrypt_buffer(&aesContext, decryptedPatchKey, KeySize);

    AES_ctx_set_iv(&aesContext, AESBlankIV);
    AES_CBC_decrypt_buffer(&aesContext, decrpytedImageKeySource, KeySize);

    // Validate the patch's key matches the one from the original XEX.
    if (memcmp(decrpytedImageKeySource, decryptedOriginalKey, KeySize) != 0)
    {
        return Result::PatchIncompatible;
    }

    // Don't process the rest of the patch.
    if (skipData)
    {
        outBytes.resize(headerTargetSize + newImageSize);
        return Result::Success;
    }
    
    // Decrypt base XEX if necessary.
    const auto *fileFormatInfo = getOptHeader<Xex2OptFileFormatInfo>(xexBytes, xexBytesSize, XEX_HEADER_FILE_FORMAT_INFO);
    if (fileFormatInfo == nullptr)
    {
        return Result::XexFileInvalid;
    }

    const size_t formatInfoSize = xexBytes + xexBytesSize - (const uint8_t *)(fileFormatInfo);
    if (fileFormatInfo->encryptionType == XEX_ENCRYPTION_NORMAL)
    {
        AES_init_ctx_iv(&aesContext, decryptedOriginalKey, AESBlankIV);
        AES_CBC_decrypt_buffer(&aesContext, outExe, baseDataSize & ~size_t(AES_BLOCKLEN - 1));
    }
    else if (fileFormatInfo->encryptionType != XEX_ENCRYPTION_NONE)
    {
        return Result::XexFileInvalid;
    }

    // Decompress base XEX if necessary.
    if (fileFormatInfo->compressionType == XEX_COMPRESSION_BASIC)
    {
        if (fileFormatInfo->infoSize < sizeof(Xex2OptFileFormatInfo) || fileFormatInfo->infoSize > formatInfoSize)
        {
            return Result::XexFileInvalid;
        }

        const Xex2FileBasicCompressionBlock *blocks = &((const Xex2FileBasicCompressionInfo*)(fileFormatInfo + 1))->firstBlock;
        const size_t numBlocks = (fileFormatInfo->infoSize - sizeof(Xex2OptFileFormatInfo)) / sizeof(Xex2FileBasicCompressionBlock);
        size_t baseCompressedSize = 0;
        size_t baseImageSize = 0;
        for (size_t i = 0; i < numBlocks; i++) {
            baseCompressedSize += blocks[i].dataSize;
            baseImageSize += size_t(blocks[i].dataSize) + blocks[i].zeroSize;
        }

        if (baseCompressedSize > baseDataSize || baseImageSize > exeSize)
        {
            return Result::XexFileInvalid;
        }
        
        // Reverse iteration allows to perform this decompression in place.
        uint8_t *srcDataCursor = outExe + baseCompressedSize;
        uint8_t *outDataCursor = outExe + baseImageSize;
        for (size_t i = numBlocks; i-- > 0;)
        {
            outDataCursor -= blocks[i].zeroSize;
            memset(outDataCursor, 0, blocks[i].zeroSize);
            outDataCursor -= blocks[i].dataSize;
            srcDataCursor -= blocks[i].dataSize;
            memmove(outDataCursor, srcDataCursor, blocks[i].dataSize);
        }
    }
    else if (fileFormatInfo->compressionType == XEX_COMPRESSION_NORMAL)
    {
        if (sizeof(Xex2OptFileFormatInfo) + sizeof(Xex2FileNormalCompressionInfo) > formatInfoSize)
        {
            return Result::XexFileInvalid;
        }

        // The blocks are copied before decompressing, so the output can overlap them.
        const auto *compressionInfo = (const Xex2FileNormalCompressionInfo *)(fileFormatInfo + 1);
        if (!xexDecompressNormal(*compressionInfo, outExe, baseDataSize, outExe, originalSecurityInfo->imageSize))
        {
            return Result::PatchFailed;
        }
    }
    else if (fileFormatInfo->compressionType == XEX_COMPRESSION_DELTA)
    {
        return Result::XexFileUnsupported;
    }
    else if (fileFormatInfo->compressionType != XEX_COMPRESSION_NONE)
    {
        return Result::XexFileInvalid;
    }

    auto *newFileFormatInfo = const_cast<Xex2OptFileFormatInfo *>(getOptHeader<Xex2OptFileFormatInfo>(outBytes.data(), headerTargetSize, XEX_HEADER_FILE_FORMAT_INFO));
    if (newFileFormatInfo == nullptr)
    {
        return Result::PatchFailed;
    }
    
    // Update the header to indicate no encryption or compression is used.
    newFileFormatInfo->encryptionType = XEX_ENCRYPTION_NONE;
    newFileFormatInfo->compressionType = XEX_COMPRESSION_NONE;

    // Copy and decrypt patch data if necessary.
    std::vector<uint8_t> patchData(patchBytes + patchHeader->headerSize, patchBytes + patchBytesSize);
    if (patchFileFormatInfo->encryptionType == XEX_ENCRYPTION_NORMAL)
    {
        AES_init_ctx_iv(&aesContext, decryptedPatchKey, AESBlankIV);
        AES_CBC_decrypt_buffer(&aesContext, patchData.data(), patchData.size() & ~size_t(AES_BLOCKLEN - 1));
    }
    else if (patchFileFormatInfo->encryptionType != XEX_ENCRYPTION_NONE)
    {
        return Result::PatchFileInvalid;
    }

    if (patchDescriptor->deltaImageSourceOffset > 0)
    {
        if (!isRangeInBounds(patchDescriptor->deltaImageTargetOffset, patchDescriptor->deltaImageSourceSize, exeSize) ||
            !isRangeInBounds(patchDescriptor->deltaImageSourceOffset, patchDescriptor->deltaImageSourceSize, exeSize))
        {
            return Result::PatchFailed;
        }

        memmove(&outExe[patchDescriptor->deltaImageTargetOffset], &outExe[patchDescriptor->deltaImageSourceOffset], patchDescriptor->deltaImageSourceSize);
    }

    static const uint32_t DigestSize = 20;
    uint8_t sha1Digest[DigestSize];
    sha1::SHA1 sha1Context;
    const Xex2CompressedBlockInfo *currentBlock = &patchCompressionInfo->firstBlock;
    const uint8_t *patchDataCursor = patchData.data();
    size_t patchDataRemaining = patchData.size();
    while (currentBlock->blockSize > 0)
    {
        const size_t blockSize = currentBlock->blockSize;
        if (blockSize < sizeof(Xex2CompressedBlockInfo) || blockSize > patchDataRemaining)
        {
            return Result::PatchFailed;
        }

        const Xex2CompressedBlockInfo *nextBlock = (const Xex2CompressedBlockInfo *)(patchDataCursor);

        // Hash and validate the block.
        sha1Context.reset();
        sha1Context.processBytes(patchDataCursor, blockSize);
        sha1Context.finalize(sha1Digest);
        if (memcmp(sha1Digest, currentBlock->blockHash, DigestSize) != 0)
        {
            return Result::PatchFailed;
        }

        // Apply the block's patch data.
        if (lzxDeltaApplyPatch((const Xex2DeltaPatch *)(patchDataCursor + sizeof(Xex2CompressedBlockInfo)), blockSize - sizeof(Xex2CompressedBlockInfo), patchCompressionInfo->windowSize, outExe, exeSize) != 0)
        {
            return Result::PatchFailed;
        }

        patchDataCursor += blockSize;
        patchDataRemaining -= blockSize;
        currentBlock = nextBlock;
    }

    // The base file can be larger than the new image.
    outBytes.resize(headerTargetSize + newImageSize);

    return Result::Success;
}

XexPatcher::Result XexPatcher::apply(const std::filesystem::path &baseXexPath, const std::filesystem::path &patchXexPath, const std::filesystem::path &newXexPath)
{
    MemoryMappedFile baseXexFile(baseXexPath);
    MemoryMappedFile patchFile(patchXexPath);
    if (!baseXexFile.isOpen() || !patchFile.isOpen())
    {
        return Result::FileOpenFailed;
    }

    std::vector<uint8_t> newXexBytes;
    Result result = apply(baseXexFile.data(), baseXexFile.size(), patchFile.data(), patchFile.size(), newXexBytes, false);
    if (result != Result::Success)
    {
        return result;
    }

    std::ofstream newXexFile(newXexPath, std::ios::binary);
    if (!newXexFile.is_open())
    {
        return Result::FileOpenFailed;
    }

    newXexFile.write((const char *)(newXexBytes.data()), newXexBytes.size());
    newXexFile.close();

    if (newXexFile.bad())
    {
        std::filesystem::remove(newXexPath);
        return Result::FileWriteFailed;
    }

    return Result::Success;
}
