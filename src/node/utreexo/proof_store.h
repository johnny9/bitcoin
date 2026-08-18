// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#ifndef BITCOIN_NODE_UTREEXO_PROOF_STORE_H
#define BITCOIN_NODE_UTREEXO_PROOF_STORE_H

#include <flatfile.h>
#include <serialize.h>
#include <uint256.h>
#include <util/expected.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace node::utreexo {

struct ProofDiskPosition {
    FlatFilePos file_pos;
    uint32_t payload_size{0};

    SERIALIZE_METHODS(ProofDiskPosition, obj) { READWRITE(obj.file_pos, obj.payload_size); }
};

/**
 * Append-only storage for historical block proofs.
 *
 * The small block-hash-to-position index is kept by UtreexoIndex. This store
 * only owns the large payload files and a next-write position supplied by the
 * index's durable commit marker.
 */
class ProofStore
{
public:
    static constexpr uint32_t MAX_PAYLOAD_SIZE{64U * 1024U * 1024U};

    explicit ProofStore(const fs::path& path);

    /** Remove every recognized proof data file while preserving unrelated files. */
    static util::Expected<void, std::string> Wipe(const fs::path& path);

    /** Truncate uncommitted tail data and resume at the committed position. */
    util::Expected<void, std::string> Recover(const FlatFilePos& committed_pos);

    /** Append one checksummed record, returning its stable disk location. */
    util::Expected<ProofDiskPosition, std::string> Write(std::span<const unsigned char> payload);

    /** Read and authenticate one record. */
    util::Expected<std::vector<unsigned char>, std::string> Read(
        const ProofDiskPosition& position) const;

    /** Flush every record before GetNextPosition() to durable storage. */
    util::Expected<void, std::string> Commit();

    const FlatFilePos& GetNextPosition() const { return m_next_pos; }
    uint64_t DiskUsage() const;

private:
    static constexpr uint32_t FILE_MAX_SIZE{128U * 1024U * 1024U};
    static constexpr uint32_t FILE_CHUNK_SIZE{16U * 1024U * 1024U};
    static constexpr uint32_t RECORD_MAGIC{0x46525055}; // "UPRF" in little endian
    static constexpr uint32_t RECORD_OVERHEAD{sizeof(uint32_t) * 2 + uint256::size()};

    fs::path m_path;
    FlatFileSeq m_files;
    FlatFilePos m_next_pos{0, 0};
};

} // namespace node::utreexo

#endif // BITCOIN_NODE_UTREEXO_PROOF_STORE_H
