// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <node/utreexo/proof_store.h>

#include <flatfile.h>
#include <hash.h>
#include <streams.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/syserror.h>

#include <cerrno>
#include <cstdio>
#include <limits>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace node::utreexo {

ProofStore::ProofStore(const fs::path& path)
    : m_path{path}, m_files{path, "upr", FILE_CHUNK_SIZE}
{
    fs::create_directories(m_path);
}

util::Expected<void, std::string> ProofStore::Recover(const FlatFilePos& committed_pos)
{
    if (committed_pos.IsNull() || committed_pos.nFile < 0) {
        return util::Unexpected{std::string{"invalid committed Utreexo proof position"}};
    }

    // The current file may contain preallocation or a record written before a
    // failed BaseIndex commit. Truncate it to the last position jointly
    // committed by the index database.
    if (fs::exists(m_files.FileName(FlatFilePos{committed_pos.nFile, 0})) &&
        !m_files.Flush(committed_pos, /*finalize=*/true)) {
        return util::Unexpected{std::string{"cannot truncate Utreexo proof store"}};
    }

    // A crash during file rotation can leave later files that have no durable
    // index entries. They are never valid beyond the committed append cursor.
    for (int32_t file{committed_pos.nFile + 1};; ++file) {
        const fs::path path{m_files.FileName(FlatFilePos{file, 0})};
        if (!fs::exists(path)) break;
        std::error_code error;
        fs::remove(path, error);
        if (error) {
            return util::Unexpected{std::string{"cannot remove uncommitted Utreexo proof file: "} +
                                    error.message()};
        }
    }

    m_next_pos = committed_pos;
    return {};
}

util::Expected<ProofDiskPosition, std::string> ProofStore::Write(
    std::span<const unsigned char> payload)
{
    try {
        if (payload.size() > MAX_PAYLOAD_SIZE ||
            payload.size() > std::numeric_limits<uint32_t>::max()) {
            return util::Unexpected{std::string{"Utreexo proof payload is too large"}};
        }
        const uint32_t payload_size{static_cast<uint32_t>(payload.size())};
        const uint32_t record_size{RECORD_OVERHEAD + payload_size};

        if (m_next_pos.nPos != 0 && m_next_pos.nPos + record_size > FILE_MAX_SIZE) {
            if (!m_files.Flush(m_next_pos, /*finalize=*/true)) {
                return util::Unexpected{std::string{"cannot finalize Utreexo proof file"}};
            }
            ++m_next_pos.nFile;
            m_next_pos.nPos = 0;
        }

        bool out_of_space{false};
        m_files.Allocate(m_next_pos, record_size, out_of_space);
        if (out_of_space) return util::Unexpected{std::string{"out of disk space for Utreexo proofs"}};

        const ProofDiskPosition result{.file_pos = m_next_pos, .payload_size = payload_size};
        AutoFile file{m_files.Open(m_next_pos)};
        if (file.IsNull()) return util::Unexpected{std::string{"cannot open Utreexo proof file"}};

        const uint256 checksum{::Hash(payload)};
        file << RECORD_MAGIC << payload_size;
        if (!payload.empty()) file.write(std::as_bytes(payload));
        file << checksum;
        if (file.fclose() != 0) {
            return util::Unexpected{std::string{"cannot close Utreexo proof file: "} +
                                    SysErrorString(errno)};
        }

        m_next_pos.nPos += record_size;
        return result;
    } catch (const std::exception& error) {
        return util::Unexpected{std::string{"cannot write Utreexo proof: "} + error.what()};
    }
}

util::Expected<std::vector<unsigned char>, std::string> ProofStore::Read(
    const ProofDiskPosition& position) const
{
    try {
        if (position.file_pos.IsNull() || position.payload_size > MAX_PAYLOAD_SIZE) {
            return util::Unexpected{std::string{"invalid Utreexo proof position"}};
        }

        AutoFile file{m_files.Open(position.file_pos, /*read_only=*/true)};
        if (file.IsNull()) return util::Unexpected{std::string{"cannot open Utreexo proof file"}};

        uint32_t magic;
        uint32_t payload_size;
        file >> magic >> payload_size;
        if (magic != RECORD_MAGIC || payload_size != position.payload_size ||
            payload_size > MAX_PAYLOAD_SIZE) {
            return util::Unexpected{std::string{"invalid Utreexo proof record header"}};
        }

        std::vector<unsigned char> payload(payload_size);
        if (!payload.empty()) file.read(std::as_writable_bytes(std::span{payload}));
        uint256 expected_checksum;
        file >> expected_checksum;
        if (::Hash(payload) != expected_checksum) {
            return util::Unexpected{std::string{"Utreexo proof checksum mismatch"}};
        }
        return payload;
    } catch (const std::exception& error) {
        return util::Unexpected{std::string{"cannot read Utreexo proof: "} + error.what()};
    }
}

util::Expected<void, std::string> ProofStore::Commit()
{
    if (!fs::exists(m_files.FileName(FlatFilePos{m_next_pos.nFile, 0}))) return {};
    if (!m_files.Flush(m_next_pos)) {
        return util::Unexpected{std::string{"cannot commit Utreexo proof store"}};
    }
    return {};
}

uint64_t ProofStore::DiskUsage() const
{
    uint64_t total{0};
    for (int32_t file{0};; ++file) {
        const fs::path path{m_files.FileName(FlatFilePos{file, 0})};
        if (!fs::exists(path)) break;
        std::error_code error;
        const uintmax_t size{fs::file_size(path, error)};
        if (error) break;
        total += size;
    }
    return total;
}

} // namespace node::utreexo
