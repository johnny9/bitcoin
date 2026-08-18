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

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace node::utreexo {
namespace {

std::optional<int32_t> ProofFileNumber(const fs::path& path)
{
    const std::string name{path.filename().string()};
    constexpr std::string_view prefix{"upr"};
    constexpr std::string_view suffix{".dat"};
    if (!name.starts_with(prefix) || !name.ends_with(suffix) ||
        name.size() <= prefix.size() + suffix.size()) {
        return std::nullopt;
    }

    const std::string_view number{name.data() + prefix.size(),
                                  name.size() - prefix.size() - suffix.size()};
    if (!std::ranges::all_of(number, [](char ch) { return ch >= '0' && ch <= '9'; })) {
        return std::nullopt;
    }
    int32_t result;
    const auto [end, error]{std::from_chars(number.data(), number.data() + number.size(), result)};
    if (error != std::errc{} || end != number.data() + number.size() || result < 0) {
        return std::nullopt;
    }
    return result;
}

} // namespace

ProofStore::ProofStore(const fs::path& path)
    : m_path{path}, m_files{path, "upr", FILE_CHUNK_SIZE}
{
    fs::create_directories(m_path);
}

util::Expected<void, std::string> ProofStore::Wipe(const fs::path& path)
{
    if (!fs::exists(path)) return {};
    try {
        for (const fs::directory_entry& entry : fs::directory_iterator{path}) {
            if (!ProofFileNumber(entry.path())) continue;
            std::error_code error;
            if (!entry.is_regular_file(error) || error) {
                if (error) {
                    return util::Unexpected{std::string{"cannot inspect Utreexo proof file: "} +
                                            error.message()};
                }
                continue;
            }
            fs::remove(entry.path(), error);
            if (error) {
                return util::Unexpected{std::string{"cannot remove Utreexo proof file: "} +
                                        error.message()};
            }
        }
        return {};
    } catch (const std::exception& error) {
        return util::Unexpected{std::string{"cannot wipe Utreexo proof store: "} + error.what()};
    }
}

util::Expected<void, std::string> ProofStore::Recover(const FlatFilePos& committed_pos)
{
    if (committed_pos.IsNull() || committed_pos.nFile < 0 ||
        committed_pos.nPos > FILE_MAX_SIZE) {
        return util::Unexpected{std::string{"invalid committed Utreexo proof position"}};
    }

    // The current file may contain preallocation or a record written before a
    // failed BaseIndex commit. Truncate it to the last position jointly
    // committed by the index database.
    const fs::path committed_path{m_files.FileName(FlatFilePos{committed_pos.nFile, 0})};
    if (committed_pos.nPos != 0) {
        std::error_code error;
        const uintmax_t size{fs::file_size(committed_path, error)};
        if (error || size < committed_pos.nPos) {
            return util::Unexpected{std::string{"committed Utreexo proof file is missing or truncated"}};
        }
    }
    if (fs::exists(committed_path) && !m_files.Flush(committed_pos, /*finalize=*/true)) {
        return util::Unexpected{std::string{"cannot truncate Utreexo proof store"}};
    }

    // A crash during file rotation can leave later files that have no durable
    // index entries. They are never valid beyond the committed append cursor.
    // Scan the directory rather than stopping at the first numbering gap.
    for (const fs::directory_entry& entry : fs::directory_iterator{m_path}) {
        const std::optional<int32_t> file{ProofFileNumber(entry.path())};
        if (!file || *file <= committed_pos.nFile) continue;
        std::error_code error;
        fs::remove(entry.path(), error);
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
        const uint64_t record_end{static_cast<uint64_t>(position.file_pos.nPos) +
                                  RECORD_OVERHEAD + position.payload_size};
        if (position.file_pos.IsNull() || position.file_pos.nFile < 0 ||
            position.file_pos.nPos > FILE_MAX_SIZE ||
            position.payload_size > MAX_PAYLOAD_SIZE || record_end > FILE_MAX_SIZE) {
            return util::Unexpected{std::string{"invalid Utreexo proof position"}};
        }

        const fs::path path{m_files.FileName(FlatFilePos{position.file_pos.nFile, 0})};
        std::error_code error;
        const uintmax_t size{fs::file_size(path, error)};
        if (error || size < record_end) {
            return util::Unexpected{std::string{"Utreexo proof record is missing or truncated"}};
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
