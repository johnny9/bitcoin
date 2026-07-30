// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <external_signer_verify.h>

#include <crypto/sha256.h>
#include <pubkey.h>
#include <uint256.h>
#include <univalue.h>
#include <util/readwritefile.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/translation.h>

#include <array>
#include <cstdint>
#include <fstream>
#include <set>
#include <string>
#include <system_error>
#include <vector>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#elif defined(__linux__)
#include <limits.h>
#include <unistd.h>
#endif

namespace {

constexpr char MANIFEST_FILENAME[]{"hwi-manifest.json"};
constexpr char SIGNATURE_FILENAME[]{"hwi-manifest.sig"};
constexpr char HWI_ENTRYPOINT[]{"hwi"};
constexpr uintmax_t MAX_MANIFEST_SIZE{16 * 1024 * 1024};

std::string ExpectedPlatform()
{
#if defined(__APPLE__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "";
#endif
}

std::string ExpectedArchitecture()
{
#if defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#elif (defined(__aarch64__) || defined(__arm64__)) && defined(__APPLE__)
    return "arm64";
#elif defined(__aarch64__)
    return "aarch64";
#else
    return "";
#endif
}

std::optional<fs::path> CurrentExecutablePath()
{
#if defined(__APPLE__)
    std::vector<char> buffer(1024);
    uint32_t size{static_cast<uint32_t>(buffer.size())};
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
        buffer.resize(size);
        if (_NSGetExecutablePath(buffer.data(), &size) != 0) return std::nullopt;
    }
    fs::path path{fs::PathFromString(buffer.data())};
#elif defined(__linux__)
    std::array<char, PATH_MAX + 1> buffer{};
    const ssize_t length{readlink("/proc/self/exe", buffer.data(), buffer.size() - 1)};
    if (length <= 0) return std::nullopt;
    fs::path path{fs::PathFromString(std::string{buffer.data(), static_cast<size_t>(length)})};
#else
    return std::nullopt;
#endif
    std::error_code error;
    fs::path canonical{fs::canonical(path, error)};
    if (error) return path;
    return canonical;
}

bool HashFile(const fs::path& path, std::array<unsigned char, CSHA256::OUTPUT_SIZE>& output)
{
    std::ifstream file{path.std_path(), std::ios::binary};
    if (!file.is_open()) return false;

    CSHA256 hasher;
    std::array<char, 64 * 1024> buffer;
    while (file) {
        file.read(buffer.data(), buffer.size());
        const std::streamsize count{file.gcount()};
        if (count > 0) {
            hasher.Write(reinterpret_cast<const unsigned char*>(buffer.data()), static_cast<size_t>(count));
        }
    }
    if (!file.eof()) return false;
    hasher.Finalize(output.data());
    return true;
}

util::Result<void> ValidateRelativePath(std::string_view name)
{
    if (name.empty() || name.front() == '/' || name.back() == '/' || name.find('\\') != std::string_view::npos) {
        return util::Error{Untranslated("HWI manifest contains a non-canonical path")};
    }
    const fs::path path{fs::PathFromString(std::string{name})};
    if (path.is_absolute() || path.std_path().generic_string() != name) {
        return util::Error{Untranslated("HWI manifest contains a non-canonical path")};
    }
    for (const auto& component : path) {
        if (component == "." || component == "..") {
            return util::Error{Untranslated("HWI manifest contains an unsafe path")};
        }
    }
    return {};
}

util::Result<void> VerifyManifestSignature(
    std::string_view manifest,
    std::string_view signature_hex,
    std::string_view pubkey_hex)
{
    const std::vector<unsigned char> pubkey_bytes{ParseHex(pubkey_hex)};
    const std::vector<unsigned char> signature{ParseHex(util::TrimString(signature_hex))};
    if (pubkey_bytes.size() != XOnlyPubKey::size() || signature.size() != 64) {
        return util::Error{Untranslated("HWI manifest public key or signature has an invalid encoding")};
    }

    std::array<unsigned char, CSHA256::OUTPUT_SIZE> digest;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(manifest.data()), manifest.size())
        .Finalize(digest.data());
    const XOnlyPubKey pubkey{std::span<const unsigned char>{pubkey_bytes}};
    if (!pubkey.IsFullyValid() || !pubkey.VerifySchnorr(uint256{digest}, signature)) {
        return util::Error{Untranslated("HWI manifest signature is not authorized")};
    }
    return {};
}

bool HasExactKeys(const UniValue& object, std::initializer_list<std::string_view> expected)
{
    const auto& keys{object.getKeys()};
    if (keys.size() != expected.size()) return false;
    const std::set<std::string> actual{keys.begin(), keys.end()};
    const std::set<std::string> expected_set{expected.begin(), expected.end()};
    return actual == expected_set;
}

util::Result<void> VerifySymlink(
    const fs::path& bundle_dir,
    const fs::path& path,
    std::string_view expected_target)
{
    std::error_code error;
    const fs::path target{fs::read_symlink(path, error)};
    if (error || target.is_absolute() || target.std_path().generic_string() != expected_target) {
        return util::Error{Untranslated(strprintf("HWI sidecar symlink does not match its manifest: %s", fs::PathToString(path)))};
    }

    const fs::path canonical_bundle{fs::canonical(bundle_dir, error)};
    if (error) return util::Error{Untranslated("Unable to resolve the HWI sidecar directory")};
    const fs::path canonical_target{fs::canonical(path, error)};
    if (error) return util::Error{Untranslated(strprintf("Unable to resolve HWI sidecar symlink: %s", fs::PathToString(path)))};
    const fs::path relative_target{canonical_target.lexically_relative(canonical_bundle)};
    if (relative_target.empty() || *relative_target.begin() == "..") {
        return util::Error{Untranslated(strprintf("HWI sidecar symlink escapes its bundle: %s", fs::PathToString(path)))};
    }
    return {};
}

} // namespace

std::optional<fs::path> FindBundledHwiExecutable()
{
    const auto executable{CurrentExecutablePath()};
    if (!executable) return std::nullopt;

    const fs::path executable_dir{executable->parent_path()};
    const std::array<fs::path, 2> candidates{
        executable_dir / "libexec" / "hwi" / "hwi",
        executable_dir.parent_path() / "libexec" / "hwi" / "hwi",
    };
    for (const fs::path& candidate : candidates) {
        std::error_code error;
        if (fs::is_regular_file(candidate, error) && !error) return candidate;
    }
    return std::nullopt;
}

util::Result<void> VerifyHwiBundle(const fs::path& bundle_dir, std::string_view manifest_pubkey)
{
    if (manifest_pubkey.empty()) {
        return util::Error{Untranslated("No HWI manifest public key was configured at build time")};
    }
    if (ExpectedPlatform().empty() || ExpectedArchitecture().empty()) {
        return util::Error{Untranslated("Signed HWI sidecars are not supported on this target")};
    }

    std::error_code error;
    if (!fs::is_directory(bundle_dir, error) || error) {
        return util::Error{Untranslated("HWI sidecar directory does not exist")};
    }

    const fs::path manifest_path{bundle_dir / MANIFEST_FILENAME};
    const fs::path signature_path{bundle_dir / SIGNATURE_FILENAME};
    for (const fs::path& metadata_path : {manifest_path, signature_path}) {
        const fs::file_status status{fs::symlink_status(metadata_path, error)};
        if (error || status.type() != fs::file_type::regular) {
            return util::Error{Untranslated(strprintf("HWI sidecar metadata is missing or unsafe: %s", fs::PathToString(metadata_path)))};
        }
    }
    if (fs::file_size(manifest_path, error) > MAX_MANIFEST_SIZE || error) {
        return util::Error{Untranslated("HWI sidecar manifest is too large")};
    }

    const auto [manifest_read, manifest_data]{ReadBinaryFile(manifest_path, MAX_MANIFEST_SIZE)};
    const auto [signature_read, signature_data]{ReadBinaryFile(signature_path, 1024)};
    if (!manifest_read || !signature_read) {
        return util::Error{Untranslated("Unable to read HWI sidecar metadata")};
    }
    if (auto verified{VerifyManifestSignature(manifest_data, signature_data, manifest_pubkey)}; !verified) {
        return verified;
    }

    UniValue manifest;
    try {
        if (!manifest.read(manifest_data) || !manifest.isObject()) {
            return util::Error{Untranslated("HWI sidecar manifest is not a JSON object")};
        }
        const UniValue& format{manifest.find_value("format")};
        const UniValue& platform{manifest.find_value("platform")};
        const UniValue& architecture{manifest.find_value("architecture")};
        const UniValue& entrypoint{manifest.find_value("entrypoint")};
        const UniValue& hwi_version{manifest.find_value("hwi_version")};
        const UniValue& files{manifest.find_value("files")};
        if (!HasExactKeys(manifest, {"architecture", "entrypoint", "files", "format", "hwi_version", "platform"}) ||
            !format.isNum() || format.getInt<int>() != 1 ||
            !platform.isStr() || !architecture.isStr() ||
            !entrypoint.isStr() || entrypoint.get_str() != HWI_ENTRYPOINT ||
            !hwi_version.isStr() || hwi_version.get_str().empty() ||
            !files.isArray()) {
            return util::Error{Untranslated("HWI sidecar manifest has an invalid schema")};
        }
        if (platform.get_str() != ExpectedPlatform() || architecture.get_str() != ExpectedArchitecture()) {
            return util::Error{Untranslated("HWI sidecar manifest targets a different platform or architecture")};
        }

        std::set<std::string> expected_paths;
        for (const UniValue& entry : files.getValues()) {
            if (!entry.isObject()) return util::Error{Untranslated("HWI sidecar manifest contains an invalid file entry")};
            const UniValue& path_value{entry.find_value("path")};
            const UniValue& type_value{entry.find_value("type")};
            if (!path_value.isStr() || !type_value.isStr()) {
                return util::Error{Untranslated("HWI sidecar manifest contains an invalid file entry")};
            }
            const std::string path_name{path_value.get_str()};
            if (auto valid_path{ValidateRelativePath(path_name)}; !valid_path) return valid_path;
            if (path_name == MANIFEST_FILENAME || path_name == SIGNATURE_FILENAME || !expected_paths.insert(path_name).second) {
                return util::Error{Untranslated("HWI sidecar manifest contains a reserved or duplicate path")};
            }

            const fs::path path{bundle_dir / fs::PathFromString(path_name)};
            const fs::file_status status{fs::symlink_status(path, error)};
            if (error) return util::Error{Untranslated(strprintf("Unable to inspect HWI sidecar file: %s", path_name))};

            const std::string type{type_value.get_str()};
            if (type == "file") {
                const UniValue& size_value{entry.find_value("size")};
                const UniValue& hash_value{entry.find_value("sha256")};
                if (!HasExactKeys(entry, {"path", "sha256", "size", "type"}) ||
                    status.type() != fs::file_type::regular || !size_value.isNum() || !hash_value.isStr()) {
                    return util::Error{Untranslated(strprintf("HWI sidecar file does not match its manifest: %s", path_name))};
                }
                if (fs::file_size(path, error) != size_value.getInt<uint64_t>() || error) {
                    return util::Error{Untranslated(strprintf("HWI sidecar file size does not match its manifest: %s", path_name))};
                }
                std::array<unsigned char, CSHA256::OUTPUT_SIZE> digest;
                if (!HashFile(path, digest) || hash_value.get_str() != HexStr(digest)) {
                    return util::Error{Untranslated(strprintf("HWI sidecar file hash does not match its manifest: %s", path_name))};
                }
            } else if (type == "symlink") {
                const UniValue& target_value{entry.find_value("target")};
                if (!HasExactKeys(entry, {"path", "target", "type"}) ||
                    status.type() != fs::file_type::symlink || !target_value.isStr()) {
                    return util::Error{Untranslated(strprintf("HWI sidecar symlink does not match its manifest: %s", path_name))};
                }
                if (auto verified{VerifySymlink(bundle_dir, path, target_value.get_str())}; !verified) return verified;
            } else {
                return util::Error{Untranslated("HWI sidecar manifest contains an unsupported entry type")};
            }
        }

        std::set<std::string> actual_paths;
        for (auto iterator = fs::recursive_directory_iterator(bundle_dir, error);
             iterator != fs::recursive_directory_iterator();
             iterator.increment(error)) {
            if (error) return util::Error{Untranslated("Unable to enumerate the HWI sidecar directory")};
            const fs::file_status status{iterator->symlink_status(error)};
            if (error) return util::Error{Untranslated("Unable to inspect an HWI sidecar directory entry")};
            if (status.type() == fs::file_type::directory) continue;
            if (status.type() != fs::file_type::regular && status.type() != fs::file_type::symlink) {
                return util::Error{Untranslated("HWI sidecar contains an unsupported filesystem entry")};
            }
            const fs::path relative{iterator->path().lexically_relative(bundle_dir)};
            const std::string relative_name{relative.std_path().generic_string()};
            if (relative_name == MANIFEST_FILENAME || relative_name == SIGNATURE_FILENAME) continue;
            actual_paths.insert(relative_name);
        }
        if (error) return util::Error{Untranslated("Unable to enumerate the HWI sidecar directory")};
        if (actual_paths != expected_paths) {
            return util::Error{Untranslated("HWI sidecar contains missing or unlisted files")};
        }
    } catch (const std::exception& exception) {
        return util::Error{Untranslated(strprintf("Unable to parse HWI sidecar manifest: %s", exception.what()))};
    }
    return {};
}

util::Result<void> VerifySignedExternalSignerCommand(
    const std::vector<std::string>& command,
    std::string_view manifest_pubkey)
{
    if (command.size() != 1) {
        return util::Error{Untranslated("Signed external signer policy requires exactly one executable path")};
    }
    const fs::path executable{fs::PathFromString(command.front())};
    if (!executable.is_absolute() || executable != executable.lexically_normal() || executable.filename() != HWI_ENTRYPOINT) {
        return util::Error{Untranslated("Signed external signer policy requires an absolute path to an hwi executable")};
    }
    return VerifyHwiBundle(executable.parent_path(), manifest_pubkey);
}
