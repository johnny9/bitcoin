// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/sha256.h>
#include <external_signer_verify.h>
#include <key.h>
#include <pubkey.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/readwritefile.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <string>

namespace {

std::string Platform()
{
#if defined(__APPLE__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "";
#endif
}

std::string Architecture()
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

std::array<unsigned char, CSHA256::OUTPUT_SIZE> Sha256(std::string_view data)
{
    std::array<unsigned char, CSHA256::OUTPUT_SIZE> digest;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(data.data()), data.size())
        .Finalize(digest.data());
    return digest;
}

CKey PrivateKey(unsigned char value)
{
    std::array<unsigned char, 32> secret{};
    secret.back() = value;
    CKey key;
    key.Set(secret.begin(), secret.end(), true);
    return key;
}

std::string PublicKeyHex(const CKey& key)
{
    return HexStr(XOnlyPubKey{key.GetPubKey()});
}

std::string WriteSignedBundle(
    const fs::path& bundle,
    const CKey& key,
    const std::string& platform = Platform(),
    const std::string& architecture = Architecture(),
    const std::string& entrypoint = "hwi",
    const std::string& hwi_version = "3.2.0",
    const std::string& extra_field = "")
{
    fs::create_directories(bundle / "_internal");
    BOOST_REQUIRE(WriteBinaryFile(bundle / "hwi", "executable"));
    BOOST_REQUIRE(WriteBinaryFile(bundle / "_internal" / "module.pyz", "module"));

    const std::string manifest{
        strprintf(
            "{\"architecture\":\"%s\",\"entrypoint\":\"%s\",\"files\":["
            "{\"path\":\"_internal/module.pyz\",\"sha256\":\"%s\",\"size\":6,\"type\":\"file\"},"
            "{\"path\":\"hwi\",\"sha256\":\"%s\",\"size\":10,\"type\":\"file\"}"
            "],\"format\":1,\"hwi_version\":\"%s\",\"platform\":\"%s\"%s}\n",
            architecture,
            entrypoint,
            HexStr(Sha256("module")),
            HexStr(Sha256("executable")),
            hwi_version,
            platform,
            extra_field)};
    BOOST_REQUIRE(WriteBinaryFile(bundle / "hwi-manifest.json", manifest));

    std::array<unsigned char, 64> signature;
    BOOST_REQUIRE(key.SignSchnorr(uint256{Sha256(manifest)}, signature, nullptr, uint256{}));
    BOOST_REQUIRE(WriteBinaryFile(bundle / "hwi-manifest.sig", HexStr(signature) + "\n"));
    return manifest;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(external_signer_verify_tests, BasicTestingSetup)

#if defined(__linux__) || defined(__APPLE__)

BOOST_AUTO_TEST_CASE(valid_and_tampered_bundles)
{
    const fs::path bundle{m_path_root / "hwi_bundle"};
    const CKey signing_key{PrivateKey(1)};
    WriteSignedBundle(bundle, signing_key);

    auto verified{VerifyHwiBundle(bundle, PublicKeyHex(signing_key))};
    BOOST_REQUIRE_MESSAGE(verified, util::ErrorString(verified).original);

    BOOST_REQUIRE(WriteBinaryFile(bundle / "_internal" / "module.pyz", "tampered"));
    auto tampered{VerifyHwiBundle(bundle, PublicKeyHex(signing_key))};
    BOOST_CHECK(!tampered);
    BOOST_CHECK(util::ErrorString(tampered).original.find("size does not match") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(rejects_unknown_key_and_extra_file)
{
    const fs::path bundle{m_path_root / "hwi_bundle_extra"};
    const CKey signing_key{PrivateKey(1)};
    const CKey unknown_key{PrivateKey(2)};
    WriteSignedBundle(bundle, signing_key);

    auto unknown{VerifyHwiBundle(bundle, PublicKeyHex(unknown_key))};
    BOOST_CHECK(!unknown);
    BOOST_CHECK(util::ErrorString(unknown).original.find("not authorized") != std::string::npos);

    BOOST_REQUIRE(WriteBinaryFile(bundle / "_internal" / "unlisted.py", "unlisted"));
    auto extra{VerifyHwiBundle(bundle, PublicKeyHex(signing_key))};
    BOOST_CHECK(!extra);
    BOOST_CHECK(util::ErrorString(extra).original.find("unlisted files") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(rejects_non_absolute_or_composite_commands)
{
    const std::string pubkey{PublicKeyHex(PrivateKey(1))};
    BOOST_CHECK(!VerifySignedExternalSignerCommand({"hwi"}, pubkey));
    BOOST_CHECK(!VerifySignedExternalSignerCommand({"/tmp/hwi", "--unsafe"}, pubkey));
    BOOST_CHECK(!VerifySignedExternalSignerCommand({"/tmp/../tmp/hwi"}, pubkey));
}

BOOST_AUTO_TEST_CASE(rejects_wrong_target_and_manifest_schema)
{
    const CKey signing_key{PrivateKey(1)};
    const std::string pubkey{PublicKeyHex(signing_key)};

    const fs::path wrong_target{m_path_root / "hwi_wrong_target"};
    WriteSignedBundle(wrong_target, signing_key, "unsupported", Architecture());
    auto target_result{VerifyHwiBundle(wrong_target, pubkey)};
    BOOST_CHECK(!target_result);
    BOOST_CHECK(util::ErrorString(target_result).original.find("different platform or architecture") != std::string::npos);

    const fs::path wrong_entrypoint{m_path_root / "hwi_wrong_entrypoint"};
    WriteSignedBundle(wrong_entrypoint, signing_key, Platform(), Architecture(), "python");
    auto entrypoint_result{VerifyHwiBundle(wrong_entrypoint, pubkey)};
    BOOST_CHECK(!entrypoint_result);
    BOOST_CHECK(util::ErrorString(entrypoint_result).original.find("invalid schema") != std::string::npos);

    const fs::path empty_version{m_path_root / "hwi_empty_version"};
    WriteSignedBundle(empty_version, signing_key, Platform(), Architecture(), "hwi", "");
    auto version_result{VerifyHwiBundle(empty_version, pubkey)};
    BOOST_CHECK(!version_result);
    BOOST_CHECK(util::ErrorString(version_result).original.find("invalid schema") != std::string::npos);

    const fs::path extended_schema{m_path_root / "hwi_extended_schema"};
    WriteSignedBundle(extended_schema, signing_key, Platform(), Architecture(), "hwi", "3.2.0", ",\"unexpected\":true");
    auto schema_result{VerifyHwiBundle(extended_schema, pubkey)};
    BOOST_CHECK(!schema_result);
    BOOST_CHECK(util::ErrorString(schema_result).original.find("invalid schema") != std::string::npos);

    const fs::path duplicate_key{m_path_root / "hwi_duplicate_key"};
    WriteSignedBundle(duplicate_key, signing_key, Platform(), Architecture(), "hwi", "3.2.0", ",\"platform\":\"duplicate\"");
    auto duplicate_result{VerifyHwiBundle(duplicate_key, pubkey)};
    BOOST_CHECK(!duplicate_result);
    BOOST_CHECK(util::ErrorString(duplicate_result).original.find("invalid schema") != std::string::npos);
}

#endif // defined(__linux__) || defined(__APPLE__)

BOOST_AUTO_TEST_SUITE_END()
