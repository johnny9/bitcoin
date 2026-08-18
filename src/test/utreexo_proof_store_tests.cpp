// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <node/utreexo/proof_store.h>
#include <test/util/setup_common.h>
#include <util/fs.h>

#include <cstdio>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(utreexo_proof_store_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(round_trip_and_recover_uncommitted_tail)
{
    const fs::path path{m_path_root / "proof_store"};
    const std::vector<unsigned char> first{0x00, 0x01, 0xfe, 0xff};
    const std::vector<unsigned char> second{0xaa, 0xbb, 0xcc};

    node::utreexo::ProofDiskPosition first_position;
    node::utreexo::ProofDiskPosition second_position;
    FlatFilePos committed_position;
    {
        node::utreexo::ProofStore store{path};
        BOOST_REQUIRE(store.Recover(FlatFilePos{0, 0}).has_value());
        const auto write_first{store.Write(first)};
        BOOST_REQUIRE(write_first.has_value());
        first_position = *write_first;
        committed_position = store.GetNextPosition();
        BOOST_REQUIRE(store.Commit().has_value());

        const auto write_second{store.Write(second)};
        BOOST_REQUIRE(write_second.has_value());
        second_position = *write_second;
        const auto read_second{store.Read(second_position)};
        BOOST_REQUIRE(read_second.has_value());
        BOOST_CHECK(*read_second == second);
    }

    node::utreexo::ProofStore recovered{path};
    BOOST_REQUIRE(recovered.Recover(committed_position).has_value());
    const auto read_first{recovered.Read(first_position)};
    BOOST_REQUIRE(read_first.has_value());
    BOOST_CHECK(*read_first == first);
    BOOST_CHECK(!recovered.Read(second_position).has_value());
    BOOST_CHECK(recovered.GetNextPosition() == committed_position);
}

BOOST_AUTO_TEST_CASE(reject_corrupt_payload)
{
    const fs::path path{m_path_root / "corrupt_proof_store"};
    node::utreexo::ProofStore store{path};
    BOOST_REQUIRE(store.Recover(FlatFilePos{0, 0}).has_value());
    const std::vector<unsigned char> payload{0x10, 0x20, 0x30};
    const auto position{store.Write(payload)};
    BOOST_REQUIRE(position.has_value());
    BOOST_REQUIRE(store.Commit().has_value());

    const fs::path file_path{path / "upr00000.dat"};
    FILE* file{fsbridge::fopen(file_path, "r+b")};
    BOOST_REQUIRE(file != nullptr);
    BOOST_REQUIRE_EQUAL(std::fseek(file, position->file_pos.nPos + 8, SEEK_SET), 0);
    const unsigned char corrupt{0xff};
    BOOST_REQUIRE_EQUAL(std::fwrite(&corrupt, 1, 1, file), 1U);
    BOOST_REQUIRE_EQUAL(std::fclose(file), 0);

    const auto result{store.Read(*position)};
    BOOST_CHECK(!result.has_value());
    BOOST_CHECK_EQUAL(result.error(), "Utreexo proof checksum mismatch");
}

BOOST_AUTO_TEST_CASE(reject_invalid_positions_and_oversized_payload)
{
    node::utreexo::ProofStore store{m_path_root / "invalid_proof_store"};
    BOOST_CHECK(!store.Recover(FlatFilePos{}).has_value());
    BOOST_REQUIRE(store.Recover(FlatFilePos{0, 0}).has_value());

    const node::utreexo::ProofDiskPosition invalid{
        .file_pos = FlatFilePos{},
        .payload_size = 0,
    };
    BOOST_CHECK(!store.Read(invalid).has_value());

    const std::vector<unsigned char> oversized(
        node::utreexo::ProofStore::MAX_PAYLOAD_SIZE + 1, 0);
    BOOST_CHECK(!store.Write(oversized).has_value());
}

BOOST_AUTO_TEST_CASE(recover_rejects_truncated_committed_data)
{
    const fs::path path{m_path_root / "truncated_committed_proof_store"};
    node::utreexo::ProofStore store{path};
    BOOST_REQUIRE(store.Recover(FlatFilePos{0, 0}).has_value());
    const auto position{store.Write(std::vector<unsigned char>{0x01, 0x02, 0x03})};
    BOOST_REQUIRE(position.has_value());
    BOOST_REQUIRE(store.Commit().has_value());

    std::error_code error;
    fs::resize_file(path / "upr00000.dat", store.GetNextPosition().nPos - 1, error);
    BOOST_REQUIRE(!error);

    node::utreexo::ProofStore recovered{path};
    const auto result{recovered.Recover(store.GetNextPosition())};
    BOOST_CHECK(!result.has_value());
    BOOST_CHECK_EQUAL(result.error(), "committed Utreexo proof file is missing or truncated");
}

BOOST_AUTO_TEST_CASE(recover_removes_all_later_files_across_gaps)
{
    const fs::path path{m_path_root / "gapped_proof_store"};
    node::utreexo::ProofStore store{path};
    BOOST_REQUIRE(store.Recover(FlatFilePos{0, 0}).has_value());

    for (const char* name : {"upr00001.dat", "upr00003.dat", "unrelated.dat"}) {
        FILE* file{fsbridge::fopen(path / name, "wb")};
        BOOST_REQUIRE(file != nullptr);
        BOOST_REQUIRE_EQUAL(std::fputc(0, file), 0);
        BOOST_REQUIRE_EQUAL(std::fclose(file), 0);
    }

    BOOST_REQUIRE(store.Recover(FlatFilePos{0, 0}).has_value());
    BOOST_CHECK(!fs::exists(path / "upr00001.dat"));
    BOOST_CHECK(!fs::exists(path / "upr00003.dat"));
    BOOST_CHECK(fs::exists(path / "unrelated.dat"));
}

BOOST_AUTO_TEST_CASE(wipe_removes_only_proof_files)
{
    const fs::path path{m_path_root / "wipe_proof_store"};
    node::utreexo::ProofStore store{path};
    BOOST_REQUIRE(store.Recover(FlatFilePos{0, 0}).has_value());
    BOOST_REQUIRE(store.Write(std::vector<unsigned char>{0x01, 0x02, 0x03}).has_value());
    BOOST_REQUIRE(store.Commit().has_value());

    for (const char* name : {"upr00003.dat", "unrelated.dat"}) {
        FILE* file{fsbridge::fopen(path / name, "wb")};
        BOOST_REQUIRE(file != nullptr);
        BOOST_REQUIRE_EQUAL(std::fputc(0, file), 0);
        BOOST_REQUIRE_EQUAL(std::fclose(file), 0);
    }

    BOOST_REQUIRE(node::utreexo::ProofStore::Wipe(path).has_value());
    BOOST_CHECK(!fs::exists(path / "upr00000.dat"));
    BOOST_CHECK(!fs::exists(path / "upr00003.dat"));
    BOOST_CHECK(fs::exists(path / "unrelated.dat"));
}

BOOST_AUTO_TEST_SUITE_END()
