// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_EXTERNAL_SIGNER_VERIFY_H
#define BITCOIN_EXTERNAL_SIGNER_VERIFY_H

#include <util/fs.h>
#include <util/result.h>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

//! Locate an HWI sidecar installed relative to the current executable.
std::optional<fs::path> FindBundledHwiExecutable();

//! Verify the signature and complete contents of an HWI sidecar directory.
util::Result<void> VerifyHwiBundle(const fs::path& bundle_dir, std::string_view manifest_pubkey);

//! Verify that a signer command consists only of an absolute executable path
//! contained in an authorized HWI sidecar bundle.
util::Result<void> VerifySignedExternalSignerCommand(
    const std::vector<std::string>& command,
    std::string_view manifest_pubkey);

#endif // BITCOIN_EXTERNAL_SIGNER_VERIFY_H
