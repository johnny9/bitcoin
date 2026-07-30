// Copyright (c) 2018-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <external_signer.h>

#include <chainparams.h>
#include <common/args.h>
#include <common/run_command.h>
#include <core_io.h>
#include <external_signer_verify.h>
#include <psbt.h>
#include <util/strencodings.h>
#include <util/subprocess.h>
#include <util/translation.h>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::vector<std::string> SplitSignerCommand(const std::string& command)
{
    const auto bundled{FindBundledHwiExecutable()};
    if (bundled && command == fs::PathToString(*bundled)) {
        return {command};
    }
    return subprocess::util::split(command);
}

void VerifySignerCommand(const std::vector<std::string>& command)
{
    const std::string default_policy{std::string{HWI_MANIFEST_PUBKEY}.empty() ? "any" : "signed"};
    const std::string policy{gArgs.GetArg("-signerpolicy", default_policy)};
    if (policy == "any") {
        const auto bundled{FindBundledHwiExecutable()};
        if (!bundled || command != std::vector<std::string>{fs::PathToString(*bundled)}) return;
    } else if (policy != "signed") {
        throw std::runtime_error(strprintf("Unknown external signer policy: %s", policy));
    }
    auto verified{VerifySignedExternalSignerCommand(command, HWI_MANIFEST_PUBKEY)};
    if (!verified) {
        throw std::runtime_error(util::ErrorString(verified).original);
    }
}

UniValue RunExternalSignerCommand(
    const std::vector<std::string>& base_command,
    const std::vector<std::string>& arguments,
    const std::string& input = "")
{
    VerifySignerCommand(base_command);
    return RunCommandParseJSON(Cat(base_command, arguments), input);
}

} // namespace

std::string GetExternalSignerCommand()
{
    const std::string policy{gArgs.GetArg("-signerpolicy", IsBundledHwiEnabled() ? "signed" : "any")};
    if (IsBundledHwiEnabled() && policy != "any") {
        const auto bundled{FindBundledHwiExecutable()};
        return bundled ? fs::PathToString(*bundled) : std::string{};
    }
    const std::string configured{gArgs.GetArg("-signer", "")};
    if (!configured.empty()) return configured;
    if (!IsBundledHwiEnabled()) return {};
    const auto bundled{FindBundledHwiExecutable()};
    return bundled ? fs::PathToString(*bundled) : std::string{};
}

bool IsBundledHwiEnabled()
{
    return !std::string{HWI_MANIFEST_PUBKEY}.empty();
}

bool IsUsingBundledHwi()
{
    if (!IsBundledHwiEnabled()) return false;
    const auto bundled{FindBundledHwiExecutable()};
    return bundled && GetExternalSignerCommand() == fs::PathToString(*bundled);
}

util::Result<void> VerifyBundledHwi()
{
    if (!IsBundledHwiEnabled()) {
        return util::Error{Untranslated("This application was not built with a bundled HWI public key")};
    }
    const auto executable{FindBundledHwiExecutable()};
    if (!executable) {
        return util::Error{Untranslated("The bundled HWI executable was not found")};
    }
    return VerifyHwiBundle(executable->parent_path(), HWI_MANIFEST_PUBKEY);
}

ExternalSigner::ExternalSigner(std::vector<std::string> command, std::string chain, std::string fingerprint, std::string name)
    : m_command{std::move(command)}, m_chain{std::move(chain)}, m_fingerprint{std::move(fingerprint)}, m_name{std::move(name)} {}

std::vector<std::string> ExternalSigner::NetworkArg() const
{
    return {"--chain", m_chain};
}

bool ExternalSigner::Enumerate(const std::string& command, std::vector<ExternalSigner>& signers, const std::string& chain)
{
    // Call <command> enumerate
    const std::vector<std::string> base_command{SplitSignerCommand(command)};

    const UniValue result = RunExternalSignerCommand(base_command, {"enumerate"});
    if (!result.isArray()) {
        throw std::runtime_error(strprintf("'%s' received invalid response, expected array of signers", command));
    }
    for (const UniValue& signer : result.getValues()) {
        // Check for error
        const UniValue& error = signer.find_value("error");
        if (!error.isNull()) {
            if (!error.isStr()) {
                throw std::runtime_error(strprintf("'%s' error", command));
            }
            throw std::runtime_error(strprintf("'%s' error: %s", command, error.getValStr()));
        }
        // Check if fingerprint is present
        const UniValue& fingerprint = signer.find_value("fingerprint");
        if (fingerprint.isNull()) {
            throw std::runtime_error(strprintf("'%s' received invalid response, missing signer fingerprint", command));
        }
        const std::string& fingerprintStr{fingerprint.get_str()};
        // Skip duplicate signer
        bool duplicate = false;
        for (const ExternalSigner& signer : signers) {
            if (signer.m_fingerprint.compare(fingerprintStr) == 0) duplicate = true;
        }
        if (duplicate) continue;
        std::string name;
        const UniValue& model_field = signer.find_value("model");
        if (model_field.isStr() && model_field.getValStr() != "") {
            name += model_field.getValStr();
        }
        signers.emplace_back(base_command, chain, fingerprintStr, name);
    }
    return true;
}

UniValue ExternalSigner::DisplayAddress(const std::string& descriptor) const
{
    return RunExternalSignerCommand(m_command, Cat(Cat({"--fingerprint", m_fingerprint}, NetworkArg()), {"displayaddress", "--desc", descriptor}));
}

UniValue ExternalSigner::GetDescriptors(const int account)
{
    return RunExternalSignerCommand(m_command, Cat(Cat({"--fingerprint", m_fingerprint}, NetworkArg()), {"getdescriptors", "--account", strprintf("%d", account)}));
}

bool ExternalSigner::SignTransaction(PartiallySignedTransaction& psbtx, std::string& error)
{
    // Serialize the PSBT
    DataStream ssTx{};
    ssTx << psbtx;
    // parse ExternalSigner master fingerprint
    std::vector<unsigned char> parsed_m_fingerprint = ParseHex(m_fingerprint);
    // Check if signer fingerprint matches any input master key fingerprint
    auto matches_signer_fingerprint = [&](const PSBTInput& input) {
        for (const auto& entry : input.hd_keypaths) {
            if (std::ranges::equal(parsed_m_fingerprint, entry.second.fingerprint)) return true;
        }
        for (const auto& entry : input.m_tap_bip32_paths) {
            if (std::ranges::equal(parsed_m_fingerprint, entry.second.second.fingerprint)) return true;
        }
        return false;
    };

    if (!std::any_of(psbtx.inputs.begin(), psbtx.inputs.end(), matches_signer_fingerprint)) {
        error = "Signer fingerprint " + m_fingerprint + " does not match any of the inputs:\n" + EncodeBase64(ssTx.str());
        return false;
    }

    const std::string stdinStr = "signtx " + EncodeBase64(ssTx.str());

    const UniValue signer_result = RunExternalSignerCommand(m_command, Cat({"--stdin", "--fingerprint", m_fingerprint}, NetworkArg()), stdinStr);

    if (signer_result.find_value("error").isStr()) {
        error = signer_result.find_value("error").get_str();
        return false;
    }

    if (!signer_result.find_value("psbt").isStr()) {
        error = "Unexpected result from signer";
        return false;
    }

    util::Result<PartiallySignedTransaction> signer_psbtx = DecodeBase64PSBT(signer_result.find_value("psbt").get_str());
    if (!signer_psbtx) {
        error = strprintf("TX decode failed %s", util::ErrorString(signer_psbtx).original);
        return false;
    }

    psbtx = *signer_psbtx;

    return true;
}
