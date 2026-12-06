// Copyright (c) 2011-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <common/bip322.h>
#include <common/signmessage.h>
#include <key_io.h>
#include <rpc/util.h>
#include <wallet/rpc/util.h>
#include <script/script.h>
#include <wallet/wallet.h>

#include <univalue.h>

namespace wallet {
RPCMethod signmessage()
{
    return RPCMethod{
        "signmessage",
        "Sign a message with the private key of an address" +
          HELP_REQUIRING_PASSPHRASE,
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The bitcoin address to use for the private key."},
            {"message", RPCArg::Type::STR, RPCArg::Optional::NO, "The message to create a signature of."},
        },
        RPCResult{
            RPCResult::Type::STR, "signature", "The signature of the message encoded in base 64"
        },
        RPCExamples{
            "\nUnlock the wallet for 30 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"mypassphrase\" 30") +
            "\nCreate the signature\n"
            + HelpExampleCli("signmessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"my message\"") +
            "\nVerify the signature\n"
            + HelpExampleCli("verifymessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\" \"signature\" \"my message\"") +
            "\nAs a JSON-RPC call\n"
            + HelpExampleRpc("signmessage", "\"1D1ZrZNe3JUo7ZycKEYQQiQAWd9y54F4XX\", \"my message\"")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            LOCK(pwallet->cs_wallet);

            EnsureWalletIsUnlocked(*pwallet);

            std::string strAddress = request.params[0].get_str();
            std::string strMessage = request.params[1].get_str();

            CTxDestination dest = DecodeDestination(strAddress);
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            }

            const PKHash* pkhash = std::get_if<PKHash>(&dest);
            if (!pkhash) {
                throw JSONRPCError(RPC_TYPE_ERROR, "Address does not refer to key");
            }

            std::string signature;
            SigningResult err = pwallet->SignMessage(strMessage, *pkhash, signature);
            if (err == SigningResult::SIGNING_FAILED) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, SigningResultString(err));
            } else if (err != SigningResult::OK) {
                throw JSONRPCError(RPC_WALLET_ERROR, SigningResultString(err));
            }

            return signature;
        },
    };
}
RPCMethod signmessagebip322()
{
    return RPCMethod{
        "signmessagebip322",
        "Sign a message per BIP-322 with the wallet keys of an address (any address type the wallet can sign for,\n"
        "including P2MR hybrid addresses). Returns the simple format (witness, prefixed \"smp\") where possible, else the full format (prefixed \"ful\")." +
          HELP_REQUIRING_PASSPHRASE,
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The bitcoin address to sign for."},
            {"message", RPCArg::Type::STR, RPCArg::Optional::NO, "The message to create a signature of."},
        },
        RPCResult{
            RPCResult::Type::STR, "signature", "The BIP-322 signature encoded in base 64"
        },
        RPCExamples{
            HelpExampleCli("signmessagebip322", "\"bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l\" \"my message\"") +
            HelpExampleRpc("signmessagebip322", "\"bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l\", \"my message\"")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);

            const CTxDestination dest{DecodeDestination(std::string{self.Arg<std::string_view>("address")})};
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            }
            const CScript spk{GetScriptForDestination(dest)};
            if (!pwallet->IsMine(spk)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Address not found in wallet: " + EncodeDestination(dest));
            }

            // Sign to_sign through the wallet's transaction signing path (same keys, same activation rules).
            const CMutableTransaction to_spend{BIP322ToSpend(BIP322MessageHash(self.Arg<std::string_view>("message")), spk)};
            CMutableTransaction to_sign{BIP322ToSign(to_spend, {})};
            std::map<COutPoint, Coin> coins;
            coins.emplace(to_sign.vin[0].prevout, Coin{to_spend.vout[0], /*nHeightIn=*/0, /*fCoinBaseIn=*/false});
            std::map<int, bilingual_str> input_errors;
            if (!pwallet->SignTransaction(to_sign, coins, SIGHASH_DEFAULT, input_errors)) {
                const auto err{input_errors.find(0)};
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Signing failed (private key unavailable?): " + (err != input_errors.end() ? err->second.original : std::string{"incomplete signature"}));
            }
            return BIP322EncodeSignature(to_sign);
        },
    };
}
} // namespace wallet
