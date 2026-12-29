"""Existing-file renewal must disclose the live restriction before authorizing a payment."""
from contextlib import nullcontext
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

os.environ["DO_CONFIG_PATH"] = str(Path(__file__).with_name("config.test.json"))
from core import do_renewal as renewal

SUSPENDED = (True, 270000, 0, True, False, True, False, False)
CLEAR = (True, 0, 0, False, False, True, False, True)


@pytest.fixture()
def agreement(monkeypatch):
    keeper = Account.create()
    escrow = Mock(address=Web3.to_checksum_address("0x" + "31" * 20))
    quote = dict(vkAddress=keeper.address, vkEscrowContract=escrow.address,
                 addedPriceWei="317", currentServiceEnd=9000, newServiceEnd=95400,
                 confirmBy=8000, quoteValidUntil=5000, paymentCommitment="0x"+"10"*32,
                 extensionCommitment="0x"+"20"*32)
    digest = Web3.solidity_keccak(
        ["string", "uint256", "address", "address", "bytes32", "bytes32",
         "uint256", "uint64", "uint64", "uint64", "uint64"],
        [renewal.RENEWAL_QUOTE_DOMAIN, 31338, keeper.address, escrow.address,
         bytes.fromhex("10"*32), bytes.fromhex("20"*32), 317, 9000, 95400, 8000, 5000])
    quote["vkSignature"] = keeper.sign_message(encode_defunct(digest)).signature
    w3 = Mock(to_checksum_address=Web3.to_checksum_address, solidity_keccak=Web3.solidity_keccak)
    w3.eth.account = Account
    w3.eth.chain_id = 31338
    w3.eth.get_block.return_value = {"number": 123, "timestamp": 1200}
    w3.eth.send_raw_transaction.return_value = bytes(32)
    w3.eth.wait_for_transaction_receipt.return_value = SimpleNamespace(status=1)
    escrow.functions.extensionStatus.return_value.call.return_value = (0, 0, 0, bytes(32), 9000, False)
    escrow.functions.extendEscrow.return_value.build_transaction.side_effect = lambda tx: tx
    account, registry = Mock(), Mock()
    registry.functions.isRegisteredVaultKeeper.return_value.call.return_value = True
    read = registry.functions.getSuspensionStatus.return_value.call
    read.return_value = SUSPENDED
    for attr, value in dict(w3=w3, vault_keeper_registry=registry, vk_escrow=escrow, DO_ACCOUNT=account,
                            DO=Account.create().address, gas_price_wei=lambda: 1).items():
        monkeypatch.setattr(renewal.C, attr, value)
    monkeypatch.setattr(renewal.TM, "account_transaction_lock", lambda _: nullcontext())
    monkeypatch.setattr(renewal.TM, "pending_nonce", lambda *_: 77)
    monkeypatch.setattr(renewal.TX, "log_contract_transaction", Mock())
    monkeypatch.setattr(renewal.TX, "log_contract_transaction_attempt", Mock())
    monkeypatch.setattr(renewal.L, "log", Mock())
    monkeypatch.setattr(renewal, "request_renewal_quote", lambda *_: quote)
    return SimpleNamespace(quote=quote, vk=keeper.address, registry=registry, read=read,
                           account=account, escrow=escrow, w3=w3)


def park(e, confirm=None):
    return renewal.extend_escrow(e.quote, expected_vk=e.vk, confirm=confirm)


@pytest.mark.parametrize("decision", [None, False, "yes"])
def test_explicit_consent_required_even_with_a_signed_quote(agreement, decision):
    e = agreement
    ok, detail = park(e, None if decision is None else lambda _: decision)
    assert not ok and "explicit DO consent" in detail and "SUSPENDED" in detail
    e.account.sign_transaction.assert_not_called()


@pytest.mark.parametrize("status, disclosure", [
    (SUSPENDED, "SUSPENDED from new business until 1970-01-04 03:00:00 UTC"),
    (CLEAR, "not currently suspended"),
    ((True, 1000, 0, True, True, False, False, False), "recovery pending, voluntarily inactive, below minimum stake"),
    ((True, 270000, 300000, True, False, True, False, False), "1970-01-04 11:20:00 UTC"),
])
def test_local_status_before_consent_and_no_new_on_chain_link(agreement, status, disclosure):
    e = agreement
    e.read.return_value = status
    observed = []

    def agree(prompt):
        e.account.sign_transaction.assert_not_called()
        observed.append(prompt)
        return True

    ok, detail = park(e, agree)
    assert ok, detail
    assert len(observed) == 1 and disclosure in observed[0] and "317 wei" in observed[0]
    assert e.vk not in observed[0] and e.quote["paymentCommitment"] not in observed[0]
    assert e.registry.functions.getSuspensionStatus.call_args_list == [call(e.vk)] * 2
    assert e.read.call_args_list == [call(block_identifier=123)] * 2
    e.escrow.functions.extendEscrow.assert_called_once_with(bytes.fromhex("10"*32), 95400,
                                                           bytes.fromhex("20"*32), 8000)
    tx = e.account.sign_transaction.call_args.args[0]
    assert tx["value"] == 317 and tx["nonce"] == 77
    assert e.vk not in str(tx) and disclosure not in str(renewal.TX.log_contract_transaction.call_args)
    e.w3.eth.send_raw_transaction.assert_called_once()


@pytest.mark.parametrize("responses", [
    [CLEAR, SUSPENDED], [SUSPENDED, CLEAR], [CLEAR, OSError("offline")],
    [OSError("offline")], [(False, 0, 0, False, False, True, False, False)],
])
def test_unknown_or_changed_restriction_stops_signing(agreement, responses):
    e = agreement
    e.read.side_effect = responses
    ok, detail = park(e, lambda _: True)
    assert not ok and "status" in detail
    e.account.sign_transaction.assert_not_called()


def test_signature_and_original_keeper_checked_before_consent(agreement):
    e = agreement
    accept = Mock(return_value=True)
    for expected in ["", Account.create().address]:
        assert not renewal.extend_escrow(e.quote, expected_vk=expected, confirm=accept)[0]
    e.quote["addedPriceWei"] = "900"
    assert not park(e, accept)[0]
    accept.assert_not_called()
    e.account.sign_transaction.assert_not_called()


def test_expired_consent_and_outstanding_extension_cannot_fund_twice(agreement):
    e = agreement
    def delay(_):
        e.w3.eth.get_block.return_value = {"number": 144, "timestamp": 5001}
        return True
    assert "expired" in park(e, delay)[1]
    e.w3.eth.get_block.return_value = {"number": 145, "timestamp": 1200}
    e.escrow.functions.extensionStatus.return_value.call.return_value = (317, 95400, 8000, bytes(32), 9000, True)
    assert "already pending" in park(e, lambda _: True)[1]
    e.account.sign_transaction.assert_not_called()


def test_renew_piece_preserves_existing_commitment_and_recovers_fast_confirmation(agreement):
    e = agreement
    confirm = Mock(return_value=True)
    for pc, days in [("0x"+"33"*32, 1), (e.quote["paymentCommitment"], 2)]:
        assert not renewal.renew_piece("peer", pc, days, e.vk, confirm=confirm)[0]
    confirm.assert_not_called()
    first = (0, 0, 0, bytes(32), 9000, False)
    e.escrow.functions.extensionStatus.return_value.call.side_effect = [
        first, first, (0, 0, 0, bytes(32), 95400, False)]
    ok, detail = renewal.renew_piece("peer", e.quote["paymentCommitment"], 1, e.vk, confirm=confirm)
    assert ok and "95400" in detail
    confirm.assert_called_once()
    e.account.sign_transaction.assert_called_once()


def test_legacy_registry_discloses_suspension_without_defaulting_to_active(agreement):
    e = agreement
    legacy = Web3().eth.contract(abi=[
        {"type": "function", "name": method, "inputs": [{"type": "address", "name": "vk"}],
         "outputs": [{"type": "bool", "name": ""}], "stateMutability": "view"}
        for method in ("isRegisteredVaultKeeper", "isVKSuspended", "isEligibleVaultKeeper")
    ])
    assert not hasattr(legacy.functions, "getSuspensionStatus")
    e.registry.functions = SimpleNamespace(
        isRegisteredVaultKeeper=lambda _: SimpleNamespace(call=lambda **_: True),
        isVKSuspended=lambda _: SimpleNamespace(call=lambda **_: True),
        isEligibleVaultKeeper=lambda _: SimpleNamespace(call=lambda **_: False))
    assert "SUSPENDED" in renewal.renewal_disclosure(e.vk)
