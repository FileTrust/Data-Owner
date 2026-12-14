"""B-01 funding-state recovery; transaction success is not assumed from local flags."""
import os
from pathlib import Path
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, patch
import pytest
from web3 import Web3
os.environ['DO_CONFIG_PATH']=str(Path(__file__).with_name('config.test.json'))
from core import do_vaultmesh as vm

@pytest.fixture
def world():
 owner=Web3.to_checksum_address('0x'+'21'*20)
 record=[100,10,2000,b's'*32,b'l'*32,False,600,0,Web3.to_checksum_address('0x'+'00'*20),owner,900,0,0,0,b'\0'*32]
 escrow=Mock();escrow.abi=[{'type':'function','name':'supportsBondDefaultSettlement'}]
 escrow.functions.escrows.return_value.call.side_effect=lambda:list(record)
 escrow.functions.supportsBondDefaultSettlement.return_value.call.return_value=True
 tx=Mock();tx.build_transaction.side_effect=lambda x:x;escrow.functions.finalizeEscrow.return_value=tx
 account=Mock();account.sign_transaction.return_value=SimpleNamespace(raw_transaction=b'test-only')
 w3=Mock();w3.to_checksum_address=Web3.to_checksum_address;w3.eth.send_raw_transaction.return_value=b'\xaa'*32;w3.eth.wait_for_transaction_receipt.return_value=SimpleNamespace(status=1)
 patches=[patch.multiple(vm.C,vk_escrow=escrow,w3=w3,DO=owner,DO_ACCOUNT=account,gas_price_wei=Mock(return_value=1000000)),patch.object(vm,'latest_chain_timestamp',return_value=601),patch.object(vm.TM,'account_transaction_lock',return_value=nullcontext()),patch.object(vm.TM,'pending_nonce',return_value=3),patch.object(vm.TX,'log_contract_transaction'),patch.object(vm.TX,'log_eth_call'),patch.object(vm.TX,'log_contract_transaction_attempt'),patch.object(vm.L,'log')]
 for p in patches:p.start()
 item={'paymentCommitment':'0x'+'19'*32,'escrowPendingFinalize':True,'escrowExpectedTotalWei':1000,'escrowDepositWei':1}
 yield SimpleNamespace(owner=owner,record=record,escrow=escrow,item=item,account=account,w3=w3,tx=tx)
 for p in reversed(patches):p.stop()

def test_restart_after_missed_finalization_records_actual_bond_without_charging_remaining_quote(world):
 vm._finalize_escrow_if_needed(world.item)
 assert world.item['escrowFundingState']=='bond-default'
 assert world.item['escrowPendingFinalize'] is False
 assert world.item['escrowDefaultBondWei']==world.item['escrowDepositWei']==100
 assert 'escrowFinalizeTx' not in world.item
 world.account.sign_transaction.assert_not_called();world.w3.eth.send_raw_transaction.assert_not_called()

@pytest.mark.parametrize('claimed,finalized,expected',[(0,True,'funded'),(100,False,'settled'),(100,True,'settled')])
def test_lost_response_or_prior_settlement_is_recovered_without_duplicate_payment(world,claimed,finalized,expected):
 world.record[7]=claimed;world.record[5]=finalized
 vm._finalize_escrow_if_needed(world.item)
 assert world.item['escrowFundingState']==expected
 assert not world.item['escrowPendingFinalize']
 world.account.sign_transaction.assert_not_called()

def test_rpc_failure_preserves_pending_recovery_and_never_signs(world):
 world.escrow.functions.escrows.return_value.call.side_effect=ConnectionError('temporary RPC failure')
 with pytest.raises(ConnectionError):vm._finalize_escrow_if_needed(world.item)
 assert world.item['escrowPendingFinalize'];assert 'escrowFundingState' not in world.item
 world.account.sign_transaction.assert_not_called()

def test_expired_legacy_generation_is_not_claimed_to_support_new_settlement(world):
 world.escrow.abi=[]
 with pytest.raises(RuntimeError,match='original deployment'):vm._finalize_escrow_if_needed(world.item)
 assert world.item['escrowPendingFinalize'];world.account.sign_transaction.assert_not_called()

def test_configured_capability_failure_is_not_silently_accepted(world):
 world.escrow.functions.supportsBondDefaultSettlement.return_value.call.side_effect=ConnectionError('temporary RPC failure')
 with pytest.raises(ConnectionError):vm._finalize_escrow_if_needed(world.item)
 assert world.item['escrowPendingFinalize'];world.account.sign_transaction.assert_not_called()

def test_foreign_depositor_cannot_be_recovered_or_paid(world):
 world.record[9]=Web3.to_checksum_address('0x'+'31'*20)
 with pytest.raises(RuntimeError,match='does not belong'):vm._finalize_escrow_if_needed(world.item)
 world.account.sign_transaction.assert_not_called()

def test_exact_cutoff_retains_normal_topup_and_uses_actual_prior_funding(world):
 with patch.object(vm,'latest_chain_timestamp',return_value=600):vm._finalize_escrow_if_needed(world.item)
 fields=world.account.sign_transaction.call_args.args[0]
 assert fields['value']==900 and fields['gas']==200000
 assert not world.item['escrowPendingFinalize']


def test_expired_existing_bond_recovers_without_redepositing_or_extending_transfer_deadline(world):
 world.record[3]=b's'*32;world.record[4]=b'l'*32
 world.escrow.functions.maxRegistrationTimeoutSeconds.return_value.call.return_value=3600
 quote={'paymentCommitment':world.item['paymentCommitment'],'sizeCommitment':'0x'+(b's'*32).hex(),'linkCommitment':'0x'+(b'l'*32).hex(),'priceWei':1000,'serviceEnd':2000,'transferDeadline':900,'quoteValidUntil':100,'registrationCommitment':'0x'+'41'*32}
 with patch.object(vm,'latest_chain_timestamp',return_value=1000),patch.object(vm,'_hybrid_escrow_enabled',return_value=False):
  item={};assert vm._deposit_escrow_from_quote_info(item,quote)==quote['paymentCommitment']
 assert item['escrowFundingState']=='bond-default' and item['escrowDefaultBondWei']==100
 assert item['escrowRecoveredOnChain'];world.account.sign_transaction.assert_not_called()

def test_b02_restart_after_registration_deadline_still_funds_within_original_funding_window(world):
 world.record[6]=1500;world.record[10]=900
 with patch.object(vm,'latest_chain_timestamp',return_value=901),patch.object(vm,'_registration_attempt_state',return_value=('registered_on_time','0x'+'31'*32,900)):
  vm._finalize_escrow_if_needed(world.item)
 fields=world.account.sign_transaction.call_args.args[0]
 assert fields['value']==900 and fields['gas']==200000
 assert not world.item['escrowPendingFinalize'];assert 'escrowDefaultBondWei' not in world.item

def test_b02_delayed_recovery_after_actual_funding_cutoff_retains_original_bond_default(world):
 world.record[6]=1500;world.record[10]=900
 with patch.object(vm,'latest_chain_timestamp',return_value=1501):vm._finalize_escrow_if_needed(world.item)
 assert world.item['escrowFundingState']=='bond-default'
 assert world.item['escrowDefaultBondWei']==100;world.account.sign_transaction.assert_not_called()

@pytest.mark.parametrize('state',['registered_late','expired_unregistered','unknown','waiting'])
def test_b02_open_funding_window_never_waives_original_registration_deadline(world,state):
 world.record[6]=1500;world.record[10]=900
 with patch.object(vm,'latest_chain_timestamp',return_value=901),patch.object(vm,'_registration_attempt_state',return_value=(state,'',900)):
  with pytest.raises(RuntimeError,match='original deadline'):vm._finalize_escrow_if_needed(world.item)
 world.account.sign_transaction.assert_not_called();assert world.item['escrowPendingFinalize']

def test_b02_registration_lookup_failure_preserves_restart_state_without_payment(world):
 world.record[6]=1500;world.record[10]=900
 with patch.object(vm,'latest_chain_timestamp',return_value=901),patch.object(vm,'_registration_attempt_state',side_effect=ConnectionError('temporary RPC failure')):
  with pytest.raises(ConnectionError):vm._finalize_escrow_if_needed(world.item)
 world.account.sign_transaction.assert_not_called();assert world.item['escrowPendingFinalize']
