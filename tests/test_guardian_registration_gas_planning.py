"""Registration planning must not mistake old low-history receipts for a cap."""
import ast
from pathlib import Path


def estimate(samples, count):
    source = Path(__file__).parents[1] / 'core/do_actions.py'
    names = {'_guardian_custody_registration_gas_row', '_gas_row', '_transaction_gas_estimate'}
    tree = ast.parse(source.read_text())
    selected = ast.Module(body=[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names], type_ignores=[])
    namespace = {'_transaction_gas_values': lambda: {
        ('guardian', 'guardianshareproof', 'registerasguardianforpolicy'): samples,
    }}
    exec(compile(selected, str(source), 'exec'), namespace)
    return namespace['_guardian_custody_registration_gas_row'](count)


def test_fresh_install_has_explicit_conservative_planning_not_old_fallback():
    row = estimate([], 5)
    assert row['gas'] == 510_000
    assert row['total_gas'] == 2_550_000
    assert row['multiplier'] == 5
    assert row['exact_sample'] is False
    assert 'planning allowance' in row['source']
    assert 'live RPC estimation' in row['source']


def test_old_receipts_do_not_underprice_history_index_or_claim_exactness():
    row = estimate([{'gas': 115_417}] * 3, 3)
    assert row['gas'] >= 427_829 + 80_000
    assert row['total_gas'] == row['gas'] * 3
    assert row['exact_sample'] is False
    assert 'planning allowance' in row['source']


def test_higher_real_cost_is_preserved_instead_of_capped_to_allowance():
    row = estimate([{'gas': 600_000}, {'gas': 620_000}, {'gas': 640_000}], 3)
    assert row['gas'] == 620_000
    assert row['total_gas'] == 1_860_000
    assert row['exact_sample'] is True
    assert 'transaction_dashboard logs' in row['source']
