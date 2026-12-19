import pytest
from swos_core import SwOSDevice


@pytest.mark.integration
def test_rb260gs_sfp_diagnostics(device: SwOSDevice) -> None:
    info = device.get_sfp()

    assert info.supply_voltage_volts is None or info.supply_voltage_volts >= 0
    assert info.tx_bias_ma is None or info.tx_bias_ma >= 0


@pytest.mark.integration
def test_rb260gs_forwarding_policy(device: SwOSDevice) -> None:
    info = device.get_forwarding()

    assert [port.number for port in info.ports] == [1, 2, 3, 4, 5, 6]
    assert info.mirror_target_port is None or 1 <= info.mirror_target_port <= 6
    for port in info.ports:
        assert all(1 <= destination <= 6 for destination in port.destination_port_numbers)


@pytest.mark.integration
def test_rb260gs_igmp_groups_and_acl_rules(device: SwOSDevice) -> None:
    groups = device.get_igmp_groups()
    rules = device.get_acl_rules()

    assert all(1 <= group.vlan_id <= 4095 for group in groups)
    assert all(group.port_numbers for group in groups)
    assert len(rules) <= 32
    assert [rule.number for rule in rules] == list(range(1, len(rules) + 1))
