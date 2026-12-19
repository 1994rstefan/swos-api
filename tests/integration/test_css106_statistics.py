import pytest
from swos_core import SwOSDevice


@pytest.mark.integration
def test_rb260gs_cumulative_port_statistics(device: SwOSDevice) -> None:
    statistics = device.get_port_statistics()

    assert [port.number for port in statistics] == [1, 2, 3, 4, 5, 6]
    for port in statistics:
        assert port.rx_bytes >= 0
        assert port.tx_bytes >= 0
        assert port.rx_packets >= 0
        assert port.tx_packets >= 0
        assert port.rx_errors >= 0
        assert port.tx_errors >= 0
        assert port.rates.rx_bits_per_second >= 0
        assert port.rates.tx_packets_per_second >= 0
        assert port.traffic.rx_unicast_packets >= 0
        assert port.traffic.tx_multicast_packets >= 0
        assert port.rx_sizes.frames_64_bytes >= 0
        assert port.tx_sizes.frames_1519_to_max_bytes >= 0
        assert port.detailed_errors.rx_fcs_errors >= 0
        assert port.detailed_errors.tx_late_collisions >= 0
