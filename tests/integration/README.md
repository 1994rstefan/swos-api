# Hardware integration tests

Hardware tests will live here and remain opt-in. Read-only and destructive
tests must use separate pytest markers, capture the exact model and firmware,
and preserve the active management path.

Read-only integration tests require:

```bash
pytest --run-integration -m integration
```

The CSS106 test defaults to `http://192.168.88.1` with user `admin` and an
empty password. Override these values with `SWOS_INTEGRATION_URL`,
`SWOS_INTEGRATION_USERNAME`, and `SWOS_INTEGRATION_PASSWORD`.

Destructive tests require both explicit gates:

```bash
pytest --run-integration --run-destructive -m destructive
```

Administrator password rotation has a third, separate gate and must be selected
explicitly:

```bash
pytest --run-integration --run-destructive --run-password-rotation -m password_rotation
```

The password test reads the original credential from the configured
`DeviceConnection` secret, rotates to a fixed 15-character printable ASCII
temporary credential, verifies the same facade with that credential, and
rotates back. It skips when the configured password exceeds 15 JavaScript
UTF-16 code units or already equals the temporary credential. Cleanup probes
the original credential first without writing. Only when the original probe
fails and the temporary credential succeeds for the exact expected device does
cleanup attempt restoration; if neither credential works, the test stops
writing and reports that a manual reset is required without printing either
credential.

Management lockout and reconnect tests have their own third gate:

```bash
pytest --run-integration --run-destructive --run-management-reconnect -m management_reconnect
```

ACL/VLAN table, bridge-global RSTP, forwarding-matrix, and mirroring tests have
a different third gate and must be selected explicitly:

```bash
pytest --run-integration --run-destructive --run-high-risk-tables -m high_risk_tables
```

These tests can corrupt global switch tables or interrupt management and may
require a manual factory reset if the device rejects, partially applies, or
cannot restore a write. Do not run them on a production switch. The extra flag
does not weaken any link-state, root-bridge, management-port, baseline, or
cleanup check.

The admin-MAC test runs only when the override is unset, sets it to the exact
physical system MAC, verifies the reboot through same-URL reconnect and exact
full-state readback, and clears the override through the same guarded reconnect.
The allow-from test runs only when allow-from and its prefix are unset (`0`). It
atomically sets `192.168.88.0/24`, then restores both fields to unset/`0`. It uses
a connected UDP socket without sending credentials or application data to
discover the actual local IPv4 source for the current device address, and only
selects `192.168.88.0/24` when both ends are in that subnet. It preserves the
management allowed-port mask including port 6.

The VLAN test additionally requires `SWOS_INTEGRATION_MANAGEMENT_PORT=6`. It
sets management VLAN from unset to 1 and back to unset, while requiring port 6
to remain management-allowed, have PVID 1, and accept untagged ingress. By
default it also requires port-policy egress to strip tags and explicit VLAN 1
table membership whose effective egress strips tags. Empty tables and preserve
egress skip safely. Setting
`SWOS_INTEGRATION_MANAGEMENT_VLAN_RISK_ACKNOWLEDGED=1` bypasses only that
conservative egress proof; it explicitly accepts management lockout and manual
factory-reset risk. It does not bypass the management-port, PVID, or untagged
ingress requirements. The test only reads port 6 and never changes its policy,
membership, or management-port state. The address-mode test changes
DHCP-with-fallback to static at the same address and restores it.
On RB260GS SwOS 2.19 hardware, management VLAN unset -> 1 -> unset completed
successfully with the explicit risk acknowledgement enabled.

The optional actual address move requires `SWOS_INTEGRATION_TEMPORARY_IP` and an
acknowledgement whose value is that same address, for example
`SWOS_INTEGRATION_TEMPORARY_IP_ACKNOWLEDGED=192.168.88.2`. It is skipped when
either is absent or when an unauthenticated TCP connection shows that the target
address is occupied. No HTTP credentials are sent during the vacancy check.
Cleanup probes both original and temporary URLs, gathers every observation, and
restores only when every reachable observation is the exact expected temporary
device state. Any unknown observation raises the reset-required domain error;
any conflicting observation refuses cleanup. Both cases perform no write. If
neither URL is reachable, cleanup also raises reset-required and performs no
further write.

The CSS106 write tests change and restore the device name, SNMP configuration,
port name, flow-control state, RSTP enable, lock, lock-on-first, egress rate, and
selected system masks in `finally`. The system-mask tests toggle only port 5 in
the discovery, IGMP fast-leave, or management allowed-port mask, one mask per
test. In this development topology they preserve port 6's exact mask state;
management allowed-port tests also require and retain the active management path
and assert the lockout-risk operation warning.
The fast-leave test runs only while global IGMP snooping is enabled. The
per-port VLAN test changes only port 5's egress-header policy. Both kinds of
test precompute their exact temporary configuration before POST. Cleanup
fresh-reads the full writable configuration: it restores only from that
temporary state, does nothing if already at the original state, and refuses to
overwrite any third state. Port tests run only after confirming that their
target is link-down.
The device-name and port-5 name cycles use short BMP Unicode plus one
supplementary emoji and verify normalized readback, making them representative
CESU-8 hardware checks. The port-name cycle rechecks that port 5 is link-down
immediately before writing and verifies that the complete writable port group,
including port 6, is otherwise unchanged. SNMP contact and enabled are
exercised in separate cycles, and a fixed short Unicode/ASCII community is
passed and restored as `SecretStr` without including its value in assertion
output. These are representative full-SNMP hardware checks; each cycle
preserves every other SNMP field.
Each test changes one setting at a time. The name test always uses Ethernet port
5; the hardware suite does not select port 6 because it carries this development
topology's active management connection. The ordinary configuration, per-port
RSTP, and forwarding-policy tests likewise target down port 5. Unit and contract
tests cover the same operations on port 6 without imposing a library restriction.
The hardware tests never disable an Ethernet port or change negotiation. Every
ordinary VLAN policy test
asserts that the SFP port-6 policy remains identical. System tests do not change
address mode, static IP, management VLAN, allow-from policy, or admin MAC unless
the separately gated management reconnect marker is selected.

Name and SNMP cleanup fresh-reads the complete writable group and restores only
from the exact expected temporary state, accepts an already restored exact
original, and refuses any third state without writing. Static-host, RSTP,
forwarding, VLAN-policy, and system-mask cleanup passes the verified
post-mutation state as the restore precondition. A concurrent
configuration change therefore aborts the `finally` cleanup rather than being
accepted as a new baseline and overwritten.

The separately gated high-risk tests use link-down port 5. ACL appends one rule
whose only ingress is port 5 and which has no redirect, drop, mirror, rate, or
rewrite action, then restores the exact table. It rechecks the link immediately
before each POST, so the temporary rule remains harmless even if link state
changes unexpectedly. VLAN runs only when the original table is empty. It
creates VID 4094 first, then performs a second guarded write adding VID 4093
while proving the first row and raw order remain exact; both rows have only port
5 membership. Cleanup accepts only the exact first-stage table, exact
second-stage table, or already-empty original.

Bridge RSTP uses separate reversible cycles for priority (normally 32768 to
36864), cost mode, and reserved multicast forwarding. Every cycle requires the
switch to be its directly observed root, `SWOS_INTEGRATION_MANAGEMENT_PORT=6`,
port 6 link-up and management-allowed, and Ethernet ports 1-5 link-down. The
full topology is read again immediately before mutation and restoration. Matrix
testing removes one non-port-6 destination from source port 5. Mirroring runs
only with ports 4 and 5 down and no existing mirror policy, then tests ingress
and egress source 5 to target 4 in separate cycles with immediate link rechecks.
All cleanup paths fresh-read and restore only exact expected temporary state,
accept an already restored original, and refuse unknown state without another
write. Every port-6 relationship remains exact throughout. These are
representative hardware paths; fixture tests cover additional field
combinations.
