# swos-device-css106

Device support for the MikroTik CSS106 firmware family.

The current release supports the complete practical local read-only web-UI
surface for RB260GS (`CSS106-5G-1S`) running SwOS `2.19` (`0x6a181cd5`)
or `2.20` (`0x6b11519b`). Other builds are not implicitly supported.
This includes system, management, health, port configuration/state, complete
statistics, SFP diagnostics, forwarding, port lock, mirroring, bandwidth
limits, VLANs, hosts, RSTP, SNMP, learned IGMP groups, and ACL rules. RB260GSP
is detected but remains unsupported until separately validated on hardware.

CSS106 reports system uptime in 100 Hz ticks. The adapter normalizes this value
to whole seconds in the device-independent `SystemInfo` model.

VLAN reads use `/fwd.b` for per-port policy and `/vlan.b` for explicit table
entries. The synthetic table fixture complements ordered table write and
restore cycles on an initially empty device.

Host-table reads combine configured entries from `/host.b` with dynamically
learned entries from `/!dhost.b`. Protocol fixtures use synthetic locally
administered MAC addresses rather than addresses observed on hardware.

ACL and learned IGMP tables were initially empty, and no SFP module was
installed. Hardware tests include one temporary ACL rule. Populated IGMP
and SFP diagnostics use synthetic fixtures. See the repository's
`docs/css106-2.19-read-coverage.md` and `docs/css106-2.20-qualification.md`
for the field-level matrix and remaining validation limits.

Guarded device-name, port-name, switch-port configuration, and complete SNMP
configuration writes are supported on the exact RB260GS builds listed
above. The adapter revalidates device identity, reads current state, skips no-op
changes, sends one `text/plain` POST, and verifies the full relevant writable
state through a fresh read. Device and port names are limited to 16 printable
Unicode UTF-16 code units; SNMP text is limited to 64. Writes reject controls,
NUL, and unpaired surrogates; supplementary characters use the UI's CESU-8 wire
representation. Reads truncate bytes at NUL, combine valid CESU-8 surrogate
pairs, and reject unpaired surrogates or controls before the terminator. Port writes
manage all six hardware ports. Port 6 remains physically distinct as the SFP port;
the firmware UI hides its forced speed and duplex controls, while the wire model and
public update interfaces remain port-neutral. Administrative state and negotiation
can be changed regardless of the current link status. Auto negotiation preserves
the dormant forced speed/duplex fields; forced mode supports 10/100 Mbps and
full/half duplex. The complete `/link.b` body contains only `en`, `nm`, `an`,
`spdc`, `dpxc`, and `fct`, preserving every unrelated value. Device-name writes
use the complete system object described below. The complete SNMP body is
ordered `en`, `com`, `ci`, `loc`; omitted fields preserve their raw values.
Community write input is secret-bearing and is excluded from desired-model
serialization and CLI/Ansible write results. `SnmpInfo` and read frontends
intentionally retain the established configured-community value.

Administrator password rotation is exposed separately through
`admin_password_write`. The desired password may contain any 15 or fewer
JavaScript UTF-16 code units in `U+0000..U+007F`, including controls and DEL;
the current connection password may be non-ASCII and is limited to
15 JavaScript UTF-16 code units. Empty passwords are valid. The adapter
reproduces the shared UI transform and posts only its lowercase hexadecimal
result to `/!pwd.b` using the current credentials. Non-ASCII current code units
above `0xff` make that result longer than the usual 64 characters, matching the
UI's untruncated `charCodeAt` behavior. The adapter then creates a new transport
from the same connection settings with a new `SecretStr` password and verifies
the exact identity through `/sys.b`. Only after successful verification does it
replace its connection, keeping the same facade usable for later operations. It
never tries an old-credential readback, never skips a possible same-password
request, and returns no secret material. Verification failure can leave
credentials in an uncertain lockout state.

Guarded complete `/sys.b` configuration writes post exactly `iptp`, `sip`,
`amac`, `id`, `alla`, `allm`, `allp`, `avln`, `ivl`, `igmp`, `igmq`, `igfl`,
`igve`, and `pdsc` in UI order. Read-only and unrelated fields are excluded.
The adapter requires a complete normalized `SystemInfo` baseline, rejects stale
state, preserves every omitted field, skips no-ops, and attempts complete-object
verification through selected-URL readback. Management-allowed, IGMP fast-leave,
and discovery masks independently support every port from 1 through 6.

Admin-MAC override, management VLAN, address-mode, and active static-IP changes
use a guarded reconnect workflow. Static target URLs are derived by replacing
only the current URL host with the desired static IP. DHCP targets require an
explicit readback URL unless an existing active DHCP lease is provably the
current URL. Explicit URLs must be bare HTTP(S), contain no
userinfo/query/fragment, and retain the configured scheme and effective port;
backslashes and non-canonical spellings are rejected. Explicit URLs cannot
override deterministic static targets. A DHCP-fallback static IP is active when
it equals the operational address, so changing it derives a reconnect target
and emits the lockout warning rather than staging it. A static address can be
staged only when DHCP fallback has an active lease, never in DHCP-only mode.
Administrative MAC wire values are twelve lowercase hex digits, text is hex
encoded, IPv4 is little-endian, booleans are `0`/`1`, and IGMP v2/v3 map to
`0`/`1`. Numeric serialization matches the UI:
lowercase hexadecimal with the minimum even number of digits, including `0x00`
for zero. As in the UI's `Kb` transition, the complete desired wire state forces
the IGMP querier off whenever snooping is off.
Unspecified, loopback, multicast, reserved, and limited-broadcast static
management IPv4 values are rejected before transport creation. Private and
IPv4 link-local unicast addresses remain supported.

Admin MAC, allow-from, management allowed-port, management VLAN, and active
address changes are explicitly authorized lockout writes. Successful operation results include a
`management_lockout_risk` warning with before/after values. Changing the admin
MAC override in either direction reboots the device, so it always uses same-URL
reconnect readback. Other unaffected management paths use same-transport
readback. Reconnecting writes close the old transport after one POST and poll
the selected URL for about one minute for exact identity and the complete target
state. Only a successful verification atomically replaces the adapter
connection. Reconnect identity includes the original serial number and physical
MAC in addition to firmware identity. Definitive authentication, HTTP, or
protocol POST failures propagate immediately; only ambiguous request loss
enters polling. Failed polling issues no second write and raises an
uncertain-state error that may require a manual factory reset.

The profile also advertises guarded per-port RSTP enable, bridge-global RSTP,
forwarding lock, lock-on-first, egress-rate, matrix, and mirroring writes. CLI
plans carry an expected configuration; the adapter rechecks it from fresh
`/sys.b` plus `/rstp.b` or `/fwd.b` reads and rejects stale plans before POST.
RSTP posts the complete `ena` group. Per-port enable and bridge priority/cost
changes are rejected while the freshly read effective `frmc` value is enabled;
changing `frmc` itself remains available. Forwarding posts `fp1` through `fp6`,
`lck`, `lckf`, `imr`, `omr`, `mrto`, and `or`, preserving every omitted value
and verifying that complete group after the write. Per-port RSTP, forwarding policy,
all six matrix rows and destination bits, and every mirroring source or target are
writable for ports 1 through 6.

Guarded per-port VLAN policy writes are advertised for ports 1-6. They post the
complete ordered `/fwd.b` VLAN group `vlan`, `vlni`, `dvid`, `fvid`, `vlnh`
after exact identity and expected-baseline checks, preserve every omitted value,
skip no-ops, and verify the complete group through readback.

Complete `/vlan.b` replacement validates and posts ordered `vid`, `ivl`, `igmp`,
`prt` rows, including independently writable membership for all six ports. The
adapter rejects stale plans and verifies the complete table after POST. The
`vlan_table_write` capability is advertised for the exact RB260GS profile.
Each normalized row retains its raw table position for baseline equality and
re-encoding while excluding that position from JSON. Readback with reordered
rows is rejected even though public `get_vlans()` output remains sorted by VLAN
ID. Existing positioned rows retain raw order and new unpositioned rows append.

Bridge-global (`prio`, `cost`, `frmc`), forwarding-matrix, and mirroring
serialization use the same identity, baseline, no-op, complete-group, and
readback guards. Their independent capabilities are advertised for the exact
RB260GS profile.

Complete static-host table replacement is also guarded on that exact device
identity. It validates row limits and the complete desired table before
transport, requires the fresh table to match the caller's expected baseline,
skips exact no-ops, sends one `text/plain` POST, and verifies every row through
a fresh read. `/host.b` rows are ordered `prt`, `adr`, `vid`, `drp`, `mir`; static
entries can target any combination of ports 1-6, with the table bounded by the
2048-entry forwarding database.

ACL replacement is implemented with the same baseline, serialization, and
readback guards. `/acl.b` rows preserve the firmware's complete 26-field order
and 32-rule limit. Rules are numbered consecutively, and ingress and redirect
masks both support ports 1-6. Blank source/destination MAC matches omit
`smac`/`dmac`, matching the UI serializer. The exact RB260GS profile advertises
`acl_write`.

The separately gated hardware tests exercise conservative representative paths,
not every fixture-backed field combination: an action-free ACL rule on down port
5; two p5-only VLAN rows created in an initially empty table; each RSTP bridge
field in an independent cycle with only the first RJ45 port (ether1) linked
for management; IGMP fast-leave with guarded snooping setup on a factory
unit; one non-management matrix destination removal; and ingress/egress
mirroring from down port 5 to down port 4 in separate cycles. Fixture tests
cover full serialization combinations and positive management of all six ports.

SwOS does not expose a revision token or compare-and-swap operation. Table
writes detect changes between the CLI read and the adapter's fresh read, but
concurrent web-UI or API edits remain unsafe between that read and POST.
`/link.b`, `/snmp.b`, `/rstp.b`, and `/fwd.b` require complete writable-group
POSTs.
