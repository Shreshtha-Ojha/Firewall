#!/usr/bin/env bash
# Recreate the test network (lost on every WSL restart):
#
#   host                         netns "test"
#   veth0 10.0.0.1/24  <------>  veth1 10.0.0.2/24
#         fd00::1/64               fd00::2/64      (IPv6, to test the IPv6 policy)
#
# Usage: sudo ./setup_net.sh          (create / recreate)
#        sudo ./setup_net.sh down     (tear down)
set -euo pipefail

NS=test
HOST_IF=veth0
NS_IF=veth1
HOST_IP=10.0.0.1/24
NS_IP=10.0.0.2/24
HOST_IP6=fd00::1/64
NS_IP6=fd00::2/64

if [[ $EUID -ne 0 ]]; then
    echo "run as root: sudo $0 $*" >&2
    exit 1
fi

teardown() {
    # Deleting one end of a veth pair deletes both; deleting the netns
    # also destroys any interface inside it. Ignore "doesn't exist" errors.
    ip link del "$HOST_IF" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
}

teardown
[[ "${1:-}" == "down" ]] && { echo "test network removed"; exit 0; }

ip netns add "$NS"
ip link add "$HOST_IF" type veth peer name "$NS_IF"
ip link set "$NS_IF" netns "$NS"

ip addr add "$HOST_IP" dev "$HOST_IF"
ip link set "$HOST_IF" up

ip netns exec "$NS" ip addr add "$NS_IP" dev "$NS_IF"
ip netns exec "$NS" ip link set "$NS_IF" up
ip netns exec "$NS" ip link set lo up

# IPv6 (fd00::/8 = unique local addresses, the IPv6 equivalent of 10.x).
# nodad: skip Duplicate Address Detection, so the address works immediately.
# Optional: if IPv6 is disabled on this system, warn and continue.
if ip -6 addr add "$HOST_IP6" dev "$HOST_IF" nodad 2>/dev/null &&
   ip netns exec "$NS" ip -6 addr add "$NS_IP6" dev "$NS_IF" nodad 2>/dev/null; then
    :
else
    echo "warning: could not add IPv6 addresses (IPv6 disabled?); IPv6 tests unavailable" >&2
fi

echo "test network ready:"
ip -br addr show "$HOST_IF"
ip netns exec "$NS" ip -br addr show "$NS_IF"
echo "check with: ping -c1 10.0.0.2"
