"""Pick & Play cleanup: the lie has to be retractable, every time.

Three separate promises are tested here:

  * forging claims the gateway's MAC, so stopping has to claim it back --
    otherwise the victim keeps sending to a MAC that no longer forwards and
    is offline until its ARP cache expires;
  * the retraction has to survive the process, because `manager/main.py clean`
    runs in its own interpreter before the manager is killed;
  * setup_lo_alias() changes global system state (ip_forward, the FORWARD
    policy, the 10.1.2.3 alias), so teardown has to put the old values back.

Run with:
    FQPROXY_HELPER=/tmp/fqproxy-helper /tmp/fq3venv/bin/python fqsocks_tests/test_pick_and_play.py
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
# manager/ uses implicit relative imports (``import iptables``), exactly as the
# manager process does when it runs with manager/ as its working directory, so
# it has to be on the path before anything under it is imported.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'manager'))

import dpkt

import fqlan.fqlan as fqlan
from fqsocks.pages import lan_device


GATEWAY_IP = '192.168.71.1'
GATEWAY_MAC = '7cc926ef01fa'
MY_IP = '192.168.71.189'
MY_MAC = '6ae07f6e1023'
VICTIM_IP = '192.168.71.100'
VICTIM_MAC = '02e04c1769d7'

# PF_PACKET only exists on Linux. The code under test never opens a real raw
# socket here (the tests substitute one), but it still names these constants,
# so they have to resolve on the host running the tests.
if not hasattr(fqlan.socket, 'PF_PACKET'):
    fqlan.socket.PF_PACKET = 17
if not hasattr(fqlan.socket, 'SOCK_RAW'):
    fqlan.socket.SOCK_RAW = 3


class FakeSocket(object):
    def __init__(self):
        self.frames = []

    def bind(self, address):
        pass

    def send(self, frame):
        self.frames.append(frame)

    def close(self):
        pass


def arp_replies(frames):
    """Decode the frames back into (spa, sha, tpa, tha) so the test can talk
    about who claimed what instead of about bytes."""
    replies = []
    for frame in frames:
        eth = dpkt.ethernet.Ethernet(frame)
        arp = eth.data
        replies.append({
            'spa': socket_inet_ntoa(arp.spa),
            'sha': hexlify(arp.sha),
            'tpa': socket_inet_ntoa(arp.tpa),
            'tha': hexlify(arp.tha),
        })
    return replies


def socket_inet_ntoa(packed):
    import socket
    return socket.inet_ntoa(packed)


def hexlify(packed):
    return ''.join('%02x' % b for b in bytearray(packed))


def install_fake_socket(holder):
    """Replace socket.socket so no raw socket is opened, and record the sends."""
    real_socket = fqlan.socket.socket

    def fake_socket(*args, **kwargs):
        sock = FakeSocket()
        holder.append(sock)
        return sock

    fqlan.socket.socket = fake_socket
    return real_socket


def with_temp_state(fn):
    """Point the persisted handoff files at a temp dir so tests never touch the
    device's real /data/data path."""
    tmpdir = tempfile.mkdtemp()
    old_forged = fqlan.FORGED_STATE_FILE
    old_alias = None
    try:
        fqlan.FORGED_STATE_FILE = os.path.join(tmpdir, 'forged.json')
        import manager.wifi as wifi
        old_alias = wifi.LO_ALIAS_STATE_FILE
        wifi.LO_ALIAS_STATE_FILE = os.path.join(tmpdir, 'lo-alias-state.json')
        return fn(wifi)
    finally:
        fqlan.FORGED_STATE_FILE = old_forged
        if old_alias is not None:
            import manager.wifi as wifi
            wifi.LO_ALIAS_STATE_FILE = old_alias
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_unforge_restores_the_real_gateway_mac():
    """The retraction has to name the real MACs, not the forged ones."""
    def run(wifi):
        sockets = []
        real_socket = install_fake_socket(sockets)
        real_interface = fqlan.get_lan_interface
        fqlan.get_lan_interface = lambda: 'wlan0'
        try:
            fqlan.FORGED = (GATEWAY_IP, GATEWAY_MAC, MY_MAC,
                            [(VICTIM_IP, VICTIM_MAC)])
            assert fqlan.unforge() is True
        finally:
            fqlan.socket.socket = real_socket
            fqlan.get_lan_interface = real_interface
        frames = sockets[0].frames
        # 3 rounds x 2 frames
        assert len(frames) == 6, 'expected 6 frames, got %d' % len(frames)
        replies = arp_replies(frames[:2])
        victim_view = [r for r in replies if r['tpa'] == VICTIM_IP][0]
        assert victim_view['spa'] == GATEWAY_IP, victim_view
        assert victim_view['sha'] == GATEWAY_MAC, \
            'victim must be told the real gateway mac, got %s' % victim_view['sha']
        assert victim_view['tha'] == VICTIM_MAC, victim_view
        gateway_view = [r for r in replies if r['tpa'] == GATEWAY_IP][0]
        assert gateway_view['spa'] == VICTIM_IP, gateway_view
        assert gateway_view['sha'] == VICTIM_MAC, \
            'gateway must be told the real victim mac, got %s' % gateway_view['sha']
        assert fqlan.FORGED is None, 'the lie must be forgotten after retracting'
        print('unforge: told %s the gateway is %s, and %s the victim is %s'
              % (VICTIM_IP, GATEWAY_MAC, GATEWAY_IP, VICTIM_MAC))
    with_temp_state(run)


def test_unforge_is_a_no_op_when_nothing_was_forged():
    """Cleanup runs unconditionally on shutdown, so it must not explode (or
    open a raw socket) when Pick & Play was never used."""
    def run(wifi):
        sockets = []
        real_socket = install_fake_socket(sockets)
        real_interface = fqlan.get_lan_interface
        fqlan.get_lan_interface = lambda: 'wlan0'
        try:
            fqlan.FORGED = None
            assert fqlan.unforge() is False
        finally:
            fqlan.socket.socket = real_socket
            fqlan.get_lan_interface = real_interface
        assert sockets == [], 'no socket should be opened when nothing was forged'
        print('unforge: no-op without a forged state')
    with_temp_state(run)


def test_unforge_uses_the_persisted_state_after_a_restart():
    """`manager/main.py clean` is a fresh interpreter: it has the file, not
    FORGED, and it is the last chance to fix the victims."""
    def run(wifi):
        with open(fqlan.FORGED_STATE_FILE, 'w') as f:
            json.dump({'from_ip': GATEWAY_IP, 'from_mac': GATEWAY_MAC,
                       'to_mac': MY_MAC,
                       'victims': [[VICTIM_IP, VICTIM_MAC]]}, f)
        sockets = []
        real_socket = install_fake_socket(sockets)
        real_interface = fqlan.get_lan_interface
        fqlan.get_lan_interface = lambda: 'wlan0'
        try:
            fqlan.FORGED = None
            assert fqlan.unforge() is True
        finally:
            fqlan.socket.socket = real_socket
            fqlan.get_lan_interface = real_interface
        replies = arp_replies(sockets[0].frames[:2])
        victim_view = [r for r in replies if r['tpa'] == VICTIM_IP][0]
        assert victim_view['sha'] == GATEWAY_MAC, victim_view
        assert not os.path.exists(fqlan.FORGED_STATE_FILE), \
            'the handoff file must be removed once the lie is retracted'
        print('unforge: retracted from the persisted state file')
    with_temp_state(run)


def test_unforge_keeps_the_state_when_it_fails():
    """If the correction never went out, the next attempt has to still know
    what to correct."""
    def run(wifi):
        with open(fqlan.FORGED_STATE_FILE, 'w') as f:
            json.dump({'from_ip': GATEWAY_IP, 'from_mac': GATEWAY_MAC,
                       'to_mac': MY_MAC,
                       'victims': [[VICTIM_IP, VICTIM_MAC]]}, f)
        real_socket = fqlan.socket.socket

        def broken_socket(*args, **kwargs):
            raise OSError('no raw sockets here')

        fqlan.socket.socket = broken_socket
        try:
            fqlan.FORGED = None
            assert fqlan.unforge() is False
        finally:
            fqlan.socket.socket = real_socket
        assert os.path.exists(fqlan.FORGED_STATE_FILE), \
            'a failed retraction must keep the state for the next attempt'
        print('unforge: failed retraction keeps the state file')
    with_temp_state(run)


def test_stop_forge_kills_the_greenlet_and_retracts():
    def run(wifi):
        sockets = []
        real_socket = install_fake_socket(sockets)
        real_interface = fqlan.get_lan_interface
        fqlan.get_lan_interface = lambda: 'wlan0'
        real_unforge = fqlan.unforge
        calls = []
        fqlan.unforge = lambda: calls.append(True)
        try:
            fqlan.FORGED = (GATEWAY_IP, GATEWAY_MAC, MY_MAC,
                            [(VICTIM_IP, VICTIM_MAC)])
            lan_device.forge_greenlet = _FakeGreenlet()
            lan_device.stop_forge()
        finally:
            fqlan.socket.socket = real_socket
            fqlan.get_lan_interface = real_interface
            fqlan.unforge = real_unforge
            lan_device.forge_greenlet = None
        assert calls == [True], 'stop_forge has to retract the ARP lie'
        print('stop_forge: killed the greenlet and retracted')
    with_temp_state(run)


class _FakeGreenlet(object):
    def __init__(self):
        self.killed = False

    def kill(self):
        self.killed = True


def record(commands, command):
    """Stand-in for wifi.shell_execute that also answers the loopback query."""
    commands.append(command)
    if 'addr show dev lo' in command:
        return '2: lo: <LOOPBACK,UP> mtu 65536\n    inet 10.1.2.3/32 scope host lo\n'
    return ''


def test_udp443_is_rejected_in_the_filter_table():
    """mangle/PREROUTING refuses REJECT ("Invalid argument"), so the rule has to
    live in filter/FORWARD; and it must not be moved into an fq_* chain, which
    the manager flushes wholesale on shutdown."""
    import manager.main as main
    rules = main.UDP443_REJECT_RULES
    assert len(rules) == 1, rules
    signature, (table, chain, rule_text) = rules[0]
    assert table == 'filter', table
    assert chain == 'FORWARD', chain
    assert '-p udp --dport 443' in rule_text, rule_text
    assert '--reject-with icmp-port-unreachable' in rule_text, rule_text
    # hotspot clients are really NATed, not proxied
    assert '! -s 10.24.1.0/24' in rule_text, rule_text
    assert signature['target'] == 'REJECT', signature
    assert signature['extra'] == 'udp dpt:443 reject-with icmp-port-unreachable', signature
    print('udp/443: filter/FORWARD %s' % rule_text)


def test_udp443_signature_matches_what_iptables_prints():
    """A signature that never matches makes every start add another copy of the
    rule -- after a few restarts the FORWARD chain is full of duplicates."""
    import manager.main as main
    signature, (table, chain, rule_text) = main.UDP443_REJECT_RULES[0]
    printed = {
        'pkts': '0', 'bytes': '0', 'target': 'REJECT', 'prot': 'udp', 'opt': '--',
        'iface_in': '*', 'iface_out': '*', 'source': '!10.24.1.0/24',
        'destination': '0.0.0.0/0',
        'extra': 'udp dpt:443 reject-with icmp-port-unreachable',
    }
    checked = dict(signature)
    checked.pop('optional', None)
    missing = set(checked.items()) - set(printed.items())
    assert not missing, 'signature never matches a real -L row: %s' % (missing,)
    print('udp/443: signature matches the printed row')


def test_teardown_restores_what_setup_changed():
    """ip_forward and the FORWARD policy are global: leaving them at 1/ACCEPT
    turns the phone into a router for the whole LAN."""
    def run(wifi):
        commands = []
        real_shell_execute = wifi.shell_execute
        real_delete_rules = wifi.iptables.delete_rules
        wifi.shell_execute = lambda command: record(commands, command)
        wifi.iptables.delete_rules = lambda rules, to_fq_chain=True: None
        try:
            wifi.saved_ipv4_forward = '0'
            wifi.saved_forward_policy = 'DROP'
            wifi.teardown_lo_alias()
        finally:
            wifi.shell_execute = real_shell_execute
            wifi.iptables.delete_rules = real_delete_rules
        joined = '\n'.join(commands)
        assert 'addr del 10.1.2.3/32 dev lo' in joined, joined
        assert 'iptables -P FORWARD DROP' in joined, joined
        assert 'echo 0 > /proc/sys/net/ipv4/ip_forward' in joined, joined
        # the unportable form must be gone
        assert 'lo:1 0.0.0.0' not in joined, joined
        print('teardown: restored FORWARD=DROP and ip_forward=0')
    with_temp_state(run)


def test_teardown_reads_the_persisted_state():
    """`clean` is a separate process, so it only has the file."""
    def run(wifi):
        with open(wifi.LO_ALIAS_STATE_FILE, 'w') as f:
            json.dump({'ipv4_forward': '0', 'forward_policy': 'DROP'}, f)
        commands = []
        real_shell_execute = wifi.shell_execute
        real_delete_rules = wifi.iptables.delete_rules
        wifi.shell_execute = lambda command: record(commands, command)
        wifi.iptables.delete_rules = lambda rules, to_fq_chain=True: None
        try:
            wifi.saved_ipv4_forward = None
            wifi.saved_forward_policy = None
            wifi.teardown_lo_alias()
        finally:
            wifi.shell_execute = real_shell_execute
            wifi.iptables.delete_rules = real_delete_rules
            wifi.saved_ipv4_forward = None
            wifi.saved_forward_policy = None
        joined = '\n'.join(commands)
        assert 'iptables -P FORWARD DROP' in joined, joined
        assert 'echo 0 > /proc/sys/net/ipv4/ip_forward' in joined, joined
        assert not os.path.exists(wifi.LO_ALIAS_STATE_FILE), \
            'the handoff file must be removed once restored'
        print('teardown: restored from the persisted state file')
    with_temp_state(run)


def test_teardown_skips_restore_when_nothing_was_saved():
    """A device that never ran setup_lo_alias() must not be told to switch
    forwarding off -- that value is unknown, not zero."""
    def run(wifi):
        commands = []
        real_shell_execute = wifi.shell_execute
        real_delete_rules = wifi.iptables.delete_rules
        wifi.shell_execute = lambda command: record(commands, command)
        wifi.iptables.delete_rules = lambda rules, to_fq_chain=True: None
        try:
            wifi.saved_ipv4_forward = None
            wifi.saved_forward_policy = None
            wifi.teardown_lo_alias()
        finally:
            wifi.shell_execute = real_shell_execute
            wifi.iptables.delete_rules = real_delete_rules
        joined = '\n'.join(commands)
        assert 'ip_forward' not in joined, joined
        assert '-P FORWARD' not in joined, joined
        assert 'addr del 10.1.2.3/32 dev lo' in joined, joined
        print('teardown: unknown state left untouched')
    with_temp_state(run)


def test_clean_retracts_the_arp_lie_first():
    """Order matters: retracting is only useful while we still forward."""
    import manager.main as main
    order = []
    real_unforge = main.fqlan.unforge
    real_flush = main.iptables.flush_fq_chain
    real_teardown = main.wifi.teardown_lo_alias
    real_delete = main.iptables.delete_rules
    real_output = main.shell.check_output
    main.fqlan.unforge = lambda: order.append('unforge')
    main.iptables.flush_fq_chain = lambda: order.append('flush')
    main.wifi.teardown_lo_alias = lambda: order.append('teardown')
    main.iptables.delete_rules = lambda rules, to_fq_chain=True: order.append('delete')
    main.shell.check_output = lambda args: ''
    try:
        main.clean()
    finally:
        main.fqlan.unforge = real_unforge
        main.iptables.flush_fq_chain = real_flush
        main.wifi.teardown_lo_alias = real_teardown
        main.iptables.delete_rules = real_delete
        main.shell.check_output = real_output
    assert order[0] == 'unforge', order
    assert 'teardown' in order, order
    assert 'delete' in order, order
    print('clean: %s' % ' -> '.join(order))


def test_pick_and_play_page_says_it_is_ipv4_tcp_only():
    """The UI has to say what is covered, otherwise 'no youtube' looks like a
    bug instead of a documented limit."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        '..', 'fqsocks', 'templates', 'home.html')
    with open(path, encoding='utf-8') as f:
        html = f.read()
    start = html.index('<a name="pick-and-play"></a>')
    end = html.index('{% endif %}', start)
    section = html[start:end]
    assert 'Only IPv4 TCP is covered' in section, \
        'the English blurb must state the IPv4/TCP limit'
    assert '只覆盖 IPv4 TCP' in section, 'the Chinese blurb must state it too'
    assert 'QUIC' in section, 'the UDP 443 behaviour should be explained'
    print('page: both blurbs state the IPv4 TCP limit')


def main():
    test_unforge_restores_the_real_gateway_mac()
    test_unforge_is_a_no_op_when_nothing_was_forged()
    test_unforge_uses_the_persisted_state_after_a_restart()
    test_unforge_keeps_the_state_when_it_fails()
    test_stop_forge_kills_the_greenlet_and_retracts()
    test_udp443_is_rejected_in_the_filter_table()
    test_udp443_signature_matches_what_iptables_prints()
    test_teardown_restores_what_setup_changed()
    test_teardown_reads_the_persisted_state()
    test_teardown_skips_restore_when_nothing_was_saved()
    test_clean_retracts_the_arp_lie_first()
    test_pick_and_play_page_says_it_is_ipv4_tcp_only()
    print('ALL TESTS PASSED')


if __name__ == '__main__':
    main()
