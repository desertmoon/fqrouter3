#!/usr/bin/env python
import argparse
import logging
import sys
import logging.handlers
import math
import os
import socket
import struct
import subprocess
import re
import binascii
import select
import json
import random
import shlex
import contextlib

import gevent.monkey
import dpkt


LOGGER = logging.getLogger('fqlan')

LAN_INTERFACE = None
IP_COMMAND = None
IFCONFIG_COMMAND = None
# What the running forge greenlet is currently claiming, so the lie can be
# retracted. Kept as module state rather than a greenlet local because the
# cleanup runs after the greenlet is killed, and during shutdown from a signal
# handler where no greenlet of ours is running at all.
FORGED = None
RE_IFCONFIG_IP = re.compile(r'inet addr:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
RE_MAC_ADDRESS = re.compile(r'[0-9a-f]+:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+')
RE_DEFAULT_GATEWAY = re.compile(r'default via (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
RE_IP_RANGE = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d+)')
RE_DEFAULT_INTERFACE = re.compile(r'dev\s+(.+?)\s+')
ETH_ADDR_BROADCAST = b'\xff\xff\xff\xff\xff\xff'
ETH_ADDR_UNSPEC = b'\x00\x00\x00\x00\x00\x00'
SO_MARK = 36


def main():
    global LAN_INTERFACE
    global IFCONFIG_COMMAND
    global IP_COMMAND

    gevent.monkey.patch_all(thread=False)
    argument_parser = argparse.ArgumentParser()
    argument_parser.add_argument('--log-file')
    argument_parser.add_argument('--log-level', choices=['INFO', 'DEBUG'], default='INFO')
    argument_parser.add_argument('--lan-interface', default='eth0')
    argument_parser.add_argument('--ifconfig-command')
    argument_parser.add_argument('--ip-command')
    sub_parsers = argument_parser.add_subparsers()
    scan_parser = sub_parsers.add_parser('scan', help='scan LAN devices')
    scan_parser.add_argument('--hostname', action='store_true')
    scan_parser.add_argument('--mark')
    scan_parser.add_argument('--factor', default=1)
    scan_parser.add_argument('ip', help='ipv4 address', nargs='*')
    scan_parser.set_defaults(handler=handle_scan)
    forge_parser = sub_parsers.add_parser('forge', help='forge the mac of ip')
    forge_parser.add_argument('--from-ip', help='default to the gateway ip')
    forge_parser.add_argument('--from-mac', help='default to the gateway mac')
    forge_parser.add_argument('--to-ip', help='default to my ip, choose to fill either --to-ip or --to-mac')
    forge_parser.add_argument('--to-mac', help='default to my mac, choose to fill either --to-ip or --to-mac')
    forge_parser.add_argument('victim', help='ip,mac', nargs='+')
    forge_parser.set_defaults(handler=forge)
    args = argument_parser.parse_args()
    LAN_INTERFACE = args.lan_interface
    IFCONFIG_COMMAND = args.ifconfig_command
    IP_COMMAND = args.ip_command
    log_level = getattr(logging, args.log_level)
    logging.basicConfig(stream=sys.stdout, level=log_level, format='%(asctime)s %(levelname)s %(message)s')
    if args.log_file:
        handler = logging.handlers.RotatingFileHandler(
            args.log_file, maxBytes=1024 * 32, backupCount=0)
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
        handler.setLevel(log_level)
        logging.getLogger('fqlan').addHandler(handler)
    kwargs = {k: getattr(args, k) for k in vars(args) if k not in {
        'handler', 'log_file', 'log_level', 'lan_interface', 'ifconfig_command', 'ip_command'}}
    try:
        args.handler(**kwargs)
    except:
        LOGGER.exception('failed to handle: %s %s' % (args.handler, str(kwargs)))


def forge(victim, from_ip=None, from_mac=None, to_ip=None, to_mac=None):
    global FORGED
    LOGGER.info('forge started, victims: %s' % str(victim))
    my_ip, my_mac = get_ip_and_mac()
    to_mac = to_mac or arping(my_ip, my_mac, to_ip)
    if not to_mac:
        to_ip, to_mac = my_ip, my_mac
    victims = [v.split(',') if isinstance(v, str) else v for v in victim]
    for i in range(3):
        try:
            sock = socket.socket(socket.PF_PACKET, socket.SOCK_RAW)
            with contextlib.closing(sock):
                sock.bind((get_lan_interface(), dpkt.ethernet.ETH_TYPE_ARP))
                from_ip = from_ip or get_default_gateway()
                from_mac = from_mac or arping(my_ip, my_mac, from_ip)
                LOGGER.info('forge from: %s %s' % (from_ip, from_mac))
                LOGGER.info('forge to: %s %s' % (to_ip, to_mac))
                # Remember what we are claiming so unforge() can take it back
                # even after this greenlet is killed: the victims keep using
                # the lie until their ARP cache expires.
                FORGED = (from_ip, from_mac, to_mac, [tuple(v) for v in victims])
                write_forged_state(from_ip, from_mac, to_mac, victims)
                while True:
                    for victim_ip, victim_mac in victims:
                        LOGGER.info('forge victim %s %s' % (victim_ip, victim_mac))
                        send_forged_arp(sock, victim_ip, victim_mac, from_ip, from_mac, to_mac)
                    gevent.sleep(3)
            return True
        except gevent.GreenletExit:
            return True
        except:
            LOGGER.exception('failed to send forged default gateway, retry in 10 seconds')
            gevent.sleep(10)
    LOGGER.error('give up forge')
    return False


def unforge():
    """Tell every victim the truth again: the gateway is the gateway, not us.

    Forge only stops lying when the greenlet dies, but the victims believe the
    last reply they got, so killing the greenlet leaves them pointing at a MAC
    that no longer forwards -- they are offline until their ARP cache expires.
    This is safe to call when nothing was forged, and it must be called from
    the shutdown hook too, which is why it opens its own socket instead of
    reusing the greenlet's.
    """
    global FORGED
    forged = FORGED or read_forged_state()
    if not forged:
        FORGED = None
        return False
    from_ip, from_mac, to_mac, victims = forged
    LOGGER.info('unforge started, victims: %s' % str(victims))
    try:
        sock = socket.socket(socket.PF_PACKET, socket.SOCK_RAW)
        with contextlib.closing(sock):
            sock.bind((get_lan_interface(), dpkt.ethernet.ETH_TYPE_ARP))
            for i in range(3):
                for victim_ip, victim_mac in victims:
                    # Repeat: a single frame can be lost, and the whole point
                    # of this function is to not leave a host offline.
                    restore_arp(sock, victim_ip, victim_mac, from_ip, from_mac)
                pause(0.2)
        # Only forget the lie once the correction actually went out, so a
        # failure here can still be retried by the next call.
        FORGED = None
        clear_forged_state()
        LOGGER.info('unforge done')
        return True
    except:
        LOGGER.exception('failed to restore the real default gateway')
        return False


FORGED_STATE_FILE = '/data/data/fq.router2/forged.json'


def write_forged_state(from_ip, from_mac, to_mac, victims):
    """Persist the lie so `manager/main.py clean` can retract it.

    clean runs in its own interpreter, after this one is gone, and the victims
    keep pointing at us until their ARP cache expires -- so the handoff has to
    survive the process.
    """
    try:
        with open(FORGED_STATE_FILE, 'w') as f:
            json.dump({
                'from_ip': from_ip, 'from_mac': from_mac, 'to_mac': to_mac,
                'victims': [list(v) for v in victims]}, f)
    except:
        LOGGER.exception('failed to persist the forged arp state')


def read_forged_state():
    try:
        with open(FORGED_STATE_FILE) as f:
            state = json.load(f)
        return (state['from_ip'], state['from_mac'], state['to_mac'],
                [tuple(v) for v in state['victims']])
    except:
        return None


def clear_forged_state():
    try:
        os.remove(FORGED_STATE_FILE)
    except:
        pass


def pause(seconds):
    """Sleep between frames without requiring a working gevent hub.

    unforge() also runs from the shutdown hook, which sets shell.RAW because a
    signal handler must not switch greenlets. Losing the pause there is fine:
    the frames just go out back to back.
    """
    try:
        gevent.sleep(seconds)
    except:
        pass


def restore_arp(sock, victim_ip, victim_mac, from_ip, from_mac):
    """Two replies that undo send_forged_arp: real MACs on both sides."""
    # Victim's view: "the gateway's MAC is the gateway's MAC".
    arp = dpkt.arp.ARP()
    arp.sha = eth_aton(from_mac)
    arp.spa = socket.inet_aton(from_ip)
    arp.tha = eth_aton(victim_mac)
    arp.tpa = socket.inet_aton(victim_ip)
    arp.op = dpkt.arp.ARP_OP_REPLY
    eth = dpkt.ethernet.Ethernet()
    eth.src = arp.sha
    eth.dst = eth_aton(victim_mac)
    eth.data = arp
    eth.type = dpkt.ethernet.ETH_TYPE_ARP
    sock.send(bytes(eth))
    # Gateway's view: "the victim's MAC is the victim's MAC".
    arp = dpkt.arp.ARP()
    arp.sha = eth_aton(victim_mac)
    arp.spa = socket.inet_aton(victim_ip)
    arp.tha = eth_aton(from_mac)
    arp.tpa = socket.inet_aton(from_ip)
    arp.op = dpkt.arp.ARP_OP_REPLY
    eth = dpkt.ethernet.Ethernet()
    eth.src = arp.sha
    eth.dst = eth_aton(from_mac)
    eth.data = arp
    eth.type = dpkt.ethernet.ETH_TYPE_ARP
    sock.send(bytes(eth))


def send_forged_arp(sock, victim_ip, victim_mac, from_ip, from_mac, to_mac):
    arp = dpkt.arp.ARP()
    arp.sha = eth_aton(to_mac)
    arp.spa = socket.inet_aton(from_ip)
    arp.tha = eth_aton(victim_mac)
    arp.tpa = socket.inet_aton(victim_ip)
    arp.op = dpkt.arp.ARP_OP_REPLY
    eth = dpkt.ethernet.Ethernet()
    eth.src = arp.sha
    eth.dst = eth_aton(victim_mac)
    eth.data = arp
    eth.type = dpkt.ethernet.ETH_TYPE_ARP
    sock.send(bytes(eth))
    arp = dpkt.arp.ARP()
    arp.sha = eth_aton(to_mac)
    arp.spa = socket.inet_aton(victim_ip)
    arp.tha = eth_aton(from_mac)
    arp.tpa = socket.inet_aton(from_ip)
    arp.op = dpkt.arp.ARP_OP_REPLY
    eth = dpkt.ethernet.Ethernet()
    eth.src = arp.sha
    eth.dst = eth_aton(from_mac)
    eth.data = arp
    eth.type = dpkt.ethernet.ETH_TYPE_ARP
    sock.send(bytes(eth))


def handle_scan(ip, hostname, mark, factor):
    for result in scan(ip, hostname, mark, factor):
        sys.stderr.write(json.dumps(result))
        sys.stderr.write('\n')


def scan(ip_range=None, should_resolve_hostname=True, mark=None, factor=1):
    factor = int(factor)
    my_ip, my_mac = get_ip_and_mac()
    if not my_ip:
        return
    if not my_mac:
        return
    ip_range = ip_range or [get_default_ip_range()]
    LOGGER.info('scan %s' % ip_range)
    greenlets = []
    default_gateway = get_default_gateway()
    if should_resolve_hostname and mark:
        ensure_mark_route(mark)
    for found_ip, found_mac in arping_list(my_ip, my_mac, list_ip(ip_range, factor), factor):
        if found_ip == my_ip:
            LOGGER.info('skip my ip: %s %s' % (found_ip, found_mac))
            continue
        if found_ip == default_gateway:
            LOGGER.info('skip default gateway: %s %s' % (found_ip, found_mac))
            continue
        LOGGER.info('discovered: %s %s' % (found_ip, found_mac))
        if should_resolve_hostname:
            greenlets.append(gevent.spawn(resolve_hostname, mark, default_gateway, found_ip, found_mac))
        else:
            result = [found_ip, found_mac]
            LOGGER.info('found: %s' % result)
            yield result
    if should_resolve_hostname:
        for greenlet in greenlets:
            result = list(greenlet.get())
            LOGGER.info('found: %s' % result)
            yield result
    LOGGER.info('scan %s completed' % ip_range)


def resolve_hostname(mark, default_gateway, ip, mac):
    sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_DGRAM)
    with contextlib.closing(sock):
        if mark:
            sock.setsockopt(socket.SOL_SOCKET, SO_MARK, eval(mark))
        sock.setblocking(0)
        domain = '%s.in-addr.arpa' % ('.'.join(reversed(ip.split('.'))))
        request = dpkt.dns.DNS(id=get_transaction_id(), qd=[dpkt.dns.DNS.Q(name=domain, type=dpkt.dns.DNS_PTR)])
        sock.sendto(bytes(request), (default_gateway, 53))
        ins, outs, errors = select.select([sock], [], [sock], 1)
        if errors:
            raise Exception('socket error: %s' % errors)
        if sock in ins:
            response = dpkt.dns.DNS(sock.recv(8192))
            if response.an:
                hostname = response.an[0].ptrname
                return ip, mac, hostname
        return ip, mac, ''


def get_transaction_id():
    return random.randint(1, 65535)


def arping(my_ip, my_mac, ip):
    if not ip:
        return None
    # arping_list yields every ARP reply seen in the capture window, including
    # replies to other hosts (the gateway answers constantly), so filter by the
    # address we actually asked about.
    for found_ip, found_mac in arping_list(my_ip, my_mac, [ip], 1):
        if found_ip == ip:
            return found_mac
    raise Exception('mac not found for %s' % ip)


def arping_list(my_ip, my_mac, ip_list, factor):
    sock = socket.socket(socket.PF_PACKET, socket.SOCK_RAW)
    with contextlib.closing(sock):
        sock.bind((LAN_INTERFACE, dpkt.ethernet.ETH_TYPE_ARP))
        for ip in ip_list:
            send_arp_request(sock, my_mac, my_ip, ip)
        count = 0
        found_set = set()
        while True:
            ins, outs, errors = select.select([sock], [], [sock], 0.5)
            if errors:
                raise Exception('socket error: %s' % errors)
            if ins:
                found_ip, found_mac = receive_arp_reply(ins[0])
                if (found_ip, found_mac) not in found_set:
                    found_set.add((found_ip, found_mac))
                    yield (found_ip, found_mac)
            else:
                count += 1
                if count > 2 * factor: # no response for 1 seconds
                    break


def send_arp_request(sock, my_mac, my_ip, request_ip):
    arp = dpkt.arp.ARP()
    arp.sha = eth_aton(my_mac)
    arp.spa = socket.inet_aton(my_ip)
    arp.tha = ETH_ADDR_UNSPEC
    arp.tpa = socket.inet_aton(request_ip)
    arp.op = dpkt.arp.ARP_OP_REQUEST
    eth = dpkt.ethernet.Ethernet()
    eth.src = arp.sha
    eth.dst = ETH_ADDR_BROADCAST
    eth.data = arp
    eth.type = dpkt.ethernet.ETH_TYPE_ARP
    sock.send(bytes(eth))


def receive_arp_reply(sock):
    eth = dpkt.ethernet.Ethernet(sock.recv(8192))
    arp = eth.data
    return socket.inet_ntoa(arp.spa), eth_ntoa(arp.sha)


def eth_aton(mac):
    sp = mac.split(':')
    mac = ''.join(sp)
    return binascii.unhexlify(mac)


def eth_ntoa(mac):
    return binascii.hexlify(mac).decode('ascii')


def list_ip(ip_list, factor):
    ip_set = set()
    for ip in ip_list:
        if '/' in ip:
            start_ip, _, netmask = ip.partition('/')
            netmask = int(netmask)
            if netmask < 24:
                raise Exception('only support /24 or smaller ip range')
            start_ip_as_int = ip_to_int(start_ip)
            for i in range(int(math.pow(2, 32 - netmask))):
                ip_set.add(start_ip_as_int + i)
        else:
            ip_set.add(ip_to_int(ip))
    for j in range(2 * factor): # repeat the random scan twice
        ip_list = list(ip_set)
        done = False
        while not done:
            for i in range(32):
                if not ip_list:
                    done = True
                    break
                ip_as_int = random.choice(ip_list) # random scan for apple device
                ip_list.remove(ip_as_int)
                yield int_to_ip(ip_as_int)
            gevent.sleep(0.1)


def ip_to_int(ip):
    return struct.unpack('!i', socket.inet_aton(ip))[0]


def int_to_ip(ip_as_int):
    return socket.inet_ntoa(struct.pack('!i', ip_as_int))


def get_default_ip_range():
    for line in get_ip_route_output().splitlines():
        if 'dev %s' % get_lan_interface() in line:
            match = RE_IP_RANGE.search(line)
            if match:
                return match.group(0)
    raise Exception('failed to find default ip range')


def get_default_gateway():
    """Return the default gateway address on the LAN interface.

    Android keeps the default route in a per-interface table (``table wlan0``,
    numbered 1000+) rather than in ``main``, so a plain ``ip route`` shows no
    default at all. ``ip route show table all`` lists every table and is the
    only form that works with both busybox and toybox.
    """
    interface = get_lan_interface()
    # busybox needs the applet name spelled out: "busybox ip route", not
    # "busybox route" (the latter exits 127)
    ip_command = '%s ip' % IP_COMMAND if IP_COMMAND and 'busybox' in IP_COMMAND else (IP_COMMAND or 'ip')
    outputs = []
    for command in (
            '%s -4 route show table all' % ip_command,
            '%s -4 route show table %s' % (ip_command, interface),
            '%s -4 route' % ip_command):
        try:
            outputs.append(_decode(subprocess.check_output(
                shlex.split(command), stderr=subprocess.STDOUT)))
        except (subprocess.CalledProcessError, OSError):
            continue
    for output in outputs:
        for line in output.splitlines():
            if 'default' not in line:
                continue
            if 'dev %s' % interface not in line:
                continue
            match = RE_DEFAULT_GATEWAY.search(line)
            if match:
                return match.group(1)
    gateway = read_proc_net_route_gateway(interface)
    if gateway:
        return gateway
    raise Exception('failed to find default gateway')


def ensure_mark_route(mark, interface=None):
    """Route packets carrying ``mark`` through the LAN interface table.

    Android keeps the default route in a per-interface table (``table wlan0``,
    id 1000+), so a marked socket matches no ``ip rule`` and falls through to
    ``main``, which has no default route: sendto() then fails with
    ENETUNREACH. Adding a dedicated rule pointing at the interface table makes
    marked traffic routable.

    ``busybox ip rule`` cannot parse interface names ("invalid argument 'wlan0'
    to 'table ID'"), so the system ``ip`` binary is used when it exists.
    """
    interface = interface or get_lan_interface()
    if not interface:
        return False
    mark_int = eval(mark) if isinstance(mark, str) else mark
    ip_command = '/system/bin/ip'
    if not os.path.exists(ip_command):
        ip_command = IP_COMMAND or 'ip'
        if 'busybox' in ip_command:
            # busybox ip rule does not accept interface names as tables
            return False
    # the rule may already be there from a previous run
    try:
        subprocess.check_output(
            [ip_command, 'rule', 'del', 'fwmark', hex(mark_int)],
            stderr=subprocess.STDOUT)
    except (subprocess.CalledProcessError, OSError):
        pass
    try:
        subprocess.check_output(
            [ip_command, 'rule', 'add', 'fwmark', hex(mark_int), 'lookup', interface],
            stderr=subprocess.STDOUT)
    except (subprocess.CalledProcessError, OSError) as e:
        LOGGER.warning('failed to add ip rule for fwmark %s: %s' % (hex(mark_int), e))
        return False
    LOGGER.info('added ip rule: fwmark %s lookup %s' % (hex(mark_int), interface))
    return True


def teardown_mark_route(mark):
    """Remove the rule installed by ensure_mark_route()."""
    mark_int = eval(mark) if isinstance(mark, str) else mark
    ip_command = '/system/bin/ip'
    if not os.path.exists(ip_command):
        ip_command = IP_COMMAND or 'ip'
    try:
        subprocess.check_output(
            [ip_command, 'rule', 'del', 'fwmark', hex(mark_int)],
            stderr=subprocess.STDOUT)
        LOGGER.info('removed ip rule: fwmark %s' % hex(mark_int))
    except (subprocess.CalledProcessError, OSError):
        pass


def read_proc_net_route_gateway(interface):
    """Read the gateway from /proc/net/route for the given interface."""
    routes = read_proc_net_route()
    if not routes:
        return None
    for route in routes:
        if route['iface'] != interface:
            continue
        if route['is_default'] and '0.0.0.0' != route['gateway']:
            return route['gateway']
    return None


def _decode(output):
    if isinstance(output, bytes):
        return output.decode('utf-8', 'replace')
    return output


def read_proc_net_route():
    """Read the kernel routing table directly.

    ``ip route`` needs NET_ADMIN-like access on some devices (Android app
    processes get EACCES from busybox) and is also missing from minimal
    busybox builds, so always keep /proc/net/route as a fallback.
    """
    try:
        with open('/proc/net/route') as f:
            lines = f.read().splitlines()
    except (IOError, OSError):
        return None
    routes = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        iface = fields[0]
        try:
            dst = int_to_ip(int(fields[1], 16))
            gateway = int_to_ip(int(fields[2], 16))
            flags = int(fields[3], 16)
            mask = int_to_ip(int(fields[7], 16))
        except (ValueError, TypeError):
            continue
        routes.append({
            'iface': iface,
            'dst': dst,
            'gateway': gateway,
            'flags': flags,
            'mask': mask,
            'is_default': 0 == int(fields[1], 16) and 0 == int(fields[7], 16),
        })
    return routes


def get_ip_route_output():
    if IP_COMMAND:
        try:
            return _decode(subprocess.check_output(
                [IP_COMMAND, 'ip' if 'busybox' in IP_COMMAND else '', 'route'],
                stderr=subprocess.STDOUT))
        except (subprocess.CalledProcessError, OSError) as e:
            LOGGER.error('failed to run ip route: %s' % e)
    else:
        try:
            return _decode(subprocess.check_output('ip route', stderr=subprocess.STDOUT, shell=True))
        except (subprocess.CalledProcessError, OSError) as e:
            LOGGER.error('failed to run ip route: %s' % e)
    routes = read_proc_net_route()
    if routes is None:
        # /proc is unreadable in the Android app sandbox; synthesise a single
        # default route pointing at the interface we guessed from if_nameindex
        guessed = guess_default_interface()
        if guessed:
            LOGGER.warning('routing table unreadable, guessed default interface: %s' % guessed)
            return 'default via 0.0.0.0 dev %s' % guessed
        raise Exception('failed to read routing table')
    lines = []
    for route in routes:
        if route['is_default']:
            if '0.0.0.0' != route['gateway']:
                lines.append('default via %s dev %s' % (route['gateway'], route['iface']))
            else:
                lines.append('default dev %s' % route['iface'])
        else:
            lines.append('%s/%s dev %s' % (route['dst'], route['mask'], route['iface']))
    return '\n'.join(lines)


def list_interface_ips():
    """Enumerate (iface, ip) pairs without shelling out.

    Android app sandboxes deny /proc/net/route and /sys/class/net to
    untrusted_app, so socket.if_nameindex() + SIOCGIFADDR is the only
    reliable way to find the interface that actually has an address.
    """
    pairs = []
    try:
        indexes = socket.if_nameindex()
    except (OSError, AttributeError):
        return pairs
    for _, name in indexes:
        ip = get_interface_ip_from_ioctl(name)
        if ip:
            pairs.append((name, ip))
    return pairs


#: interfaces that never carry the user's upstream connectivity
_VIRTUAL_IFACE_PREFIXES = ('lo', 'tun', 'sit', 'ip6', 'ip_vti', 'dummy', 'p2p', 'nan')


def guess_default_interface():
    pairs = list_interface_ips()
    if not pairs:
        return None
    # prefer the well known wireless/cellular/ethernet names first
    for preferred in ('wlan0', 'wlan1', 'eth0', 'rmnet0', 'rmnet1', 'rmnet2', 'rmnet_data0'):
        for name, ip in pairs:
            if name == preferred and ip and not ip.startswith('10.25.1.'):
                return name
    for name, ip in pairs:
        if any(name.startswith(prefix) for prefix in _VIRTUAL_IFACE_PREFIXES):
            continue
        if ip and not ip.startswith('127.') and not ip.startswith('10.25.1.'):
            return name
    return None


def get_interface_ip_from_ioctl(interface):
    """Query SIOCGIFADDR directly; no external command, no SELinux issue."""
    if not interface:
        return None
    try:
        import fcntl
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            packed = struct.pack('256s', interface.encode('utf-8')[:15])
            result = fcntl.ioctl(sock.fileno(), 0x8915, packed)  # SIOCGIFADDR
            return socket.inet_ntoa(result[20:24])
        finally:
            sock.close()
    except Exception:
        return None


def get_ip_and_mac():
    try:
        if IFCONFIG_COMMAND:
            output = subprocess.check_output(
                [IFCONFIG_COMMAND, 'ifconfig' if 'busybox' in IFCONFIG_COMMAND else '', get_lan_interface()],
                stderr=subprocess.STDOUT)
        else:
            output = subprocess.check_output('ifconfig %s' % get_lan_interface(), stderr=subprocess.STDOUT, shell=True)
        output = _decode(output).lower()
        match = RE_MAC_ADDRESS.search(output)
        if match:
            mac = match.group(0)
        else:
            mac = None
        match = RE_IFCONFIG_IP.search(output)
        if match:
            ip = match.group(1)
        else:
            ip = None
        return ip, mac
    except subprocess.CalledProcessError as e:
        LOGGER.error('failed to get ip and mac: %s' % e.output)
        return None, None
    except:
        LOGGER.exception('failed to get ip and mac')
        return None, None


def get_lan_interface():
    global LAN_INTERFACE
    if LAN_INTERFACE:
        return LAN_INTERFACE
    else:
        LAN_INTERFACE = get_default_interface()
        return LAN_INTERFACE


def get_default_interface():
    try:
        output = get_ip_route_output()
    except Exception:
        LOGGER.exception('failed to get routing table')
        return guess_default_interface()
    for line in output.splitlines():
        if 'default' not in line:
            continue
        match = RE_DEFAULT_INTERFACE.search(line)
        if match:
            return match.group(1)
    return guess_default_interface()


def get_ip_of_interface(interface):
    if not interface:
        return None
    ip = get_interface_ip_from_ioctl(interface)
    if ip:
        return ip
    try:
        if IFCONFIG_COMMAND:
            output = subprocess.check_output(
                [IFCONFIG_COMMAND, 'ifconfig' if 'busybox' in IFCONFIG_COMMAND else '', interface],
                stderr=subprocess.STDOUT)
        else:
            output = subprocess.check_output(
                'ifconfig %s' % get_default_interface(),
                stderr=subprocess.STDOUT, shell=True)
        output = _decode(output).lower()
        match = RE_IFCONFIG_IP.search(output)
        if match:
            ip = match.group(1)
        else:
            ip = None
        return ip
    except subprocess.CalledProcessError as e:
        LOGGER.error('failed to get ip and mac: %s' % e.output)
        return None, None
    except:
        LOGGER.exception('failed to get ip and mac')
        return None, None


def get_default_interface_ip():
    """Local IPv4 address of the interface carrying the default route.

    Android 14 blocks every in-process way of finding this out: if_nameindex()
    returns EACCES, /proc/net/dev and /sys/class/net are unreadable, and the
    system ip binary cannot bind a netlink socket. The java side therefore
    resolves it through ConnectivityManager and passes it in the environment.
    """
    inherited = os.environ.get('FQROUTER_LOCAL_IP')
    if inherited:
        return inherited
    return get_ip_of_interface(get_default_interface())


if '__main__' == __name__:
    main()