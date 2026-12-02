#!/usr/bin/env python3
"""Single-Wi-Fi preflight launcher for Saturatr V3.4 (Linux/iproute2).
Usage: python3 saturatr_wifi.py prepare
       python3 saturatr_wifi.py run -- --duration 600 --ping-count 300 ...
Options before -- belong to this launcher; options after -- belong to V3.4.
No password is stored or printed by this launcher.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys


def say(*args):
    print(*args, flush=True)


def call(args, *, capture=False, check=True, timeout=20):
    return subprocess.run(args, check=check, text=True,
                          stdout=subprocess.PIPE if capture else None,
                          timeout=timeout)


def ip_json(*args, root=False):
    cmd = (['sudo', '-n'] if root else []) + ['ip', '-4', '-j', *args]
    return json.loads(call(cmd, capture=True).stdout)


def choose_network(routes, interfaces, dev):
    candidates = [r for r in routes
                  if r.get('dst') in ('default', '0.0.0.0/0')
                  and r.get('dev') == dev and r.get('gateway')
                  and r.get('type', 'unicast') == 'unicast'
                  and 'linkdown' not in r.get('flags', [])]
    if not candidates:
        raise ValueError(f'{dev}: no IPv4 default gateway in main table')
    metric = min(int(r.get('metric', 0)) for r in candidates)
    best = [r for r in candidates if int(r.get('metric', 0)) == metric]
    gateways = {r['gateway'] for r in best}
    if len(gateways) != 1:
        raise ValueError('Multiple equal-priority gateways; resolve ambiguity first')
    gateway = ipaddress.IPv4Address(next(iter(gateways)))
    addresses = []
    for interface in interfaces:
        if interface.get('ifname') != dev or 'UP' not in interface.get('flags', []):
            continue
        for a in interface.get('addr_info', []):
            if a.get('family') != 'inet' or a.get('scope') != 'global':
                continue
            if a.get('deprecated') or 'deprecated' in a.get('flags', []):
                continue
            addr = ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
            if gateway in addr.network:
                addresses.append(str(addr.ip))
    addresses = set(addresses)
    preferred = {r.get('prefsrc') for r in best} & addresses
    if len(preferred) == 1:
        source = next(iter(preferred))
    elif len(addresses) == 1:
        source = next(iter(addresses))
    else:
        raise ValueError(f'{dev}: no unique usable IPv4 address for gateway {gateway}')
    return source, str(gateway)


def get_network(dev):
    return choose_network(ip_json('route', 'show', 'table', 'main'),
                          ip_json('addr', 'show', 'dev', dev), dev)


def rule_present(text, server):
    lines = [x.strip() for x in text.splitlines() if re.match(r'^\s*100:', x)]
    expected = re.compile(r'^100:\s+from all to ' + re.escape(server) + r'(?:/32)?\s+lookup main\s*$')
    if any(not expected.fullmatch(x) for x in lines):
        raise ValueError('Priority 100 has a different rule; refusing to change it: ' + '; '.join(lines))
    return bool(lines)


def check_route(routes, dev, source, gateway, label, *, explicit_source=False):
    if len(routes) != 1:
        raise ValueError(f'{label}: ambiguous route: {routes}')
    r = routes[0]
    if r.get('dev') != dev or r.get('gateway') != gateway:
        raise ValueError(f'{label}: wrong interface or gateway: {r}')
    actual_source = r.get('prefsrc') or r.get('src') or r.get('from')
    if actual_source != source and not (explicit_source and actual_source is None):
        raise ValueError(f'{label}: wrong source address: {r}')
    say(f'  OK {label}: {source} via {gateway} dev {dev}')


def prepare(server, dev, tcp_timeout):
    source, gateway = get_network(dev)
    say(f'Wi-Fi: {dev} | IPv4: {source} | gateway: {gateway}')
    # Check priority ownership before changing any route.
    exists = rule_present(call(['ip', '-4', 'rule', 'show'], capture=True).stdout, server)
    subprocess.run(['sudo', '-v'], check=True)
    call(['sudo', '-n', 'ip', '-4', 'route', 'replace', server + '/32',
          'via', gateway, 'dev', dev, 'src', source, 'table', 'main'])
    if not exists:
        call(['sudo', '-n', 'ip', '-4', 'rule', 'add', 'pref', '100',
              'to', server + '/32', 'lookup', 'main'])
    check_route(ip_json('route', 'get', server), dev, source, gateway, 'default destination')
    check_route(ip_json('route', 'get', server, 'ipproto', 'tcp', 'dport', '22'),
                dev, source, gateway, 'SSH TCP/22')
    check_route(ip_json('route', 'get', server, 'from', source, 'ipproto', 'icmp'),
                dev, source, gateway, 'ICMP', explicit_source=True)
    for sport, dport in [('9003', '9001'), ('9004', '9002')]:
        check_route(ip_json('route', 'get', server, 'from', source, 'oif', dev,
                            'ipproto', 'udp', 'sport', sport, 'dport', dport, root=True),
                    dev, source, gateway, f'UDP {sport}->{dport}', explicit_source=True)
    # Real TCP handshake, unlike route lookup; no authentication or port scanning.
    with socket.create_connection((server, 22), timeout=tcp_timeout, source_address=(source, 0)):
        say('  OK TCP/22 connection (authentication not tested)')
    ping = call(['ping', '-4', '-n', '-I', source, '-c', '3', '-W', '2', server],
                check=False, timeout=12)
    if ping.returncode:
        say('WARNING: ICMP probe failed; TCP/22 is reachable. Check ICMP policy and UDP separately.')
    if get_network(dev) != (source, gateway):
        raise ValueError('Wi-Fi address/gateway changed during preflight; run again')
    return source


ALLOWED = {'--server-mode', '--user', '--ssh-password', '--duration', '--ping-count',
           '--ping-interval', '--ping-settle', '--drain-seconds', '--ssh-timeout',
           '--ssh-retries', '--download-timeout', '--results', '--binary', '--payload',
           '--skip-replay', '--no-plot'}


def main():
    argv = sys.argv[1:]
    if '--' in argv:
        i = argv.index('--'); own, forwarded = argv[:i], argv[i+1:]
    else:
        own, forwarded = argv, []
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('mode', choices=['prepare', 'run'])
    p.add_argument('--dev', default='wlp2s0')
    p.add_argument('--server', required=True, help='IPv4 address of your collection server')
    p.add_argument('--workflow', default=str(Path(__file__).resolve().with_name('saturatr_workflow.py')))
    p.add_argument('--tcp-timeout', type=float, default=10)
    p.add_argument('--key-auth', action='store_true', help='do not automatically add password prompt')
    a = p.parse_args(own)
    try:
        server = str(ipaddress.IPv4Address(a.server))
        if not re.fullmatch(r'[a-zA-Z0-9_.:-]+', a.dev):
            raise ValueError('Invalid interface name')
        if not 1 <= a.tcp_timeout <= 60:
            raise ValueError('TCP timeout must be between 1 and 60 seconds')
        if a.mode == 'prepare' and forwarded:
            raise ValueError('Workflow options are only valid in run mode')
        for arg in forwarded:
            if arg.startswith('--') and arg.split('=', 1)[0] not in ALLOWED:
                raise ValueError('Unsupported or conflicting workflow option: ' + arg.split('=', 1)[0])
            if arg.startswith('-') and not arg.startswith('--'):
                raise ValueError('Use full workflow option names and --option=value for values starting with -')
        workflow = Path(a.workflow).expanduser()
        if a.mode == 'run' and not workflow.is_file():
            raise ValueError(f'Workflow script missing: {workflow}')
        if os.geteuid() == 0:
            raise ValueError('Run as your normal user, not sudo; the launcher invokes sudo where needed')
        source = prepare(server, a.dev, a.tcp_timeout)
        say('Preflight passed. UDP delivery and SSH authentication still require the actual workflow.')
        if a.mode == 'run':
            if not a.key_auth and not os.environ.get('SATURATR_SSH_PASSWORD') and not any(x.split('=',1)[0] == '--ssh-password' for x in forwarded):
                forwarded.append('--ssh-password')
            say(f'Starting V3.4 with current IPv4 {source}; do not switch Wi-Fi during this session.')
            os.execv(sys.executable, [sys.executable, str(workflow), 'run', '--server', server,
                                    '--dev', a.dev, '--local-ip', source, *forwarded])
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        # Avoid printing CalledProcessError command arguments (may contain sensitive values).
        if isinstance(e, subprocess.SubprocessError):
            say('ERROR: network preparation command failed or timed out; see preceding output')
        else:
            say(f'ERROR: {e}')
        return 1


if __name__ == '__main__':
    sys.exit(main())
