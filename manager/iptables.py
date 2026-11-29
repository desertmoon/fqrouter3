import logging
import re
import shlex
import shell

LOGGER = logging.getLogger('fqrouter.%s' % __name__)
RE_CHAIN_NAME = re.compile(r'Chain (.+) \(')
RE_SPACE = re.compile(r'\s+')

IPV4 = 'iptables'
IPV6 = 'ip6tables'
# the "opt" column only ever holds these, which is how an ipv6 row (blank opt)
# can be told apart from an ipv4 one ("--")
OPT_VALUES = ('--', '!', '')


def insert_rules(rules, to_fq_chain=True, command=IPV4):
    for signature, rule_args in reversed(rules): # insert the last one first
        if to_fq_chain:
            rule_args = update_rule_args(rule_args)
        table, chain, _ = rule_args
        if contains_rule(table, chain, signature, command=command):
            LOGGER.info('skip insert rule: -t %s -I %s %s' % rule_args)
        else:
            insert_rule(signature.get('optional'), *rule_args, command=command)


def delete_rules(rules, command=IPV4, to_fq_chain=True):
    for signature, rule_args in rules:
        try:
            if to_fq_chain:
                rule_args = update_rule_args(rule_args)
            table, chain, _ = rule_args
            for i in range(16):
                if contains_rule(table, chain, signature, command=command):
                    delete_rule(*rule_args, command=command)
                else:
                    LOGGER.info('skip delete rule: -t %s -D %s %s' % rule_args)
                    break
        except:
            LOGGER.exception('failed to delete rule: -t %s -D %s %s' % rule_args)


def update_rule_args(rule_args):
    rule_args = list(rule_args)
    rule_args[1] = 'fq_%s' % rule_args[1]
    return tuple(rule_args)


def flush_fq_chain():
    for command in (IPV4, IPV6):
        for table in ('filter', 'nat'):
            try:
                rules = dump_table(table, command=command)
            except:
                LOGGER.info('skip flushing %s %s table' % (command, table))
                continue
            for chain, chain_rules in rules.items():
                if chain.startswith('fq_'):
                    shell.call(shlex.split('%s -t %s --flush %s' % (command, table, chain)))
            # drop the jumps into the fq_ chains and then the chains themselves,
            # otherwise an empty chain stays wired into OUTPUT forever
            for chain, chain_rules in rules.items():
                for rule in chain_rules:
                    target = rule.get('target', '')
                    if target.startswith('fq_'):
                        shell.call(shlex.split('%s -t %s -D %s -j %s' % (command, table, chain, target)))
            for chain in list(rules):
                if chain.startswith('fq_'):
                    shell.call(shlex.split('%s -t %s -X %s' % (command, table, chain)))


def init_fq_chains():
    init_fq_chains_for_table('filter', ['OUTPUT', 'FORWARD', 'INPUT'])
    init_fq_chains_for_table('nat', ['PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING'])


def init_ipv6_fq_chain():
    """
    IPv6 cannot be proxied: the gateway only listens on an IPv4 address and most
    Android kernels ship without an ip6tables nat table. Rather than let IPv6
    traffic escape the tunnel it is blocked, so applications fall back to IPv4.
    """
    try:
        rules = dump_table('filter', command=IPV6)
    except:
        LOGGER.info('ip6tables is not available, skip ipv6 blocking')
        return False
    if 'fq_OUTPUT' not in rules:
        if shell.call(shlex.split('%s -t filter -N fq_OUTPUT' % IPV6)) != 0:
            LOGGER.info('failed to create ipv6 fq_OUTPUT chain')
            return False
    ensure_first_target('filter', 'OUTPUT', rules.get('OUTPUT', []), 'fq_OUTPUT', command=IPV6)
    return True


def init_fq_chains_for_table(table, chains):
    rules = dump_table(table)
    for chain in chains:
        fq_chain = 'fq_%s' % chain
        if fq_chain not in rules:
            shell.call(shlex.split('iptables -t %s -N %s' % (table, fq_chain)))
        ensure_first_target(table, chain, rules.get(chain, []), fq_chain)


def ensure_first_target(table, from_chain, from_chain_rules, to_chain, command=IPV4):
    if not from_chain_rules:
        shell.call(shlex.split('%s -t %s -I %s -j %s' % (command, table, from_chain, to_chain)))
        return
    if to_chain == from_chain_rules[0]['target']:
        return
    to_be_deleted = []
    for i, rule in enumerate(from_chain_rules):
        if to_chain == rule['target']:
            to_be_deleted.append(i + 1)
    for i in reversed(to_be_deleted):
        shell.call(shlex.split('%s -t %s -D %s %s' % (command, table, from_chain, i)))
    shell.call(shlex.split('%s -t %s -I %s -j %s' % (command, table, from_chain, to_chain)))


def insert_rule(optional, table, chain, rule_text, command=IPV4):
    command_line = '%s -t %s -I %s %s' % (command, table, chain, rule_text)
    LOGGER.info('insert %s rule: %s' % ('optional' if optional else 'mandatory', command_line))
    try:
        shell.check_call(shlex.split(command_line))
    except:
        if optional:
            LOGGER.exception('skip optional iptables rule')
        else:
            raise


def delete_rule(table, chain, rule_text, command=IPV4):
    command_line = '%s -t %s -D %s %s' % (command, table, chain, rule_text)
    LOGGER.info('delete rule: %s' % command_line)
    try:
        shell.check_call(shlex.split(command_line))
    except:
        LOGGER.exception('failed to delete rule: %s' % command_line)


def contains_rule(table, chain, signature, command=IPV4):
    signature = dict(signature)
    signature.pop('optional', None)
    rules = dump_table(table, command=command) if isinstance(table, str) else table
    rules = rules.get(chain, [])
    for rule in rules:
        signature_parts = set(signature.items())
        if not (signature_parts - set(rule.items())): # all parts matched
            return True
        if 'tcpflags: ' in signature.get('extra', ''):
            signature['extra'] = signature['extra'].replace('tcpflags: ', 'tcp flags:')
            signature_parts = set(signature.items())
        if not (signature_parts - set(rule.items())): # all parts matched
            return True
    return False


def dump_table(table, command=IPV4):
    command_line = '%s -t %s -L -v -n' % (command, table)
    LOGGER.debug('command: %s' % command_line)
    output = shell.check_output(shlex.split(command_line))
    LOGGER.debug('output: %s' % output)
    return parse(output)


def parse(output):
    try:
        current_chain = None
        rules = {}
        lines = iter(output.splitlines(False))
        for line in lines:
            line = line.strip()
            if not line:
                continue
            match = RE_CHAIN_NAME.match(line)
            if match:
                current_chain = match.group(1)
                LOGGER.debug('current_chain: %s' % current_chain)
                # register the chain even when it has no rules, otherwise an empty
                # chain looks missing and callers try to create it a second time
                rules.setdefault(current_chain, [])
                next(lines) # skip the line below Chain xxx
                continue
            else:
                if not current_chain:
                    LOGGER.error('found rule before chain is identified: %s' % line)
                    continue
                parts = RE_SPACE.split(line)
                rule = {}
                # ip6tables leaves the "opt" column empty while iptables prints
                # "--", so an ipv6 row carries one token less and every column
                # after "prot" would shift left; put the empty column back
                if len(parts) > 4 and parts[4] not in OPT_VALUES:
                    parts = parts[:4] + [''] + parts[4:]
                if len(parts) < 9:
                    LOGGER.error('bad line: %s' % line)
                    continue
                rule['pkts'], rule['bytes'], rule['target'], rule['prot'], rule['opt'], \
                rule['iface_in'], rule['iface_out'], rule['source'], rule['destination'] = parts[:9]
                rule['extra'] = ' '.join(parts[9:])
                LOGGER.debug('parsed rule: %s' % str(rule))
                rules.setdefault(current_chain, []).append(rule)
        return rules
    except:
        LOGGER.exception('failed to parse iptables output: %s' % output)
        raise
