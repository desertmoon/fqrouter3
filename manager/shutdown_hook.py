import atexit
import signal
import logging
import os

import gevent
import shell


LOGGER = logging.getLogger('fqrouter.%s' % __name__)

shutdown_hooks = []


def add(hook):
    shutdown_hooks.append(hook)


def execute():
    # this runs from a signal handler, where gevent refuses to switch greenlets:
    # gevent.subprocess raises BlockingSwitchOutError, dump_table() fails, and
    # every delete_rules() bails out leaving the device routed into a dead proxy.
    # os.system/os.popen do not touch the hub, so the teardown actually happens.
    shell.RAW = True
    for hook in shutdown_hooks:
        try:
            hook()
        except:
            LOGGER.exception('failed to execute shutdown hook: %s' % hook)
    LOGGER.info('shutdown hook completed')
    os._exit(0)


atexit.register(execute)
signal.signal(signal.SIGTERM, lambda signum, frame: execute())
signal.signal(signal.SIGINT, lambda signum, frame: execute())