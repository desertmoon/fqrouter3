import logging
from gevent import subprocess
import gevent
import os
import posix
import tempfile
import functools
import shlex

LOGGER = logging.getLogger('fqrouter.%s' % __name__)

# On Android 10+ SELinux forbids execve() on files in the app's private data directory, so the
# java side ships busybox and python as lib*.so in the APK and points these variables at the
# exec-capable copies inside the native library directory.
BUSYBOX_PATH = os.environ.get('FQROUTER_BUSYBOX') or '/data/data/fq.router2/busybox'
PYTHON_PATH = os.environ.get('FQROUTER_PYTHON') or '/data/data/fq.router2/python/bin/python'
PYTHON_HOME = '/data/data/fq.router2/python'
USE_SU = False
# shutdown hooks run from a signal handler, where gevent forbids switching
# greenlets, so gevent.subprocess raises BlockingSwitchOutError and the teardown
# silently does nothing (leaving the device routed into a dead proxy). Set this
# to run commands through the raw os.system/os.popen instead.
RAW = False


def launch_python(name, args, on_exit=None):
    command = [PYTHON_PATH, '-m', name] + list(args)
    LOGGER.info('launch python: %s' % ' '.join(command))
    env = os.environ.copy()
    env['PYTHONHOME'] = PYTHON_HOME
    if USE_SU:
        proc = subprocess.Popen('su', stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.PIPE, env=env)
        proc.terminate = functools.partial(sudo_kill, proc.pid)
        proc.stdin.write('PYTHONHOME=%s ' % PYTHON_HOME)
        proc.stdin.write(' '.join(command))
        proc.stdin.write('\nexit\n')
    else:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    gevent.sleep(0.5)
    retcode = proc.poll()
    if retcode:
        try:
            output, _ = proc.communicate()
            LOGGER.error('%s exit %s output: %s' % (name, retcode, output))
        except:
            LOGGER.exception('failed to log %s exit output' % name)
        raise Exception('failed to start %s' % name)
    LOGGER.info('%s started: %s' % (name, proc.pid))
    if USE_SU:
        proc.terminate = functools.partial(sudo_kill, name)
    gevent.spawn(monitor_process, name, proc, on_exit)
    return proc

def find_real_pid(name):
    for pid in os.listdir('/proc'):
        cmdline_file = os.path.join('/proc', pid, 'cmdline')
        if os.path.exists(cmdline_file):
            with open(cmdline_file) as f:
                cmdline = f.read()
                if name in cmdline:
                    return pid
    return None

def sudo_kill(name):
    pid = find_real_pid(name)
    if pid:
        LOGGER.info('kill %s' % pid)
        proc = subprocess.Popen('su', stdin=subprocess.PIPE)
        proc.stdin.write('exec %s kill %s\n' % (BUSYBOX_PATH, pid))
        proc.communicate()
    else:
        LOGGER.info('%s not found in /proc' % name)

def monitor_process(name, proc, on_exit):
    try:
        output, _ = proc.communicate()
        if proc.poll():
            LOGGER.error('%s output: %s' % (name, output[-1000:]))
    except:
        LOGGER.exception('%s died' % name)
    finally:
        LOGGER.info('%s exited' % name)
        if on_exit:
            try:
                on_exit()
            except:
                LOGGER.exception('failed to execute on_exit hook for %s' % name)


def call(args):
    if RAW:
        return run_raw(args)
    if USE_SU:
        proc = subprocess.Popen('su', stdin=subprocess.PIPE)
        proc.stdin.write(' '.join(args))
        proc.stdin.write('\nexit\n')
        proc.communicate()
        return proc.poll()
    else:
        return subprocess.call(args)


def run_raw(args):
    """Run a command without gevent, for use inside a signal handler.

    os.system and os.popen are both unusable here: gevent monkey-patches
    subprocess.Popen, and CPython 3.14's os.popen is implemented on top of
    subprocess, so it raises BlockingSwitchOutError from the signal handler.
    The posix module is the raw C builtin and is never patched, so it keeps
    working while the hub is unavailable.
    """
    command = _raw_command(args)
    LOGGER.info('run raw: %s' % command)
    return posix.system(command) >> 8


def run_raw_output(args):
    command = _raw_command(args)
    LOGGER.info('run raw: %s' % command)
    path = os.path.join(tempfile.gettempdir(), 'fqrouter-raw-output.txt')
    status = posix.system('%s > %s 2>/dev/null' % (command, shlex.quote(path)))
    output = b''
    try:
        fd = posix.open(path, posix.O_RDONLY)
        try:
            while True:
                chunk = posix.read(fd, 65536)
                if not chunk:
                    break
                output += chunk
        finally:
            posix.close(fd)
    except OSError:
        pass
    finally:
        try:
            posix.unlink(path)
        except OSError:
            pass
    if status >> 8:
        raise OSError('command failed with %s: %s' % (status >> 8, command))
    return output.decode('utf-8', 'replace')


def _raw_command(args):
    command = ' '.join(shlex.quote(arg) for arg in args)
    if USE_SU:
        command = 'su -c %s' % shlex.quote(command)
    return command


def check_call(args):
    if RAW:
        retcode = run_raw(args)
        if retcode:
            raise OSError('command failed with %s: %s' % (retcode, ' '.join(args)))
        return 0
    if USE_SU:
        proc = subprocess.Popen('su', stdin=subprocess.PIPE)
        proc.stdin.write(' '.join(args))
        proc.stdin.write('\nexit\n')
        proc.communicate()
        retcode = proc.poll()
        if retcode:
            raise subprocess.CalledProcessError(retcode, args)
        return 0
    else:
        return subprocess.check_call(args)


def check_output(args):
    if RAW:
        return run_raw_output(args)
    if USE_SU:
        proc = subprocess.Popen('su', stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.PIPE)
        proc.stdin.write(' '.join(args))
        proc.stdin.write('\nexit\n')
        output = proc.communicate()[0]
        retcode = proc.poll()
        if retcode:
            raise subprocess.CalledProcessError(retcode, args, output=output)
        return output.decode('utf-8', 'replace') if isinstance(output, bytes) else output
    else:
        output = subprocess.check_output(args, stderr=subprocess.STDOUT)
        return output.decode('utf-8', 'replace') if isinstance(output, bytes) else output


def Popen(args, **kwargs):
    if USE_SU:
        proc = subprocess.Popen('su', stdin=subprocess.PIPE, **kwargs)
        proc.stdin.write('PYTHONHOME=%s ' % PYTHON_HOME)
        proc.stdin.write(' '.join(args))
        proc.stdin.write('\nexit\n')
        return proc
    else:
        return subprocess.Popen(args, **kwargs)
