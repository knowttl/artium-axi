"""Run a command in new user and network namespaces whose only interface is loopback.

Usage: python3 -I scripts/egress-isolation.py <command> [args...]

AppArmor on Ubuntu confines a process that creates a user namespace and denies
it the capability to raise loopback. A forked child therefore creates and holds
the namespaces while this unconfined process maps its own ids, joins them as
their owner, raises loopback and then executes the command. For a caller that
is not root, exec drops every capability. A root caller keeps its capabilities
inside the new namespaces. Any failure stops before the command runs.
"""

import fcntl
import os
import signal
import socket
import struct
import sys

SIOCSIFFLAGS = 0x8914
IFF_UP = 0x1


def fail(reason):
    sys.stderr.write(f'egress-isolation: {reason}.\n'
                     'egress-isolation: tests and acceptance refuse to run without non-loopback egress isolation.\n')
    sys.exit(1)


def hold_namespaces():
    try:
        ready_read, ready_write = os.pipe()
        release_read, release_write = os.pipe()
        pid = os.fork()
    except OSError as error:
        fail(f'cannot start the namespace holder: {error}')
    if pid == 0:
        os.close(ready_read)
        os.close(release_write)
        try:
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
            os.write(ready_write, b'ok')
        except OSError as error:
            os.write(ready_write, os.strerror(error.errno).encode())
        os.read(release_read, 1)
        os._exit(0)
    os.close(ready_write)
    os.close(release_read)
    status = os.read(ready_read, 256).decode()
    os.close(ready_read)
    return pid, release_write, status


def join_namespaces(pid):
    uid, gid = os.getuid(), os.getgid()
    for name, value in (('setgroups', 'deny'), ('uid_map', f'{uid} {uid} 1'), ('gid_map', f'{gid} {gid} 1')):
        with open(f'/proc/{pid}/{name}', 'w') as file:
            file.write(value)
    for kind, flag in (('user', os.CLONE_NEWUSER), ('net', os.CLONE_NEWNET)):
        descriptor = os.open(f'/proc/{pid}/ns/{kind}', os.O_RDONLY)
        try:
            os.setns(descriptor, flag)
        finally:
            os.close(descriptor)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        fcntl.ioctl(control, SIOCSIFFLAGS, struct.pack('16sH22x', b'lo', IFF_UP))


def main(command):
    if not command:
        fail('usage: python3 -I scripts/egress-isolation.py <command> [args...]')
    if not sys.platform.startswith('linux'):
        fail(f'requires Linux user and network namespaces, but this platform is {sys.platform}')
    if not hasattr(os, 'unshare') or not hasattr(os, 'setns'):
        fail(f'requires Python 3.12 or later for os.unshare and os.setns, but this is Python {sys.version.split()[0]}')
    pid, release, status = hold_namespaces()
    try:
        if status != 'ok':
            fail(f'cannot create an unprivileged user and network namespace ({status or "no status"}). '
                 'This host must allow unprivileged user namespaces for the current user')
        join_namespaces(pid)
    except OSError as error:
        fail(f'cannot prepare the loopback-only network namespace: {error}')
    finally:
        os.close(release)
        os.waitpid(pid, 0)
    for number in (signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(number, signal.SIG_DFL)
    try:
        os.execvp(command[0], command)
    except OSError as error:
        sys.stderr.write(f'egress-isolation: cannot run {command[0]}: {error.strerror}\n')
        sys.exit(127)


main(sys.argv[1:])
