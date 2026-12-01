#!/usr/bin/env python3
"""Explicit, offline recovery of a forced DP1 SafeMode boot record (Linux)."""
import argparse
import fcntl
import hashlib
import json
import os
import stat
import sys
import uuid
from pathlib import Path

MAX_BYTES = 65536


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate record key: {key}")
        result[key] = value
    return result


def read_record(fd, name, optional=False):
    try:
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        if optional:
            return None, None
        raise
    with os.fdopen(handle, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > MAX_BYTES):
            raise ValueError(f"untrusted or oversized record: {name}")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"oversized record: {name}")
    record = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(record, dict):
        raise ValueError(f"not a JSON object: {name}")
    return raw, record


def uint(record, name, bits=64):
    value = record.get(name)
    if type(value) is not int or not 0 <= value < 2**bits:
        raise ValueError(f"invalid unsigned integer: {name}")
    return value


def write_new(fd, name, data):
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        # The exclusive create succeeded; only this invocation owns the name.
        os.unlink(name, dir_fd=fd)
        raise


def verify_path(root, fd):
    current = root.lstat()
    owned = os.fstat(fd)
    if ((current.st_dev, current.st_ino) != (owned.st_dev, owned.st_ino)
            or not stat.S_ISDIR(current.st_mode) or current.st_uid != os.geteuid()
            or current.st_mode & 0o022):
        raise ValueError('state directory identity or permissions changed')


def recover(root, confirmed=False):
    root = Path(root)
    if not root.is_absolute() or '..' in root.parts or root == Path('/'):
        raise ValueError('state root must be an explicit absolute non-root path without parent traversal')
    for ancestor in root.parents:
        info = ancestor.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or (info.st_mode & 0o002 and not info.st_mode & stat.S_ISVTX)):
            raise ValueError(f'untrusted parent: {ancestor}')
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        verify_path(root, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        verify_path(root, fd)
        raw, state = read_record(fd, 'runtime_state.json')
        config_raw, config = read_record(fd, 'configuration.json', optional=True)
        if config is not None:
            if type(config.get('auto_restart')) is not bool or type(config.get('safe_mode')) is not bool:
                raise ValueError('invalid persisted configuration')
            uint(config, 'gpu_limit')
            uint(config, 'max_parallel_tasks')
            if config['safe_mode']:
                raise ValueError('operator-configured SafeMode is not cleared by this utility')
        if state.get('clean_shutdown') is not False or state.get('recovery_mode') != 'SAFE_MODE':
            raise ValueError('only a persisted, unclean, forced SAFE_MODE record is eligible')
        crashes = uint(state, 'consecutive_crashes', 32)
        if crashes < 3:
            raise ValueError('forced SafeMode crash threshold has not been reached')
        for field in ('last_boot_time', 'last_shutdown_time', 'uptime', 'total_completed_tasks',
                      'total_failed_tasks', 'grants_issued', 'denied_requests'):
            uint(state, field)
        if (not isinstance(state.get('shutdown_reason'), str)
                or state.get('system_status') not in ('HEALTHY', 'DEGRADED', 'FAILED',
                                                       'INITIALIZING', 'SHUTTING_DOWN')):
            raise ValueError('invalid runtime state record')
        result = {'state_root': str(root), 'previous_crashes': crashes,
                  'previous_sha256': hashlib.sha256(raw).hexdigest()}
        if not confirmed:
            return {**result, 'status': 'ELIGIBLE_NO_CHANGES'}
        # Preserve the original crash evidence before any state mutation. Keep
        # clean_shutdown=false and the historical mode; the next boot must still
        # traverse RECOVERING and only an actual shutdown may mark it clean.
        state['consecutive_crashes'] = 0
        replacement = (json.dumps(state, indent=2, ensure_ascii=False, allow_nan=False) + '\n').encode('utf-8')
        if len(replacement) > MAX_BYTES:
            raise ValueError('replacement exceeds boot-record size limit')
        nonce = uuid.uuid4().hex
        backup = f'runtime_state.before-recovery.{nonce}.json'
        temp = f'.state-recovery.{nonce}.tmp'
        write_new(fd, backup, raw)
        os.fsync(fd)
        write_new(fd, temp, replacement)
        try:
            verify_path(root, fd)
            if read_record(fd, 'runtime_state.json')[0] != raw or read_record(fd, 'configuration.json', optional=True)[0] != config_raw:
                raise ValueError('boot records changed during recovery; original backup retained')
            os.replace(temp, 'runtime_state.json', src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            try:
                os.unlink(temp, dir_fd=fd)
            except FileNotFoundError:
                pass
        return {**result, 'status': 'RESET_PENDING_RECOVERING_BOOT', 'backup': backup,
                'replacement_sha256': hashlib.sha256(replacement).hexdigest()}
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-root', required=True, type=Path)
    parser.add_argument('--confirm-reset', action='store_true', help='explicitly acknowledge a retry after investigating the crash cause')
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('run as the ordinary owner of the affected state, not root')
    try:
        print(json.dumps(recover(args.state_root, args.confirm_reset), indent=2))
    except (OSError, ValueError, TypeError) as exc:
        print(f'Recovery refused or incomplete: {exc}. Inspect the state and any retained backup before retrying.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
