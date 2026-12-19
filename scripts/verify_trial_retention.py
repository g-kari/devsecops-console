#!/usr/bin/env python3
"""Verify an isolated same-path manual trial replacement; never auto-update."""

import argparse
import contextlib
import ctypes
import hashlib
import http.client
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import textwrap
import time


@contextlib.contextmanager
def shared_console(windows, kernel32=None):
    """Allocate our own console only if needed, never detach an inherited one."""
    if not windows:
        yield "not-windows"
        return
    if kernel32 is None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ids = (ctypes.c_ulong * 1)()
    allocated = False
    try:
        if not kernel32.GetConsoleProcessList(ids, len(ids)):
            if not kernel32.AllocConsole():
                raise RuntimeError("a shared Windows console could not be allocated")
            allocated = True
            if not kernel32.GetConsoleProcessList(ids, len(ids)):
                raise RuntimeError("allocated console could not be verified")
        yield "allocated" if allocated else "inherited"
    finally:
        if allocated:
            kernel32.FreeConsole()


def request_graceful_stop(proc, windows, interrupt=None, group_break=None):
    if windows:
        # Only the child group launched by this harness, never process group zero.
        if not isinstance(proc.pid, int) or proc.pid <= 0:
            raise RuntimeError("refusing to signal an invalid Windows process group")
        proc.send_signal(signal.CTRL_BREAK_EVENT if group_break is None else group_break)
    else:
        proc.send_signal(signal.SIGINT if interrupt is None else interrupt)

def stop_stage(proc, windows, *, require_graceful_stop):
    """Always clean up a live child; a passing stage must request its stop."""
    if proc.poll() is not None:
        if require_graceful_stop:
            raise RuntimeError("child exited before graceful stop was requested")
        return
    try:
        request_graceful_stop(proc, windows)
        proc.wait(timeout=10)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as err:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError("graceful stop failed; forced cleanup is not a pass") from err


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for k in ('stable', 'trial', 'root'):
        p.add_argument('--'+k, type=pathlib.Path, required=True)
    for k in ('stable-sha', 'trial-sha', 'trial-version'):
        p.add_argument('--'+k, required=True)
    p.add_argument('--require-native-windows', action='store_true')
    args = p.parse_args()
    if args.require_native_windows and os.name != 'nt':
        p.error("--require-native-windows cannot run on this platform")
    if not re.fullmatch(r"0\.0\.0-trial\.g[0-9a-f]{40}", args.trial_version):
        p.error("pass a trial build version pinned to its full Git SHA")
    if not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (args.stable_sha, args.trial_sha)):
        p.error("pass two validated SHA-256 values in lowercase hex")
    def dig(path):
        with path.open("rb") as data:
            return hashlib.file_digest(data, "sha256").hexdigest()
    stable, trial = args.stable.resolve(strict=True), args.trial.resolve(strict=True)
    if dig(stable) != args.stable_sha or dig(trial) != args.trial_sha:
        raise SystemExit('binary checksum mismatch; nothing started')
    root = args.root.resolve()
    root.mkdir(mode=0o700)
    p = root / 'profile with spaces'
    p.mkdir()
    home = root / 'empty home'
    home.mkdir()
    win = os.name == 'nt'
    console = p / ('console.exe' if win else 'console')
    env = {k: os.environ[k] for k in ('SYSTEMROOT', 'WINDIR', 'COMSPEC') if k in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), LOCALAPPDATA=str(home), APPDATA=str(home), PATH=str(home), SECURITY_NOTICE_AUTO_UPDATE='0', SECURITY_NOTICE_NO_BROWSER='1', TEMP=str(home), TMP=str(home), TMPDIR=str(home))
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port = s.getsockname()[1]
    db = p / 'store.db'
    cfg = p / 'config.yaml'
    cfg.write_text(textwrap.dedent(f'''\
    poll_interval: 30m
    notification_interval: 1h
    targets: []
    gh_path: ./disabled-gh
    claude_path: ./disabled-claude
    codex_path: ./disabled-codex
    log_level: info
    data_path: store.db
    web:
      host: 127.0.0.1
      port: {port}
    disable_approval: true
    slack:
      bot_token: ""
      app_token: ""
    discord:
      webhook_url: ""
    evaluator:
      auto_eval: false
    rss:
      enabled: false
      feeds: []
    threat:
      enabled: false
    service_profiles: []
    assessments: []
    '''), encoding='utf-8')
    cfgsha=dig(cfg)
    shutil.copy2(stable,console)
    def check(b, msg):
        if not b:
            raise RuntimeError(msg)
    def request(path):
        c=http.client.HTTPConnection('127.0.0.1',port,timeout=1)
        try:
            c.request('GET',path)
            r=c.getresponse()
            return r.status, r.read(1024 * 1024)
        finally:
            c.close()
    def free_port():
        with socket.socket() as s:
            s.settimeout(1)
            return s.connect_ex(('127.0.0.1',port)) != 0
    def stage(label, version, total):
        check(free_port(),'port already in use')
        actual=subprocess.check_output([str(console),'--version'],cwd=p,env=env,text=True,timeout=10).strip().split()[-1]
        check(actual==version,'unexpected application version')
        with (root/(label+'.log')).open('wb') as out:
            proc=subprocess.Popen([str(console),'--config',str(cfg),'--auto-update=false'],cwd=p,env=env,stdout=out,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if win else 0)
            stage_verified = False
            try:
                deadline=time.monotonic()+20
                while time.monotonic()<deadline:
                    check(proc.poll() is None,'unexpected exit before readiness')
                    try:
                        if request('/settings')[0]==200: break
                    except (OSError,http.client.HTTPException): pass
                    time.sleep(.1)
                else: raise RuntimeError('readiness timed out')
                status,body=request('/api/v1/findings')
                data=json.loads(body)
                check(status==200 and data['total']==total and len(data['items'] or [])==total,'Findings total mismatch')
                if total:
                    item=data['items'][0]
                    check(item['id']=='fixture-finding' and item['triage_status']=='triaged','fixture API contents changed')
                stage_verified = True
            finally:
                stop_stage(proc, win, require_graceful_stop=stage_verified)
            check(proc.returncode==0 and free_port(),'process did not stop cleanly')
        check(dig(cfg)==cfgsha,'config changed')
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)) as conn:
            check(conn.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'integrity check failed')
            check(conn.execute('PRAGMA foreign_key_check').fetchall()==[],'foreign key check failed')
            row=conn.execute("select * from findings where id='fixture-finding'").fetchone()
        return {'stage':label,'version':version,'findings':total,'exit':proc.returncode,'listener_closed':True,'config_unchanged':True,'sqlite_integrity':'ok','foreign_key_errors':0},row
    with shared_console(win) as console_mode:
        records=[]
        res,row=stage('stable-fresh','0.5.0',0)
        records.append(res)
        with contextlib.closing(sqlite3.connect(db)) as conn:
            with conn:
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute('insert into assets values (?,?,?,?,?,?,?,?,?)',('fixture-asset','repository','github','synthetic','local','fixture','test','low','{}'))
                body=dict(id='fixture-finding',category='vulnerability',asset_id='fixture-asset',canonical_key='fixture-key',severity='medium',triage_status='triaged',source_status='active',first_seen='2026-01-01T00:00:00Z',last_seen='2026-01-01T00:00:00Z',fingerprint='fixture-fingerprint')
                conn.execute('insert into findings values (?,?,?,?,?,?,?,?,?,?,?)',('fixture-finding','vulnerability','fixture-asset','fixture-key','medium','triaged','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','fixture-fingerprint',json.dumps(body)))
        res,before=stage('stable-with-fixture','0.5.0',1)
        records.append(res)
        check(before is not None,'missing persisted fixture')
        nextbin=p/'console.next'
        shutil.copy2(trial,nextbin)
        os.replace(nextbin,console)
        check(dig(console)==args.trial_sha,'wrong replacement binary')
        for label in ('trial-after-swap','trial-restart'):
            res,row=stage(label,args.trial_version,1)
            check(row==before,'persisted finding changed')
            records.append(res)

        proof={'os':os.name,'windows_graceful_stop_exercised':win,'console':console_mode,'stop_signal':'CTRL_BREAK_EVENT' if win else 'SIGINT','stable_sha':args.stable_sha,'trial_sha':args.trial_sha,'records':records,'scope':'same-path manual swap; synthetic data; no automatic update or deploy'}
        (root/'result.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(proof))


if __name__ == "__main__":
    main()
