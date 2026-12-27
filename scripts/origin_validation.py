"""Bounded local WHATWG origin check for every origin.

No network, credentials, shell, or user-supplied JavaScript. Node is already a
runtime prerequisite; fail closed when the local check cannot run.
"""
import json
import os
import subprocess

_JS = r'''const fs=require('node:fs');try{const x=JSON.parse(fs.readFileSync(0,'utf8'));const u=new URL(x);process.stdout.write(u.origin===x&&!u.username&&!u.password&&!u.search&&!u.hash&&u.pathname==='/'?'OK':'INVALID')}catch{process.stdout.write('INVALID')}'''

class OriginRuntimeUnavailable(Exception):
    pass


def check_runtime_origin(origin):
    if not isinstance(origin,str):return False
    try:
        if len(origin.encode('utf8'))>4096:return False
    except UnicodeError:return False
    try:
        result=subprocess.run(['node','-e',_JS],input=json.dumps(origin,ensure_ascii=True),
            text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,
            env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:raise OriginRuntimeUnavailable() from exc
    if result.returncode!=0 or result.stdout not in ('OK','INVALID'):raise OriginRuntimeUnavailable()
    return result.stdout=='OK'
