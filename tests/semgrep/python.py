import hashlib
import os
import pickle
import ssl
import subprocess
import tempfile

import requests
import yaml


def commands(user):
    # ruleid: cra.python.subprocess-shell
    subprocess.run(f"ls {user}", shell=True)
    # ok: cra.python.subprocess-shell
    subprocess.run(["ls", user])
    # ruleid: cra.python.os-system
    os.system("rm -rf " + user)
    # ok: cra.python.os-system
    os.system("uptime")
    # ruleid: cra.python.eval
    eval(user)
    # ok: cra.python.eval
    eval("1 + 1")


def data(blob, text):
    # ruleid: cra.python.unsafe-deserialization
    pickle.loads(blob)
    # ruleid: cra.python.unsafe-deserialization
    yaml.load(text)
    # ok: cra.python.unsafe-deserialization
    yaml.load(text, Loader=yaml.SafeLoader)
    # ok: cra.python.unsafe-deserialization
    yaml.safe_load(text)


def crypto(blob):
    # ruleid: cra.python.weak-hash
    hashlib.md5(blob)
    # ok: cra.python.weak-hash
    hashlib.md5(blob, usedforsecurity=False)
    # ok: cra.python.weak-hash
    hashlib.sha256(blob)
    # ruleid: cra.python.tls-verify-disabled
    requests.get("https://example.test", verify=False)
    # ruleid: cra.python.tls-verify-disabled
    ssl._create_unverified_context()
    # ok: cra.python.tls-verify-disabled
    requests.get("https://example.test")


def queries(cur, user_id):
    # ruleid: cra.python.sql-string
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    # ruleid: cra.python.sql-string
    cur.execute("SELECT * FROM users WHERE id = %s" % user_id)
    # ok: cra.python.sql-string
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))


def server(app):
    # ruleid: cra.python.debug-server
    app.run(host="0.0.0.0", debug=True)
    # ok: cra.python.debug-server
    app.run(host="127.0.0.1")
    # ruleid: cra.python.insecure-tempfile
    tempfile.mktemp()
    # ok: cra.python.insecure-tempfile
    tempfile.mkstemp()
