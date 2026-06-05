# TEST FIXTURE — intentionally insecure code for the SAST scanner to FLAG.
# Never executed; it exists only so the analyzer can detect these patterns.
import hashlib
import os
import pickle
import subprocess

import yaml


def handle(user_input, cursor):
    eval(user_input)                                          # dangerous-eval
    exec(user_input)                                          # dangerous-eval
    os.system("ls " + user_input)                            # command-injection
    subprocess.run("echo " + user_input, shell=True)         # command-injection
    cursor.execute(f"SELECT * FROM t WHERE id = {user_input}")  # sql-injection
    yaml.load(user_input)                                     # unsafe-deserialization
    pickle.loads(user_input)                                 # unsafe-deserialization
    return hashlib.md5(b"x").hexdigest()                     # weak-hash


def safe(cursor, user_input):
    # These should NOT be flagged.
    cursor.execute("SELECT * FROM t WHERE id = ?", (user_input,))
    subprocess.run(["echo", user_input])
    return hashlib.sha256(b"x").hexdigest()
