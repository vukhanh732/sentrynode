# The official Cowrie image plus a few small files. Nothing else is installed.
# The digest pins the exact image: a tag can be moved, a digest cannot.
FROM cowrie/cowrie:3.1.13@sha256:fc0be12a90824fbda8d0b943a1402f23f75c001371b71b4021d7eef5fdbdddb6

# Which username and password pairs the decoy accepts.
COPY --chown=0:0 userdb.txt /cowrie/decoy-etc/userdb.txt

# Gives a new log volume the right owner (Cowrie runs as user 999).
COPY --chown=999:999 log-dir/ /cowrie/cowrie-git/var/log/cowrie/

# The relay container uses this same image, so there is no second image to trust.
COPY --chown=0:0 relay.py /relay/relay.py
