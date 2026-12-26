title: Seven usernames in 23 seconds
date: 2026-12-24
data: sample

## What happened

One address tried seven different usernames, once each. Every login was rejected, and it left after 25 seconds without running anything.

## Evidence

The address was `198.51.100.x`. Times are UTC on 24 December 2026.

```
23:10:56  ubuntu / ubuntu       rejected
23:10:59  oracle / oracle       rejected
23:11:02  postgres / postgres   rejected
23:11:06  test / test           rejected
23:11:10  git / 123456          rejected
23:11:14  user / hidden         rejected
23:11:19  hidden / hidden       rejected
```

Two rules raised alerts: brute force, and one source with many usernames.

## Verdict

**True positive, low severity.** The attempt was real, but nothing got in. The names are standard accounts for Linux, databases and Git, and the first four used the username as the password. That fits someone looking for accounts left on default settings, not an attack on a particular person.

It would become **high severity** if any login from this source had worked.

## ATT&CK technique

**T1110.001 Password Guessing** is the best fit. The rule itself is mapped to the broader **T1110 Brute Force**, because counting usernames doesn’t show which method was used.

**T1110.003 Password Spraying** looks similar but doesn’t fit well. Spraying tries one password, or a short list, across many accounts. Here the password changed with almost every username.

## What a defender should do

1. Check whether any login from this source succeeded, on this server and others.
2. Check that none of the visible accounts exist with a default password. `oracle`, `postgres` and `git` are worth checking first, because software installers can create them.
3. Turn off SSH password logins.
4. Limit repeated attempts by source, for example with fail2ban.

Blocking this one address is reasonable, but it doesn’t fix the weakness.

## What I’m unsure of

- **What the hidden values were.** Uncommon usernames and passwords are hidden to protect real people. If they were real leaked logins, T1110.004 Credential Stuffing would be possible.
- **Whether this was part of something bigger.** A slow attack spread over many addresses wouldn’t trigger either rule, because both count by address.
- **Whether the source was scanning widely.** One decoy can’t show what it did elsewhere.
