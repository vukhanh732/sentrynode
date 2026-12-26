# Before hosting the decoy

The decoy currently runs on your own computer only. Don't put it on the internet until every box is ticked. If one can't be ticked, stay local: the site works with sample data.

**Never host it from home.** It would invite attacks to your home address and put a deliberately exposed system near your own devices.

## The planned setup

```text
Free server: decoy and relay only, no API token
      ↑ your computer pulls the logs over key-only SSH
Your computer: collector → API → SQLite → export
      ↓ you read the file, then publish it
Static website
```

## Permission and cost

- [ ] The host has said **in writing** that a honeypot is allowed. Save the reply. No objection isn't permission.
- [ ] I've read the current free-tier limits, including traffic, public IP addresses and what happens when they're passed.
- [ ] A **spending alert** is set at the lowest amount, and I've checked that the email arrives.
- [ ] I know whether the alert only warns me or actually stops spending.

## The server

- [ ] It's a **separate server with nothing else on it**: no other projects, keys, cloud credentials or personal files.
- [ ] It has no private network link to anything I own.
- [ ] The cloud provider's metadata address (`169.254.169.254`) can't be reached from any container.
- [ ] Automatic security updates are on.
- [ ] Real admin SSH uses **a key only**, on a different port, and the provider's firewall allows it **from my IP address only**. Password login and root login are off.
- [ ] I've tested my way back in if my IP address changes.

## Network

- [ ] **Outbound traffic is blocked** at the provider's firewall, for IPv4 and IPv6. The relay isn't sealed, so this is what contains it. Open it briefly for updates, then close it.
- [ ] Inbound traffic is limited to the decoy port and my admin port.
- [ ] `decoy/check.sh` passes **on that server**, run before the decoy port is opened. With outbound traffic blocked, its control test will fail as expected, so run it once before blocking and once after, and check the Cowrie half yourself.
- [ ] Only the relay's port changed from `127.0.0.1`. The API and preview site aren't on this server.
- [ ] Real visitor addresses appear in the log, not a Docker address.

## Tokens and data

- [ ] The planned setup needs no token on the server. If I ever make the collector send from there instead, it gets a **write-only token that can be cancelled**: one that can add events but read nothing. `AGENT_TOKEN` works this way today. To cancel it, change it on the API and restart.
- [ ] Logs are pulled by my computer. The server has no way to log in to my computer.
- [ ] Raw logs hold full IP addresses and real passwords. I've chosen how long to keep them, and set a reminder to delete them.
- [ ] I've checked which privacy rules apply to keeping IP addresses where I live and where the server is.
- [ ] The SQLite file is backed up.

## Publishing

- [ ] `DECOY_ADDRESSES` is set to the decoy's IP addresses and hostname. The export won't run without it.
- [ ] I **read the exported file myself every time**. Redaction can't catch every trick.
- [ ] I check that the notice says "Recorded data" and that the sample wording is gone from both pages.
- [ ] Nothing I write claims to identify an attacker.

## Off switch

- [ ] I can stop it in under a minute: `docker compose -f decoy/docker-compose.yml stop`, or shut the server down from the provider's website, which also works from my phone.
- [ ] I've practised this once.
- [ ] I'll use it if `check.sh` fails, traffic or cost jumps, a complaint arrives, or something happens that I can't explain.

## Abuse complaints

- [ ] The provider's account has an email address I read every day.
- [ ] If a complaint arrives: **turn the decoy off first**, save the logs, reply the same day saying what the server is and that it's off, then investigate. Turn it back on only when I know what happened and the host agrees.
- [ ] I don't contact, scan or "hack back" at any address in the logs.
- [ ] If I find signs of a crime against someone else, I report it to the host or the national reporting service instead of investigating further.
