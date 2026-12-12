# Runbook for the 2-minute video

Every step below was played on Windows 11 with the real Registry and chain. `py -3` is Python on Windows; on Linux use `python3`.

## Set up once

**Two browsers**, so that the verifier is visibly somebody else's computer:

| Window | Browser | Opens | Acting as |
|---|---|---|---|
| NorthPeak | Chrome | http://localhost:5173 | NorthPeak IT |
| Sentinel | Edge | http://localhost:5173, and http://localhost:5174 in a second tab | Sentinel Forensics |

The "Acting as" choice is saved per browser. Record at 1920×1080, browser zoom 100%, bookmarks bar hidden.

**Three terminals**, all in the repository folder, with a large font:

| Terminal | Command | On camera |
|---|---|---|
| A | `py -3 start.py` | no |
| B | `py -3 agent/witness_agent.py` | yes |
| C | attacker and insider commands | yes |

Good layout for the first half: NorthPeak on the left two thirds, terminals B and C stacked on the right.

## Before every take

```
py -3 demo/reset.py
```

Services and agent keep running. The agent says that the old incident is gone and starts fresh. Wait for that line. Then check:

- The console shows "No incidents", and Registry and Chain are green.
- Sentinel's verifier tab is reloaded and shows the drop zone.
- The old `WITNESS-INC-2026-0001-v5….zip` files are deleted from Edge's download folder, so the names stay clean.

## The take

Type the command of a step before the previous step ends. Times are targets.

| Time | Where | Do | What the viewer sees | Say |
|---|---|---|---|---|
| 0:00 | NorthPeak, list | nothing | "No incidents" | After a breach, the first thing attackers do is delete the logs. And evidence kept by one company is only as good as that company's word. |
| 0:10 | Terminal C | `py -3 demo/attack.py` | Password guesses. In B: `DETECTED`, then `SEALED … after detection · anchored` | An attacker guesses the root password of this server. Witness detects it and seals the logs within milliseconds. Nobody has to press a button. |
| 0:22 | NorthPeak, list | open the new incident | The incident appeared by itself. v1, then v2 (root login) and v3 (back door) arrive | Every seal is a new version of one Compellio TAR, anchored on the blockchain. |
| 0:36 | Terminal C | `py -3 demo/cleanup.py` | In B: `TAMPERING: auth.log changed after it was sealed` | Now the attacker wipes their traces. |
| 0:42 | NorthPeak, evidence | **See what changed** on the last `auth.log` | Nine deleted lines in red | Too late. We know exactly what is gone, and the original is already sealed. |
| 0:52 | NorthPeak | close, **Hand over to…**, Sentinel Forensics, **Hand over** | v4, "Waiting for Sentinel Forensics to countersign" | NorthPeak hands the evidence to an outside investigator. |
| 1:02 | Sentinel, incident | **Accept and sign** | v5, countersigned. The line changes colour: custody moved | Both sides sign. From here on, Sentinel is responsible. |
| 1:10 | Sentinel | **Download evidence package**, then the verifier tab, drop the zip | **VERIFIED** | Sentinel does not have to trust us. This page never contacts our servers. It only asks the blockchain. |
| 1:24 | Terminal C | `py -3 demo/insider_tamper.py` | "Our database now says that 10.0.0.32 attacked srv01" | Now the hard case: an insider at NorthPeak with full access to our database. They change the attacker's address and fix every hash. |
| 1:34 | NorthPeak, incident | **Check against the blockchain** | Red: "Our own database no longer matches what was anchored on the blockchain." Version 5 differs | Our database looks perfect. The blockchain disagrees. |
| 1:44 | Sentinel | **Download evidence package** again, verifier, **Check another package** | **NOT VERIFIED**, naming `auth.log`, who sealed it and when | And anyone who receives the forged file finds out in one second, down to the file. |
| 1:54 | Verifier | hold | The red verdict | Witness. Evidence that does not need to be trusted. |

## If something goes wrong

| What you see | Do |
|---|---|
| "Registry starting…" in the console | Wait up to 30 seconds. Only after a fresh start of the chain. |
| B says "Backend not ready" | Look at terminal A. The evidence is safe and is sent when the backend is back. |
| "Version 5 … no longer matches the blockchain. Nothing was written." | That is correct after the insider step. Run `reset.py` for the next take. |
| Verifier says VERIFIED WITH WARNINGS | The package is older than the chain. Download it again after accepting. |
| Verifier says no blockchain node answers | Docker is not running. Start it, then terminal A again. |
| Everything is strange | Stop A and B, `docker compose -f infra/docker-compose.yml down -v`, start A again, `reset.py`, start B. |

The insider step works once per take, because it looks for the attacker's address and that is gone afterwards.
