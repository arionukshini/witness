# Runbook for the 2-minute video

Witness covers the time before, during and after an attack. The video shows all three, in this order, and the insider comes last: after the insider step the backend refuses to write anything more into this case, and it is right to.

`py -3` is Python on Windows; on Linux use `python3`. Waiting times may be cut from the video, but nothing may be shown that does not really run.

## Set up once

**Two browsers**, so that the verifier is visibly somebody else's computer:

| Window | Browser | Opens | Acting as |
|---|---|---|---|
| NorthPeak | Chrome | http://localhost:5173 | NorthPeak IT |
| Sentinel | Edge | http://localhost:5173, and http://localhost:5174 in a second tab | Sentinel Forensics |

The "Acting as" choice is saved per browser. Record at 1920×1080, browser zoom 100%, bookmarks bar hidden.

**Four terminals**, all in the repository folder, with a large font. In VS Code: one terminal, split into four.

| Terminal | Command | On camera |
|---|---|---|
| A | `py -3 start.py` | no |
| B, srv01 | `py -3 agent/witness_agent.py` | yes |
| C, clinic01 | `py -3 agent/witness_agent.py --config agent/config.clinic01.json` | yes |
| D, the attacker | the commands below | yes |

Good layout: the console on the left half, B and C stacked top right, D bottom right.

## Before every take

1. In D: `py -3 demo/reset.py`. Services and agents keep running.
2. Wait until B and C both say `Recording starts over` and `RECORDING … checkpoint 1`. If C still lists warnings, wait for `The warning about … was withdrawn` and `Block list of clinic01: empty`.
3. Check: the console shows "No incidents", Registry, Chain and BCBCTI are green, and the flight recorder shows **anchored checkpoints for both servers**. This takes about 10 seconds. If the attack starts sooner, the first seal has no checkpoint to link to. The verifier tab in Edge is reloaded and shows the drop zone.
4. Delete old `WITNESS-INC-2026-0001-…zip` files from the download folders, so the names stay clean.

## The take

Type the command of a step before the previous step ends.

| Time | Where | Do | What the viewer sees | Say |
|---|---|---|---|---|
| 0:00 | Console | nothing | Recording is running: the servers and their checkpoints, or "No incidents" | Attackers delete the logs first. So Witness records them all the time, a checkpoint every three seconds, anchored on the blockchain. |
| 0:08 | D | `py -3 demo/attack.py` | B: `DETECTED`, then four times `SEALED … after detection · anchored`, the last one for `sshd_config` | An attacker guesses the root password and opens the door for later. Witness seals the logs within milliseconds. |
| 0:22 | D | `py -3 demo/kill_agent.py`, then `py -3 demo/cleanup.py` | B stops without a goodbye. "The attacker deleted 9 lines" | The attacker wants to work unseen, so they kill the agent and wipe their traces. |
| (cut) | | wait about 12 seconds | The console shows SILENCE in the incident | The silence itself goes on record. |
| 0:38 | B | `py -3 agent/witness_agent.py` | Red: `While I was away (… s), auth.log was rewritten`. In the incident: SILENCE and NOTE, and "See what changed" shows the deleted lines | What changed in the dark, and the lines that were deleted. We still have them. |
| 0:48 | Console, NorthPeak | **Warn the others** for 185.220.101.7 (or in D: `py -3 demo/stand_in.py share`) | C: `WARNING from NorthPeak IT: 185.220.101.7. Registered as urn:tar:…`, then the block list | Each warning becomes a TAR, through Compellio's BCBCTI. The clinic's server acts on it at once. |
| 0:58 | D | `py -3 demo/attack.py --target clinic01` | "clinic01 does not answer. Somebody warned them." C: `BLOCKED`, `SIGHTING reported` | The same attacker tries the clinic. Too late: the clinic was warned, and NorthPeak learns that its warning helped. |
| 1:06 | D | `py -3 demo/plant_false_warning.py` | "Refused. No organisation we know signed this warning." C stays quiet | BCBCTI has no login, so anybody can plant a warning. Ours is signed, so a fake one is refused. |
| 1:14 | NorthPeak, then Sentinel | **Hand over to…** Sentinel Forensics. In Edge: **Accept and sign**, **Download evidence package**, drop it into the verifier tab | **VERIFIED**, with "Before the attack: Nobody rewrote auth.log between the checkpoint … and the seal" | Two signatures for every hand-off. Sentinel does not have to trust us: this page only asks the blockchain. |
| 1:30 | Console, acting as Lumen (or in D: `py -3 demo/stand_in.py redact`, then `py -3 demo/stand_in.py report`) | Redacted copy for the insurer, drop it into the verifier. Then file the early warning | **VERIFIED**: "228 of 235 lines shown. Each one is original and in its original place. 7 lines were hidden by Lumen Clinic." Black bars where the patients were | The insurer gets the log without patient names, and every line it sees is still proven. The NIS2 report is on record too, with its deadline. |
| 1:42 | D | `py -3 demo/insider_tamper.py` | "Our database now says that 10.0.0.32 attacked srv01" | The hard case: an insider at NorthPeak rewrites our own database and fixes every hash. |
| 1:48 | Console, then Edge | **Check against the blockchain**: red. Download the package again, **Check another package** | **NOT VERIFIED**, naming `auth.log`, who sealed it and when | Our database lies, and the blockchain shows it. Anyone who receives the forged file finds out in one second. |
| 1:56 | Verifier | hold | The red verdict | Witness. Security records nobody can quietly change. |

The console has buttons for all of this now, so the video does not need `stand_in.py`. It does the same from the terminal, for testing. They only call our backend on this computer. The redacted copy lands in `demo/server/downloads/`.

## If something goes wrong

| What you see | Do |
|---|---|
| "Registry starting…" in the console | Wait up to 30 seconds. Only after a fresh start of the chain. |
| B or C says "Backend not ready" | Look at terminal A. The evidence is safe and is sent when the backend is back. |
| `kill_agent.py` says the agent is not running | B is not running, or was stopped with Ctrl+C. Start B and wait 5 seconds. |
| No SILENCE after the kill | Wait: the backend needs 3 missed checkpoints, at least 10 seconds. |
| C says nothing after "Warn the others" | C is not running. Start it: it reads the warnings within 3 seconds and looks back through its logs. |
| `attack.py --target clinic01` gets in | The warning had not reached C yet. Run `py -3 demo/reset.py` and start the take again. |
| "The line seal is still being anchored" | Wait 10 seconds and make the redacted copy again. |
| "Version … no longer matches the blockchain. Nothing was written." | That is correct after the insider step. Run `reset.py` for the next take. |
| Verifier says VERIFIED WITH WARNINGS | The package is older than the chain. Download it again. |
| Verifier says no blockchain node answers | Docker is not running. Start it, then terminal A again. |
| Everything is strange | Stop A, B and C, `docker compose -f infra/docker-compose.yml down -v`, start A again, `reset.py`, start B and C. |

The insider step works once per take, because it looks for the attacker's address and that is gone afterwards.