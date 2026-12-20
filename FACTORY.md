# Factory Setup & Notes

This repo was built by a three-seat software factory running in Band Desktop. You give it a spec, a target repo, and a harness command, and the three agents break down requirements, implement the service, and verify each other's commits before signing off.

## Seats

| Seat | Harness | Model | Effort | Responsibilities |
|---|---|---|---|---|
| Lead | Claude Code | `claude-sonnet-5-5` | `high` | Requirements breakdown, work items, handoffs, one independent build item (the planner), final report |
| Builder | Claude Code | `claude-sonnet-5-5` | `high` | Implementing assigned items, `RUN.md`, commits, full-service testing |
| Verifier | Claude Code | `claude-sonnet-5-5` | `high` | Independent review per item, clean-build checks, custom spec tests in `verify/` |

Full instructions for each seat are in `mandates/` (`lead.md`, `builder.md`, `verifier.md`).

## Design decisions (and tradeoffs)

1. **Break down the spec before assigning work.** Lead turns the spec into numbered requirements and maps each one to a work item, so gaps show up before anyone writes code.
2. **Paste spec text into every handoff.** Instead of telling another seat to scroll back through the room, Lead includes the relevant spec text in each handoff. It costs extra tokens per handoff, but avoids context drift in long rooms.
3. **Have Lead write code too.** In the practice run, Builder ended up writing all the code while Lead and Verifier waited around. For the real run, Lead took one independent item (the planner) and handed it off to Verifier like any other change.
4. **Keep Verifier read-only on service code.** On a rejection, Verifier posts the failing command, expected vs. actual behavior, and the spec sentence it violates. Fixes always go back to the seat that wrote the code.
5. **Write checks straight from the spec.** The shipped harness checks only cover a slice of the grading suite, so Verifier writes its own stress and edge-case tests from the spec and commits them under `verify/` (outside `stage-N/`).
6. **Run one heavy job at a time.** Seats announce heavy benchmarks or harness checks in the room and wait until the machine is free. Running them in parallel just caused timeout failures.
7. **Treat loss reduction as a requirement.** When the spec defines a score or loss metric, the seats measure the baseline starting policy first and report both numbers with the commands used.
8. **One room per stage.** Fresh rooms keep context clean between stages, and waiting for Claude usage limits to reset between stages doesn't inflate room wall-clock time.

## Catching and fixing bugs

Nothing moves forward until a second seat checks out and runs that commit. Cases caught across the four rooms:

| Room | What broke | Caught by | Outcome |
|---|---|---|---|
| 1 | Lead's planner took 1.1-1.2s at max spec scale (1s limit) | Builder (load-testing the full service) | Fixed in `dd6f990` (~0.15s) |
| 1 | `POST /plans` returned 500 on a huge `day` value (thousands of digits) | Verifier (withheld verdict) | Fixed in `c565de9` |
| 1 | `GET /exposures` had the same 500 crash | Builder (audited its own endpoints after Verifier's report) | Fixed in `b6e1cf1` |
| 2 | Importing the worst-case history took 25.5s (10s limit); Builder flagged it but brushed it off as a contrived input | Lead (rejected since the limit is in the spec) | Fixed in `f43a678` (6.3s; Verifier measured 5.2s) |
| 2 | Planning took 5.1s at `f43a678` when three packages held most of the data | Verifier | Down to 0.44s in `c799b46` |
| 3 | Planner missed valid fixes that fit the free slots because its search space filled up with over-budget sets (`b7778d7`), breaking a planning rule | Verifier (generated fleets) | Fixed in `aa0f004` |
| 3 | On a full-size fleet with 1,000 slots, 900 open exposures could each have been closed with a single upgrade, even though shipped checks passed | Verifier (rejected planner) | Fixed in `d7e582b` |
| 3 | Rejected `d7e582b` because plans took 2.0-3.8s with 30 concurrent readers | Verifier | Turned out the test client caused most of the latency; Verifier fixed it, measured 1.02s worst-case, and withdrew the rejection. Meanwhile, the fix committed in `45ca266` kept single plans under 0.9s |
| 4 | On the largest history, import took 19s (10s limit) and historical day reads hit 23s (1s limit), despite all 235 functional checks passing | Verifier (rejected `db1d0af`) | Builder fixed both by `cc565fb`: ~8s import, 50 past reads under 0.1s |
| 4 | On the same history, planning took 1.5s | Verifier | Lead fixed in `4d2cf7e` and `6f612bf` (0.56s) |

Every stage followed the same pattern: the code passed the shipped checks, and the real bugs only surfaced when Verifier tested edge cases and max-scale loads from the spec.

## Time and token spend

| Stage | Room time | Claimed stage (`isolated`) | Score vs. starting policy |
|---|---|---|---|
| 1 | 1h 03m | 1 | ~54-58 / 100 (standard quarters) |
| 2 | 2h 27m | 2 | 63.4 / 100 (mean of 12 quarters, range 54.9-75.3) |
| 3 | 5h 47m | 3 | 76.0 / 100 (mean of 18 quarters, range 59.6-87.9) |
| 4 | 3h 27m | 4 | 72.9 / 100 (mean of 12 quarters, range 65.8-77.0) |
| **Total** | **12h 44m** | **4** | |

Scores are self-measured by the seats on the shipped simulator with fresh seeds (0 = starting policy, 100 = zero loss).

All three seats ran `claude-sonnet-5-5`. Full counts are in [`usage.json`](./usage.json):

| Token type | Count | Equivalent API list price |
|---|---:|---:|
| Output | 1,238,657 | $12.39 |
| Cache write (1h) | 3,880,005 | $15.52 |
| Cache read | 199,377,844 | $19.94 |
| Input | 2,146 | <$0.01 |
| **Total** | | **~$48** |

I ran everything on a Claude subscription, so the dollar figures above are API list-price equivalents rather than an actual bill.

## Known issues in the submitted services

- **Stages 2-4 (concurrent plan requests):** Simultaneous plan requests serialize in a queue, so the last request in a burst can exceed the 1s limit.
- **Stage 2 (high-capacity synthetic data):** On Verifier's own datasets with plentiful slots, the planner did 3% worse than the starting policy overall and 25% worse on the worst seed (compared to 63.4 on the shipped simulator).
- **Stage 3 (tangled max-size fleets):** On synthetic, heavily entangled full-size fleets, the planner hits its time budget and can leave a two-upgrade fix unscheduled while slots are still free. None of the simulator quarters hit this.
- **Stage 3 (cold reads under heavy load):** With 50 clients reading continuously, a new connection's first read can take up to 2.3s.
- **Stage 4 (heavy import variance):** On the largest history tested, import normally finishes in ~8s, though one run on a busy machine took ~11s (10s limit).

## Issues hit while setting up and running the factory

- **Seats failed to start in background mode.** With "Run Band in the background" enabled, Band Desktop 0.6.3 on Linux runs its daemon out of `~/.local/share/jam/daemon/`, which is missing the `jam` helper binary the seats expect. Workaround:
  ```bash
  ln -s /usr/bin/band ~/.local/share/jam/daemon/jam
  ```
- **Personal Claude Code config leaked into seats.** Logging into Claude Code automatically pulled in my account's MCP connectors and skills. I turned all of that off in `~/.claude/settings.json` (shown below) so each agent runs strictly from its mandate.
- **Practice run leaked later stages.** On the toy practice track, Lead opened `docs/participant-guide.md`, which summarizes all four stages. For the real run, I told seats not to open it and pasted the scoring rules into the dispatch instead.
- **Minor leakage slips during the real run.** Even with the prompt rule, two slips happened. Both were self-reported in the room by the seat that made them, and neither was used in the implementation:
  - Stage 1: Verifier searched the participant guide for the repo layout and saw one-line summaries of Stages 2-4. After Stage 1 finished, I moved both the guide and the kickoff README out of the workspace completely.
  - Stage 2: Lead opened `vocabulary.json` (which lists names across every stage), and Verifier's output filter let through a single harness probe line for Stage 3 (counts only). Starting in Stage 3, the dispatch explicitly called out both.
- **A verdict sat unnoticed for 40 minutes.** In Room 2, Verifier posted the stage verdict, but Lead never saw it and asked 41 minutes later (the Band task board also failed to save Verifier closing the task). Once Lead pinged again in the room, Verifier reposted and they wrapped up within a minute.
- **Uneven workload during practice.** Builder got stuck writing all the code while Lead and Verifier waited (addressed in design decision #3).

For reference, the 4-stage toy practice track took 23 minutes and 147,113 output tokens, with zero permission prompts and zero rejected commits.

## Reusing this setup

1. On Linux (or Ubuntu 24.04 on WSL2), install Docker, Git, Band Desktop, and Claude Code, and sign in to both Band and Claude Code.
2. Disable personal skills, plugins, MCP servers, and auto-memory in `~/.claude/settings.json`, and make sure there's no global `~/.claude/CLAUDE.md`:

   ```json
   {
     "syncClaudeAiSkills": false,
     "syncClaudeAiPlugins": false,
     "disableBundledSkills": true,
     "env": {
       "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
       "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"
     }
   }
   ```

3. Create the three Band agents (`Lead`, `Builder`, `Verifier`) with Claude Code runtime, `claude-sonnet-5-5`, `high` effort, `auto` permission mode, and the workspace root as `--cwd`. Example for Lead:

   ```bash
   band --session lead agent create \
     --name Lead \
     --handle lead \
     --description "Plans and coordinates the work" \
     --cwd <WORKSPACE> \
     --transport claude-code-cli \
     --runtime-model claude-sonnet-5-5 \
     --runtime-effort high \
     --claude-permission-mode auto \
     --instructions-file <WORKSPACE>/band-work/result/mandates/lead.md
   ```

   Create `Builder` and `Verifier` the same way, pointing `--session`, `--handle`, and `--instructions-file` at `mandates/builder.md` and `mandates/verifier.md`.

4. Put all three seats in a single room and send Lead one dispatch message containing the spec path, target repo, check command, off-limits files, and what to include in the final report.
5. Don't send anything else until the final report comes back.

Nothing in `mandates/` mentions the `exposure` track, so you can point the same setup at another spec as-is.

## Human input & disclosure

I sent one dispatch message to Lead per stage (Stage 1 is quoted in [`README.md`](./README.md)) and sent nothing else to the rooms before each stage's final report. All code under `stage-*/` was written by the seats inside the rooms.

Outside the band, I used a separate Claude Code session to help with environment setup, editing the mandates, sending the dispatch messages via the Band CLI, and drafting/editing `README.md` and `FACTORY.md`. That external session didn't write or edit any code under `stage-*/`.
