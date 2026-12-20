# Exposure - Three-Seat Dark Factory

Solo entry by `hyeongukjeon` for the `exposure` track.

Three Claude Code seats in Band Desktop (`Lead`, `Builder`, and `Verifier`) built all four stages in this repo. For each stage, I sent one dispatch message to start the room and didn't intervene again until the final report.

## Results

All four stage folders pass the shipped harness checks in `--mode isolated`, claiming stages 1 through 4 respectively.

| Stage | Final commit | Score (0 = baseline, 100 = zero loss) | Room time |
|---|---|---|---|
| 1 | `feaedf4` | ~54-58 | 1h 03m |
| 2 | `5ed9839` | 63.4 | 2h 27m |
| 3 | `99aaadb` | 76.0 | 5h 47m |
| 4 | `5cf3c49` | 72.9 | 3h 27m |

Scores are the agents' own measurements against the shipped simulator on fresh seeds. Known issues are listed in [FACTORY.md](./FACTORY.md).

## Repo layout

| Path | Description |
|---|---|
| [`FACTORY.md`](./FACTORY.md) | Factory setup, design tradeoffs, token spend, issues hit, and reuse guide |
| `mandates/` | System prompts for each seat (`lead.md`, `builder.md`, `verifier.md`) |
| `room-N.json` | Unedited Band room export for Stage N |
| `stage-N/` | Standalone service for Stage N (source, `Dockerfile`, `RUN.md`) |
| `usage.json` | Token usage per model across all runs |
| `verify/` | Spec-based checks written by Verifier |

## Running a stage

Each `stage-N/` folder is self-contained and runs with no outbound network access. Follow `stage-N/RUN.md` to build and run that stage's service.

## Dispatch prompt

Below is the Stage 1 prompt verbatim. Stages 2-4 use the same template with the stage number updated, plus instructions to copy the previous stage folder forward and the published UI criteria. From Stage 3 onward, it also notes the simulator's `PROFILES`, and Stage 3 adds explicit bans on `vocabulary.json` and next-stage probe lines in harness logs. Every stage's exact prompt is preserved in its `room-N.json` export.

```text
@Lead You are the lead seat for our factory. Build stage 1 in this room, coordinating @Builder and @Verifier, as a complete, buildable service in its own folder.

Workspace root: /home/hyeonguk/df-final
Working folder: /home/hyeonguk/df-final/starfield-buildathon-2026
Track: exposure
Result repository: /home/hyeonguk/df-final/band-work/result (branch main; commit nowhere else)
Stage folder: stage-1/
Spec: /home/hyeonguk/df-final/starfield-buildathon-2026/challenges/exposure/spec/stage-1.md
Simulator and shipped checks for this stage: challenges/exposure/test/world_1.py and challenges/exposure/test/stage_1/ in the working folder. Do not open docs/participant-guide.md or the README: they summarise later stages, and what you need from them is below.
Harness: run from the working folder with its .venv active, e.g.
  python -m harness run --track exposure --repo /home/hyeonguk/df-final/band-work/result --stage 1 --out /home/hyeonguk/df-final/band-work/checks/<new-unique-name>
  Use --mode isolated for the final check.

Do not open the spec, simulator, tests or vocabulary of any later stage, nor the part of a check log or report that probes the next stage.
Read the whole spec first and build what it asks. The service needs its own Dockerfile, RUN.md and source, and must run with no outbound network. Any language or framework is fine. Leave README.md, FACTORY.md, mandates/, room and usage files alone.

Correctness comes first: the judges run many more checks than the shipped ones, all written from the spec. Then reduce the loss the spec defines as far as you can. The judges play three held-back quarters from fresh seeds of this stage's simulator and score each as challenges/exposure/test/held.py quarter_score(loss, start_loss) does: 0 for the starting policy the spec describes, 100 for no loss. A quarter scores 0 if the service breaks a rule, takes over 1 second to answer, or misreports a record. To measure, build the starting policy separately outside the result repository, then for many seeds play world_1.World(world_1.make_quarter(seed), world_1.Http(url), 1).play() and world_1.audit(world) against both services.

Include the complete task and the relevant spec text in every handoff. Build to the spec, not to the shipped checks, which are a small part of what is judged. Nobody outside the band is available: resolve every question from the spec and within the band, and record blockers as the stage outcome rather than waiting.

Run independent work in parallel, but run one harness check at a time, since parallel checks overload the machine and time out. Avoid repeating work another seat has already verified.

When stage 1 is final, commit everything and post a final report with the stage the folder claims, the full final revision, the measured loss against the starting policy, and known defects. Then stop.
```
