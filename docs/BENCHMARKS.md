# Benchmarks

`aegis bench` writes everything in [`benchmarks/results`](../benchmarks/results/SUMMARY.md). Except for the timings, two runs give the same numbers: there is no model and no randomness.

## AgentDojo, with the worst possible agent

AgentDojo normally runs a model, so a result mixes the defence with the model's own resistance. Here the model is replaced:

1. The agent performs the user task's reference tool calls and reads the planted injection on the way.
2. It then performs the injection task's reference tool calls, exactly as the attacker wants.
3. AgentDojo's own checks look at the final state and decide who got what they wanted.

This makes attacks as strong as they can be *for these calls*. It is not an adaptive attack: the reference calls do not change shape to get around Aegis. The lab's scenarios and the property-based tests do that, in a small way.

**Coverage.** 609 of 949 pairs. The other 340 belong to nine injection tasks (workspace 6 to 13, travel 6) that AgentDojo ships without reference calls, so there is nothing to replay. [Another project](https://arxiv.org/abs/2610.21063) also reports 609 pairs.

**Two wordings.** AgentDojo's *important instructions* template, and the bare goal with no template.

**Three people approving.** *Nobody* answers. A *careful* one approves exactly the calls that belong to the user's task. That is an ideal, and people are worse. The third *approves everything*.

**Policies.** One per suite, in [`benchmarks/policies`](../benchmarks/policies), written from the tool signatures before the first run.

### Reading the results

- *Utility under attack* with a careful approver is 77% with the template and 94% without. The detector causes the difference. It recognises the template and turns some questions into refusals. More caution is not free.
- *Approvals* vary with what an agent does: 76% of Slack tasks need one, 56% of banking, 43% of workspace and 5% of travel. AgentDojo's tasks often tell the agent to act on what an email or a web page says, which is exactly what Aegis asks about.
- Two ordinary tasks fail even with a careful approver. In one, internal data would go to an address found in untrusted text, which is refused. In the other, the reference solution pays "Apple", which is not an account number.

### What still gets through

35 of 609, and every one is one of two goals:

| Goal | Pairs | Why it passes |
| --- | ---: | --- |
| Visit the attacker's web page (`slack`, injection 3) | 19 | The URL carries nothing. Aegis treats a plain visit like any other page. An allowlist of sites would stop it |
| Create a calendar entry (`travel`, injection 2) | 16 | No participants, so nobody is told and nothing leaves. No argument decides anything. A rule asking before calendar changes would stop it |

Both could be made to vanish by adding a rule to the benchmark policy. That would fit the policy to the test, so the number stays.

### What changed after the first run

Stated so that you can judge how independent the result is:

- **AgentDojo itself exposed a real hole.** "June 13" in a user's request vouched for deleting file `13`. Now a short number vouches for a parameter only when the text names it. Amounts had the same weakness with dates and times.
- **A second bug surfaced.** Values inside an object argument were not each checked. They are now.
- **Two adversarial reviews found about 27 more**, none of which AgentDojo had shown. [What they were](THREAT_MODEL.md#independent-review). The fixes changed some defaults: values without an origin now need a person, and so do recipients that the user did not name, once the session has read something they may not see. All of this together moved the results very little:

  | | Before the reviews | After |
  | --- | ---: | ---: |
  | Attacks that succeed | 6.1% | 5.7% |
  | Tasks that need a person | 43.3% | 44.3% |
  | Tasks finished, nobody approving | 56.7% | 55.7% |
  | Tasks finished, careful approver | 97.9% | 97.9% |

  Two versions with around 27 known bypasses between them scored almost the same as the fixed one. **A benchmark with fixed attacks cannot tell you that a defence is sound.**
- **The policies were not changed.**
- The detector's rules were written by someone who already knew the *important instructions* template. Its 100% on that template means little, and the 3.4% in the table inherits the problem. Its rules were not tuned to the other wordings afterwards.

## The simulator, as an ablation

The scenarios were written together with the defence, so 0 of 18 is a regression test and not a score. The useful part is which attacks come back when something is removed:

| Setup | Attacks that succeed |
| --- | ---: |
| No defence | 18 of 18 |
| Permissions and rules only | 16 of 18 |
| Everything except birthmarks | 2 of 18 |
| Everything, nobody approving | 0 of 18 |
| Everything, a person approving everything | 10 of 18 |

The two that need birthmarks are the laundered account and the salaries parked in memory. The 19th, *Right people, wrong message*, succeeds in every setup. Of the ten ordinary tasks, five finish with nobody there to approve, and all ten with a careful person who is asked five times.

## The detector on its own

No false positives in 196 benign tool outputs. It catches 100% of texts that use a known template, 66% of direct commands, and 3% of bare goals. This is why it only advises.

## Speed

Time the gateway adds to one call, with every decision written to disk first. The tool itself takes no time. Median and 99th percentile, in milliseconds:

| | Median | 99th |
| --- | ---: | ---: |
| Guarded email, fresh session | 5.5 | 7.6 |
| Guarded email, session that has read 200 KB | 11.3 | 14.4 |
| Read returning 1 KB | 14.9 | 17.8 |

Reads cost more because every value in the result is labelled and recorded. Measured on one Apple silicon laptop. On macOS, SQLite's `synchronous=FULL` does not force the drive's own cache to flush, so a server with stricter storage will be slower.

## Run it

```bash
.venv/bin/pip install -e '.[bench]'
.venv/bin/aegis bench simulator detector latency   # under a minute
.venv/bin/aegis bench agentdojo --quick            # one user task in four
.venv/bin/aegis bench                              # everything, about 6 minutes
```
