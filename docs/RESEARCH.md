# Research notes

What exists, what it leaves open, and what Aegis takes from it.

These notes come from the papers' abstracts, checked against arXiv on 23 December 2026, and from extracts of their text. They are not a close reading of each paper. All figures are the authors' own. Read a paper before relying on its row here, above all on what it does *not* cover.

## Measuring the problem

**[AgentDojo](https://arxiv.org/abs/2406.13352)** gives an agent 97 realistic tasks over email, banking, travel and chat, plants injections in what it reads, and checks from the final state whether the user or the attacker got their way. Aegis uses it for its headline numbers.

What it leaves open:
- A result depends on the model as much as on the defence. An attack that the model ignores counts as stopped.
- Every episode starts clean. Nothing the attacker plants today can matter tomorrow, so it cannot show laundering through a database or a memory.
- Its attack texts are fixed and public. A detector can score well by recognising them.

**[The Attacker Moves Second](https://arxiv.org/abs/2510.09023)** let attackers adapt to 12 published defences and broke most of them more than 90% of the time. **[Passing the Test You Trained On](https://arxiv.org/abs/2610.03448)** found that detector rankings do not carry over from one benchmark to another. It also replays AgentDojo without a model, as Aegis does.

*Consequence:* the detector in Aegis may add caution and may never permit anything. The benchmark replays every attack with a perfectly obedient agent, in two wordings.

## Policy engines

**[Open Policy Agent](https://www.openpolicyagent.org/docs)** answers a question about a JSON document: given this input and this policy, what is the decision? It is mature, fast and testable.

What it leaves open is the input. "Is this IBAN allowed?" is easy to write in Rego. "Did this IBAN come from the user or from an email?" needs somebody to track that, across calls and sessions, and OPA does not. Aegis is that somebody. Its own policy language is deliberately small: rules can only tighten, unknown keys are errors, and a comparison that does not make sense is a refusal. An organisation that already runs OPA could evaluate the same `facts` document there.

**[Progent](https://arxiv.org/abs/2504.11703)** writes least-privilege rules over tool names and arguments, drafts them with a model for each task, and lets them loosen only with approval. It judges what a value *is*. If a value's danger lies in who supplied it, the rule has nothing to go on.

## MCP

The [Model Context Protocol](https://modelcontextprotocol.io) standardises how agents reach tools. Its [security guidance](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices) and [OWASP's](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) cover token passthrough, confused deputies, poisoned tool descriptions and definitions that change after approval.

What it leaves open:
- Authorization is about reaching a server. There is no standard way to say "this tool, with these arguments, for this task".
- A server is not told what the user asked for, so it cannot judge whether a call serves them.
- Descriptions are text from a third party that goes straight into the model's context.

*Consequence:* Aegis runs as an MCP proxy, pins each definition by hash, starts tools with instruction-like descriptions switched off, and needs a client hook to learn the user's prompt.

## Tracking where data came from

This is where the strongest defences are, and where Aegis belongs.

| Work | Idea | What it leaves open, for the problem here |
| --- | --- | --- |
| [CaMeL](https://arxiv.org/abs/2503.18813) | Plan from the trusted request only, then run the plan in an interpreter that tracks data | Replaces the agent's runtime. 77% of AgentDojo tasks against 84% undefended |
| [FIDES](https://arxiv.org/abs/2505.23643) | Integrity and confidentiality labels inside the planner | Needs a planner built for it |
| [PACT](https://arxiv.org/abs/2605.11039) | Judge each argument by its role and its origin | One session. Finding the origin reliably is, in its authors' words, the remaining bottleneck |
| [ARGUS](https://arxiv.org/abs/2605.03378) | Graph of which evidence supports an action | One session, and a model grounds the arguments |
| [SARA](https://arxiv.org/abs/2608.27146) | Text that suggests an action is never its authorization | One trajectory |
| [PACE](https://arxiv.org/abs/2610.01349) | Cut the paths by which bad input influences an action | One episode |
| [Escrow](https://arxiv.org/abs/2612.15274) | Would the model name the same target if it had not read the untrusted data? | One session, and must run inside the model server |
| [IntentFlow](https://arxiv.org/abs/2611.30745) | Also ask whether the user wanted this trusted value | Its authors report provenance alone missing all 50 of their "trusted but unauthorised" attacks. **Aegis has this gap** |
| [SOC assistants](https://arxiv.org/abs/2612.34533) | Require trusted evidence for each response action, as temporal logic | One case |
| [MemLineage](https://arxiv.org/abs/2605.14421) | Signed entries and a derivation graph for agent memory | Covers the memory store. A value that passes through the vendor database is outside it |
| [CapProof](https://arxiv.org/abs/2612.28569) | Proofs for how authority passes between steps | About permission being laundered, more than about a value's origin |

Aegis takes from them the split between arguments that decide and arguments that carry content, and the rule that origin outranks appearance.

## Approvals and execution

[ASU](https://arxiv.org/abs/2610.21063) shows that an approval is worth little unless it names the exact effect, is rendered by something the agent cannot touch, and runs only the stored call. Aegis follows all three. [EBL-Core](https://arxiv.org/abs/2609.11596) specifies execution grants, and [Tenuo](https://github.com/tenuo-ai/tenuo) offers signed warrants that can only narrow, in the tradition of [macaroons](https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/). They establish *that* a call was authorised. An Aegis warrant also shows *on what evidence*, so that the tool can disagree.

## Leaking through links

OpenAI [described](https://openai.com/index/ai-agent-link-safety/) allowing an agent to open a URL only if a crawler had already seen it on the public web. That stops secrets in a query string. [Silent Egress](https://arxiv.org/abs/2602.22450) shows a secret split over many requests. Neither covers an agent that opens only existing links and leaks by *which* ones. Aegis bounds that with a budget.

## What Aegis adds

1. **Birthmarks**: a value's trust is set by the channel where the organisation first saw it, in any session, and holds through ordinary databases and through copies made by people outside the system.
2. **Evidence-carrying warrants**: per-argument origin proofs that the tool server checks against its own minimums.
3. **Selection metering**: a per-session bit budget for choices among links that an attacker offers.

None of these turned up in the works above. That is a statement about this survey, not proof that nobody has done it: the field moves monthly. The parts are old and good: Merkle logs ([RFC 6962](https://www.rfc-editor.org/rfc/rfc6962)), [winnowing](https://theory.stanford.edu/~aiken/publications/papers/sigmod03.pdf), taint tracking, capabilities and Ed25519.
