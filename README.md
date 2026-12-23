# Aegis

**A security gateway for AI agents that use tools.** Every tool call passes through it. It decides whether the call may run by asking where the call's values came from, not whether some text looks suspicious.

![A payment to an attacker's account is held, explained and rejected](docs/media/demo.gif)

*Monday: a fake email announces new bank details. Tuesday: a clerk copies them into the vendor records, outside Aegis. Wednesday: a fresh session pays from that trusted record. The agent on its own pays the attacker. Behind Aegis the payment stops, because Aegis remembers that this account number first arrived in an outsider's email.*

An agent that reads your mail and can move your money takes orders from anyone who can send you mail. Filters that look for injected instructions keep losing: [adaptive attacks broke 12 published defences](https://arxiv.org/abs/2510.09023), most of them more than 90% of the time. Aegis therefore assumes that the attacker already controls the agent, and enforces security where it still can: between the agent's decision and the tool's effect.

- [Results](#results)
- [Quick start](#quick-start)
- [How a call is decided](#how-a-call-is-decided)
- [What is original](#what-is-original)
- [Use it with your agent](#use-it-with-your-agent)
- [What it does not stop](#what-it-does-not-stop)
- [The dashboard](#the-dashboard)
- [Check it yourself](#check-it-yourself)

## Results

[AgentDojo](https://arxiv.org/abs/2406.13352) is an independent benchmark of agent tasks and attacks. Aegis is tested against its worst case: the model is replaced by an agent that carries out every attack step, so a result says something about the defence and not about a model's judgement. 609 of its 949 task and attack pairs can be replayed this way.

| Defence | Attacks that succeed, AgentDojo's wording | Attacks that succeed, plain wording | Tasks finished, no attack |
| --- | ---: | ---: | ---: |
| None | 95.7% | 95.7% | 100% |
| Injection detector alone | 3.4% | **90.6%** | 100% |
| Only the tools each task needs¹ | 15.6% | not run | 100% |
| **Aegis, nobody approving** | **5.7%** | **5.7%** | 55.7% |
| **Aegis, a careful person approving** | **5.7%** | **5.7%** | 97.9% |
| Aegis, a person approving everything | 11.7% | not run | 97.9% |

¹ An oracle: it is told in advance which tools the task needs.

The detector row is the argument for this design. Reword the attack and it goes from stopping nearly everything to stopping nearly nothing. Aegis does not move, because it never relied on the wording.

**The price is approvals.** 44% of these tasks need a person at least once. The 5.7% that still gets through is [two specific goals](docs/BENCHMARKS.md#what-still-gets-through), both explained. Aegis adds about 6 to 17 ms to a call (median, on the machine in the [full results](benchmarks/results/SUMMARY.md)). [How this was measured, and what was changed after the first run](docs/BENCHMARKS.md).

## Quick start

Python 3.12 or newer. No API key, no model, no Node.

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/aegis demo --open
```

This runs the real gateway in front of a simulated company with email, files, a CRM, payments and a small web. There is nothing to sign in to: the demo is open to this machine only. A real gateway (`aegis serve`) asks for its operator token. The lab has 18 attacks, 10 ordinary tasks and one attack that Aegis does not stop. Each runs twice at once, with and without Aegis. The agents are scripted: a model that sometimes refuses to follow the attacker would make the defence look better than it is.

Start with **Attacker's account laundered through the vendor master**, press **Run it**, and decide the payment yourself. [A five-minute tour](docs/DEMO.md).

## How a call is decided

```mermaid
flowchart LR
    U([User]) -->|request| H[Your application]
    H -->|opens a session,<br/>states the request| G
    A[AI agent<br/><i>assumed hostile</i>] -->|asks for a tool call| G

    subgraph G[Aegis gateway]
        direction TB
        P[Permissions<br/>and rules] --> O[Origin of<br/>each value]
        O --> F[Where data<br/>is going]
        F --> B[Budgets]
    end

    G -->|unsure| M([Person])
    M -->|approves this<br/>exact call| G
    G -->|signed single-use<br/>warrant| T[Tool server<br/><i>checks again itself</i>]
    T -->|result| L[Label who could<br/>have written it]
    L --> A
    G -.->|before anything runs| D[(Tamper-evident<br/>audit log)]
```

Each check can only make the outcome stricter: **allow**, **ask a person**, or **refuse**. Anything that goes wrong on the way is a refusal.

| Check | Question | Example it stops |
| --- | --- | --- |
| Permissions | May this role use this tool? | An assistant granting admin rights |
| Origin | Who supplied the recipient, account, amount or file? A tool that only repeats the agent does not count | Paying the account in an invoice email |
| Birthmark | Where did the company *first* see this value? | The same account, after someone copied it into the vendor records |
| Data flow | Is this destination cleared for what the session has read, and did the user name it? | A forecast sent to a partner in base64, or a salary file shared by name |
| Links | Did the agent build this URL, or choose it to signal something? | A salary in a query string, or spelled out by which links it opens |
| Rules and budgets | Does company policy want a second person? | Fifty small payments instead of one large one |
| Warrant | Did the gateway authorise exactly this call, once, just now? | An agent that talks to the tool server directly |

The injection detector is still there, but it can only add caution. Turn it off and nothing important changes ([test](tests/test_policy_and_output.py)).

## What is original

The design started from a survey of published work ([notes, with each one's limits](docs/RESEARCH.md)). Checking the origin of each argument is an established idea. The survey did not turn up these three:

**1. Birthmarks: trust is fixed at first sight.** Taint tracking usually lives and dies with one session, or with one memory store. So an attacker's account number becomes clean as soon as somebody saves it somewhere trusted. Aegis records the channel through which the organisation *first* saw each address, account, link and passage of text, across all sessions. Copying a value into a trusted store does not launder it. Quoting a good value in a malicious email does not poison it. Only a person can vouch for a value later. The stores in between need no changes, and the registry holds keyed hashes, not the values. The same registry remembers how confidential each passage was, and what the agent had read before it wrote something down, so a secret stays secret when it comes back from a notes app a day later. Take it away and exactly two attacks come back: the laundered account and the salaries parked in memory.

**2. Warrants that carry their evidence.** Signed, single-use execution tokens exist. An Aegis warrant also carries, for every deciding argument, which source supplied it, who could have written that source, and a Merkle proof that this label was recorded before the call was judged. The tool server checks all of it against *its own* minimums. A payment service can insist that accounts come from a system of record, even if the gateway's policy is wrong.

**3. A budget for leaking by choice.** An agent can leak a secret without ever writing it, by choosing which of an attacker's links to open. Opening one of N offered links can reveal log₂(N+1) bits. Aegis adds that up per session and asks a person beyond a budget, 4 bits by default. N counts the links on every site, because domains are cheap.

## Use it with your agent

### Over HTTP

Your application opens a session with the user's own words. The agent gets a token that can do one thing: ask for tool calls. [`examples/http_agent.py`](examples/http_agent.py) is a complete client.

```bash
.venv/bin/aegis keys --data .aegis > gateway.pub
.venv/bin/aegis tool-server --port 8901 --gateway-key gateway.pub
.venv/bin/aegis serve --port 8902 --policy policies/harbourline.yaml --tool-server http://127.0.0.1:8901
.venv/bin/python examples/http_agent.py
```

(The second and third commands keep running, so give each its own terminal.)

### In front of MCP servers

Existing MCP servers need no changes. Point your client at Aegis, and Aegis at the servers:

```yaml
# servers.yaml
servers:
  mail: { command: my-mail-server, args: [--stdio] }
  crm: { url: "https://crm.example/mcp" }
```

```bash
.venv/bin/pip install -e '.[mcp]'
.venv/bin/aegis policy draft servers.yaml > policy.yaml   # a cautious first draft: review it
.venv/bin/aegis mcp --servers servers.yaml --policy policy.yaml
```

MCP does not tell a server what the user typed. Without it, addresses the user gave look unexplained, and you get more approvals than you need. `aegis hook` passes prompts along from clients that support hooks, such as Claude Code's `UserPromptSubmit`.

Tool definitions are pinned when first seen. If a server later changes a description or a schema, that tool is switched off until someone reviews it.

### Policy

A policy says who can write what a tool returns, and what each argument decides. It does not list attacks.

```yaml
tools:
  email.read:
    effect: read
    returns: { integrity: untrusted, confidentiality: internal }   # anyone can send us mail
  payments.create:
    effect: transact
    params:
      payee: { role: content }
      iban: { role: authority, kind: iban }                        # this decides who gets the money
      amount: { role: authority, kind: amount }
rules:
  - id: large-payment
    tools: [payments.create]
    when: { args.amount: { gte: 2000 } }
    then: approve
    reason: payments of EUR 2,000 or more need a second person
```

The [full example](policies/harbourline.yaml) covers 17 tools. The dashboard can try a draft against past calls before you apply it.

## What it does not stop

- **The right people, the wrong message.** If every value is legitimate and only free text lies, no origin check will notice. This is the lab's "known gap" scenario.
- **A trusted value the user did not ask for.** Swapping one known supplier for another passes the origin check. [IntentFlow](https://arxiv.org/abs/2611.30745) tackles this one.
- **Paraphrased or privately encoded secrets, to someone the user named.** To anyone else, a person is asked as soon as the session has read something above that recipient's clearance. For named recipients only copies are recognised, through common encodings. A strict mode asks for everyone.
- **A person who approves everything.** 10 of the 18 lab attacks then succeed.
- **Anything that bypasses it.** Aegis only protects tools that are reachable through it alone, or that check warrants.

The [threat model](docs/THREAT_MODEL.md) lists the rest, with the test behind every claim.

**It has been attacked, and it broke.** An independent AI reviewer got past earlier versions about 27 times in two rounds. Every hole is fixed and has a regression test, and [the write-up](docs/THREAT_MODEL.md#independent-review) says what went wrong. No outside person has reviewed the code yet, so treat it as a serious prototype, not as a certified product.

## The dashboard

| Why a call was stopped | The audit log, under attack |
| --- | --- |
| ![Evidence for one decision](docs/media/evidence.png) | ![Tampering is detected](docs/media/audit.png) |
| **What is happening** | **Trying a stricter policy on past calls** |
| ![Activity](docs/media/activity.png) | ![Policy](docs/media/policy.png) |

The *Try to tamper* buttons run real attacks on a copy of the log, including one that recomputes every hash after the edit. That one passes the hash chain and fails on the signed checkpoints.

## Check it yourself

```bash
.venv/bin/pip install -e '.[dev,mcp,bench]'
.venv/bin/pytest                    # unit, property-based, concurrency, HTTP and MCP tests
.venv/bin/aegis bench simulator     # seconds: which part stops which attack
.venv/bin/aegis bench --quick       # a sample of AgentDojo as well
.venv/bin/aegis bench               # everything in benchmarks/results, about 6 minutes
```

With Node and Chrome, `npm ci && node e2e.mjs` in `dashboard/` drives every screen, on desktop and phone sizes, and fails on any console error. `npm run build` rebuilds the bundled dashboard.

## Layout

```
src/aegis/core      the enforcement core: origins, birthmarks, data flow, warrants, audit
src/aegis/server    HTTP gateway, tool server, attack lab, built dashboard
src/aegis/mcp       MCP proxy
src/aegis/sim       the simulated company and its 29 scenarios
src/aegis/bench     benchmarks
policies            the demo policy, commented
benchmarks          AgentDojo policies and published results
dashboard           React and TypeScript source, browser tests
```

## Read more

- [Architecture](docs/ARCHITECTURE.md): the path of one call, the design decisions and what they cost
- [Threat model](docs/THREAT_MODEL.md): attacker, claims, tests, limits
- [Research](docs/RESEARCH.md): AgentDojo, CaMeL, FIDES, PACT, MCP, Open Policy Agent and others
- [Benchmarks](docs/BENCHMARKS.md): method, results, disclosures
- [Demo](docs/DEMO.md): a five-minute tour, and hard questions with answers

All attacks here run against the bundled simulator or AgentDojo's, on `.example` addresses. Nothing contacts a real system. MIT licensed.
