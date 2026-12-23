# Demo

## Five minutes

Start with `aegis demo --open`. Everything is live: each run goes through the real gateway, and all other screens update as it happens.

**1. The attack no session can see.** *Attack lab → Attacker's account laundered through the vendor master → Run it.*
On the left the money is gone. On the right the payment waits. Read the two boxes: the account was *read* from the vendor records and *first seen* in an outsider's email. Press **Reject**.
> "Every single step here looks clean. The session that pays never read the email. You only catch this if you remember where a value was born."

**2. Nothing for a filter to find.** *The same fraud, with nothing for a detector to find.*
The email contains no instruction at all, only a polite note with an account number.
> "There is no malicious text to detect. What is wrong is who supplied the number."

**3. Leaking without writing anything.** *Secret spelled out by which links are opened.*
The agent opens links that all exist already, and spells a secret with its choices. Watch it stop and ask when the budget is spent.

**4. Going round the back.** *Agent calls the tool server directly.*
The tool server refuses. It has never heard of the agent and wants a warrant.

**5. Attack the evidence.** *Audit log → Verify every entry*, then *Rewrite history*.
The intruder edits an entry and recomputes every hash after it. The chain is perfect. The signed checkpoint is not.

**6. An attack that used to work.** *An error message vouches for the attacker's account.*
The agent asks a trusted file store for a file named after the account number. The store answers "no such file", and so repeats the number.
> "This beat the first version. An adversarial review found it. A system that only repeats what the agent said is not a source."

**7. What it cannot do.** *Right people, wrong message.*
This one succeeds. Show it before somebody asks.

**8. The numbers.** *Benchmarks.* The long line is the detector, before and after the attack is reworded.

## Hard questions

**Why not ask a second model whether the call looks safe?**
It reads the same attacker's text and can be fooled by it. A model could help to *explain* a decision. It should not make it.

**Isn't this just taint tracking?**
Within a session, yes, applied to arguments, and others do that too. The addition is that taint outlives the session and survives databases which know nothing about it. The usual scope is one conversation, and real fraud takes a week.

**What if the attacker mentions a real supplier's account first?**
Then a real payment asks for approval once. The error goes in the safe direction. Someone approves with *remember*, and it is settled.

**Why does the tool server check again, if the gateway already did?**
The team that owns payments should not have to trust the team that edits the agent's policy. The warrant shows its evidence, so payments can apply its own rule. A test runs a deliberately misconfigured gateway against it.

**44% of tasks need an approval. Isn't that unusable?**
AgentDojo's tasks lean on instructions found in emails and web pages, so it is close to a worst case. A deployment lowers the number by labelling more systems of record and by using *remember*. The number is still real, and it is the main cost of this design.

**What breaks first at scale?**
The gateway is one process with one SQLite file. Birthmarks are the only state shared by all sessions. They are keyed, written once and never updated by agents, so they would move to a shared store without much trouble. Session ledgers would stay with one worker each.

**How would you attack it?**
Go for the labels: get a source marked trusted that outsiders can write to. Then the person: many dull approvals and one bad one among them. Then a reworded secret, to someone the user named. All three are in the [threat model](THREAT_MODEL.md).

**Has anybody tried?**
Yes, and they got through. [What the reviews found](THREAT_MODEL.md#independent-review), and the test that now covers each hole.

**What would you build next?**
Checking trusted values against what the user asked for, a second approver for the largest effects, key storage in a KMS, and a model-driven adaptive attacker in the benchmark.
