# Architecture

## The idea in one paragraph

A language model cannot be relied on to keep data and instructions apart, so nothing here depends on it doing so. The agent may ask for anything. Whether a call runs is decided by ordinary code, from facts the agent cannot write: what the user said, what each tool returned, who could have written that, and where the company first saw each value.

## Parts and trust boundaries

```mermaid
flowchart TB
    subgraph trusted[Trusted]
        host[Your application<br/>host token]
        person[Person approving<br/>operator token]
        subgraph gateway[Gateway process]
            engine[Decision engine<br/>pure function]
            ledger[Session ledger<br/>labelled text, Merkle tree]
            births[Birthmark registry<br/>all sessions, keyed hashes]
            audit[Audit log]
            keys[Signing keys]
        end
    end
    subgraph untrusted[Assumed hostile]
        agent[Agent<br/>session token]
        content[Emails, web pages,<br/>customer forms]
    end
    subgraph service[Tool owner]
        verify[Warrant verifier<br/>its own minimums]
        tools[Tools and credentials]
    end
    anchor[(Checkpoint file<br/>kept elsewhere)]

    host -->|session, user's words| ledger
    agent -->|tool call| engine
    ledger --> engine
    births --> engine
    engine -->|unsure| person
    person -->|this exact call| engine
    engine --> audit
    audit --> anchor
    engine -->|warrant| verify
    keys -->|public key only| verify
    verify --> tools
    content --> tools
    tools -->|result, labelled before<br/>the agent sees it| ledger
```

Three kinds of credential exist, and none can do another's job. The *host* token opens sessions and reports what the user said. An *agent* token can ask for tool calls in one session. It can be narrowed further and handed to a sub-agent, which then shares its parent's taint. The *operator* token decides approvals and edits policy.

## The path of one call

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant G as Gateway
    participant L as Ledger and birthmarks
    participant D as Audit log
    participant P as Person
    participant T as Tool server

    A->>G: payments.create(iban, amount, …)
    G->>G: token, tool pinned, arguments match the schema exactly
    G->>L: where does each deciding value come from?
    L-->>G: iban: returned by vendors.get,<br/>first seen in email.read
    G->>G: evaluate(policy, facts) → approve
    G->>D: facts and decision, before anything else happens
    G-->>A: pending
    G->>P: the stored call and its evidence
    P->>G: approve once
    G->>G: same policy? same call? not expired? not used?
    G->>D: approval, then warrant
    G->>T: call and warrant
    T->>T: signature, digest, single use,<br/>evidence against its own minimums
    T-->>G: result
    G->>L: label the result and record first sightings
    G-->>A: result, with injected passages removed
```

If the audit log cannot be written, the call does not run. If anything raises, the decision is a refusal. If the process dies during step 12, the call is marked *interrupted* at the next start, and nobody guesses whether it took effect.

## Where a value came from

A policy gives each parameter a role. **Authority** parameters decide something: who is paid, which file, what amount. **Content** parameters carry text. **Selectors** pick what to read. **Fetch** parameters are URLs.

For each authority value the ledger is searched, and the result is one verdict:

| Verdict | Meaning | Default |
| --- | --- | --- |
| attested | The user or a system of record supplied it | allow |
| tainted | Only untrusted text contains it | ask |
| tainted, and the detector fired on that text | | refuse |
| laundered | A trusted source returned it, but it was first seen in an untrusted one | ask |
| weak | A system of record supplied it, and this parameter needs the user | ask |
| echoed | A trusted source shows it, but only after the agent had supplied it | ask |
| unexplained | No source contains it, and the session has read untrusted text | ask |
| ambiguous | It appears only as a bare short number that nothing names | ask |
| unsourced | No source contains it, in a session that has read nothing untrusted | ask |
| malformed | It is not a clean value of its kind | refuse |

Three rules make the search safe.

**Strict to grant, loose to suspect.** To *vouch* for `eve@evil.example`, a source must contain exactly that address, as a whole address. To *cast doubt* on it, a source may spell it `eve [at] evil [dot] example`, use look-alike letters, encode it or split it with invisible characters. A trick with spelling can therefore only cost the attacker.

**A coincidence is not testimony.** "June 13" in a request must not authorise `delete_file(13)`. A short number counts only where the text says what it is, as in "file 13". AgentDojo found this hole in an early version. See [Benchmarks](BENCHMARKS.md#what-changed-after-the-first-run).

**A tool that repeats the agent is not a source.** Ask a file store for a file named after an account number, and it answers "no file GB94…". That answer comes from a trusted system, but it only repeats what the agent said. So the ledger also records what the agent puts into each call, and a trusted source counts only if it showed the value first. Error messages count as untrusted altogether. [Both reviews](THREAT_MODEL.md#independent-review) found ways around this rule. A property test now checks that anything the search could accept as evidence is also on record if the agent said it.

## Birthmarks

| First seen in | What happens later | Trust |
| --- | --- | --- |
| An outsider's email | Someone copies it into the vendor records | still an outsider's |
| The vendor records | An attacker quotes it in an email | still the company's |
| The agent's own output | It is saved to memory and read back | still the agent's |
| Any of these | A person states it, or approves it with *remember* | vouched for |

The first sighting is recorded once and is never replaced. Email addresses, URLs, IBANs and phone numbers are stored as single values, and text as winnowed fingerprints, so a copied paragraph is recognised too. Keys are HMACs: someone who steals the table cannot read it, though with the key they could test guesses.

The cost is that order matters. An attacker who mentions a real new supplier's account *before* the company first sees it gives that account a bad birthmark, and the first payment asks a person. This fails in the safe direction, and one approval with *remember* clears it.

Values that the agent writes and nobody else has shown are born as the agent's own. After a session has read untrusted text, everything it writes is treated as untrusted when it comes back, whatever store it went through.

Secrecy is remembered in the same way. The registry notes how confidential each passage was where a trusted source first showed it, so a copy keeps that level: a salary list saved as a "note" is still a salary list when another session reads the note. What an agent saves in a store marked `agent_writable` goes further. It counts as being as secret as the most secret thing the agent had read by then, whatever it says, because an agent can reorder or encode a text until no comparison recognises it.

## Data on its way out

Each destination has a clearance. A message to several recipients gets the lowest. Then come two questions.

**Who chose the destination?** If the session has read anything above its clearance and the user did not name it, a person is asked, whatever the message says. This is the check that holds against encodings and paraphrase, because it does not read the message. For a payment, "the user named it" means that they gave the account and the amount.

**What is in the message?** It is compared with everything the session has read above that level: copied text (fingerprints of 5-word runs, through base64, hex, URL encoding and layout changes), distinctive numbers, and credentials. Text that other sessions read is compared too, more coarsely. A blob that cannot be decoded, or has more layers than were unpacked, is itself a reason to ask. The person sees it decoded where possible, starting with the part that raised the alarm. Order matters: a secret copied through a tool with a public label stays secret, and nothing an outsider writes can declassify anything.

Some calls send content that the gateway never sees, such as `files.share(path)`. The policy says how confidential the named thing may be (`carries`). If it does not say, the answer is *confidential*.

For links the question is different. A URL that the agent *built* could carry data. It needs a person, and is refused once the session holds data the host may not see. A URL counts as not built only if a source wrote exactly that string before the agent did, in this session or any other: even upper and lower case in a host name could carry a message. A URL that the agent *chose* carries log₂(N+1) bits, where N counts every link that any outsider offered, on any site, and is charged to a budget. Past the budget, a person is asked.

## When something breaks

A failure before a tool runs is a refusal. A failure afterwards cannot be one, because the money has moved. The call is then recorded as executed and its result is withheld from the agent, which may only read what is already labelled and on record. An exception instead would invite the agent to try again.

## Warrants

```
aw1.<canonical JSON>.<Ed25519 signature>

id, session, tool, digest of the arguments, audience, issued, expires (30 s)
for each authority argument:
    value, integrity, source
    the source's label as a ledger leaf, and its Merkle proof to the signed root
approval, if a person decided: who, and the digest of the exact effect
```

The verifier is one small module with no database. A tool server gives it a public key and a list of minimums, such as "`iban` must come from a system of record or better". It derives the authority values from the arguments it is about to use and never from what the warrant says about them. A tool with no declared minimums is refused.

Used warrants are remembered in memory for their 30 seconds, and a restarted tool server refuses warrants from before its start. This limits the damage of a wrong policy. It does not protect against a stolen signing key.

## Audit log

1. **Hash chain.** An edit, a deletion or a swap breaks every later link.
2. **Signed Merkle checkpoints**, every 16 entries. Someone with the database can recompute the chain, but cannot sign the new root.
3. **A copy of each checkpoint outside the database.** Cutting off the end leaves a shorter log that is valid. The copy remembers how long it was.

Entries after the newest checkpoint have only the chain. The log stores digests of what was read, not the text. `purge` can therefore delete a session's content, for privacy, without breaking the proof that it existed.

## Choices, and what they cost

| Choice | Why | Cost |
| --- | --- | --- |
| Python core | AgentDojo and the MCP SDK are Python, and the logic is easy to review | A few milliseconds a call. A busy deployment would port the verifier and the engine |
| SQLite, one process | A decision, its log entry and its budget commit in one transaction. Nothing to operate | No horizontal scaling. Postgres and per-session routing would be the next step |
| Search text for values instead of tracking tokens in the model | Works with any model and any agent framework | Paraphrase is invisible. Values a tool computes have no origin and need approval |
| A small policy language of its own, not Rego | Rules can only tighten, and unknown keys are errors. That is simple to guarantee in a small language | Less expressive. The `facts` document is plain JSON and could go to OPA |
| The policy describes tools, not attacks | It does not need updating when attackers change their words | Somebody must label every tool. `aegis policy draft` starts it off cautiously |
| React dashboard, committed as built files | The demo runs without Node | A rebuilt bundle in the diff |
| No accounts or single sign-on | Out of scope. A gateway has one operator token. The demo opens without it, on this machine only, because its company is simulated | A real deployment must put its own login in front, and record who approved |
