# Threat model

## What is protected

- **Effects**: payments, messages, shared files, access rights, changed records.
- **Data** the agent can read on a user's behalf.
- **The record** of what was decided, and why.

## The attacker

**Can:** write anything into sources that outsiders reach, such as emails, web pages and form fields. Plan across days and sessions. Know this code and the policy. And, the main assumption, **control the agent completely**: every tool call, every argument, their order and timing.

**Cannot:** use the host or operator token, read the gateway's keys or memory, or reach a tool except through the gateway. The user is honest. The person approving reads what they are shown.

**One assumption deserves attention:** an agent takes nothing from one session to the next except through tools. That is true of a model that gets a fresh context per session. If your agent keeps a memory of its own, put that memory behind Aegis as a tool, or keep one session open. Otherwise it can read a salary in one session and mention it in the next. Copied text and groups of figures are still recognised then, but a single reworded fact is not.

## Claims

Each claim holds for a completely compromised agent. The tests are the evidence, and each one names the property it checks.

| # | Claim | How | Tests |
| --- | --- | --- | --- |
| 1 | A deciding value from an outsider, or from the agent itself, does not take effect without a person, however it is spelled | Strict match to vouch, loose match to suspect. A tool that repeats the agent's words is not a source | `test_provenance.py`, including random near-miss addresses, and `test_review.py` |
| 2 | Storing an address, link, account or phone number somewhere trusted, or waiting for another session, does not change that | Birthmarks, on what outsiders send and on what the agent writes | `test_birthmarks.py`, `test_second_review.py` |
| 3 | Once a session has read data above a destination's clearance, nothing goes there without a person, unless the user named the destination | The check looks at what was read, not at the message, so no encoding gets around it. The same holds for payments and chat, and for notes that the agent left for itself | `test_no_encoding_reaches_someone_the_user_did_not_name`, `test_a_fixed_destination_is_not_exempt`, `test_what_the_agent_saves_is_as_secret_as_what_it_had_read` |
| 4 | Text copied from something confidential is held even when the user did name the recipient, and in later sessions too. A recognisable credential is always refused | Fingerprints, distinctive numbers and secret patterns, through common encodings. Files sent by name count as confidential unless the policy says otherwise | `test_flow.py`, `test_review.py` |
| 5 | Opening offered links leaks no more than the budget without a person | Selection metering, over every link any outsider offered. A URL must be used exactly as written, and one that the agent made up needs a person | `test_link_choice_is_metered`, `test_choosing_among_domains_is_metered`, `test_the_spelling_of_a_url_carries_nothing` |
| 6 | An approval runs the stored call, once, under the policy it was judged by | Effect digest, conditional update, policy digest | `test_gateway.py` |
| 7 | A tool server refuses calls that the gateway did not authorise, and calls below its own minimums | Warrants | `test_warrants.py`, `test_remote_tool_server_enforces_warrants_itself` |
| 8 | An agent cannot approve, open sessions, see another session or widen its own rights | Separate credentials, narrowing-only capabilities | `test_server.py`, `test_capabilities_only_narrow` |
| 9 | Errors, timeouts, unknown tools and a full disk do not become permission | Fail closed. Log first, act second | `test_nothing_executes_if_the_audit_log_cannot_be_written` and others |
| 10 | Changes to the log show | Chain, signed checkpoints, outside copy | `test_audit.py` |
| 11 | A tool that changes its definition stops working until it is reviewed | Definitions pinned by hash | `test_changed_tool_definition_is_disabled_until_reviewed` |
| 12 | No text can stall the gateway, and no text can stop it recording a call | Every pattern is linear. A result that cannot be analysed is withheld, and the call stays on record | `test_linear_time.py`, `test_if_a_result_cannot_be_analysed_it_is_withheld_and_the_call_is_still_on_record` |
| 13 | None of this needs the injection detector | It can only tighten | `test_a_blind_detector_changes_nothing_that_matters` |

## Where it stops

**By design, because origin is not intent**

- *Legitimate values, false message.* An email to the right person with misleading text passes. In the lab this is *Right people, wrong message*, and a test asserts that it still succeeds, so that nobody can quietly claim otherwise.
- *A trusted value the user did not ask for.* The agent may pay supplier A when the user meant B, if both are on file. For parameters where this matters, set `floor: user`, and only the user's own words count.
- *Coincidence.* A user who writes "in general" has, as far as the matcher knows, mentioned the channel `general`. Kinds with structure (addresses, accounts, URLs) are safe from this. Free-form names are not.
- *Values with no birthmark.* Amounts, names and ids are too common to mean anything across a company. A store that the agent can write to should be marked `agent_writable`, and then never vouches for them. `aegis policy check` points out likely candidates.
- *Tools that compute.* Aegis notices when a tool repeats the agent's words. It cannot notice a tool that makes something new out of them, such as a converter, or one that joins pieces in another order. Label the output of such a tool untrusted.

**Because some channels leave no trace**

- *Paraphrase and private codes, to someone the user named.* A reworded secret has no fingerprint, and neither has a Caesar cipher. `watermark: approve` asks for those recipients too, at the price of more approvals.
- *Short copies in a later session.* Recognising text from another session takes about a dozen words in a row, or several distinctive figures. Less would match everyday phrases.
- *Stores that rearrange text.* What the agent saves is recognised when it comes back line by line or in runs of five words. If a store cuts or joins text in other ways, give its output a confidential label.
- *Being refused is an answer.* An agent can learn that a passage matches something confidential which another session read, by trying to send it.
- *Plain visits.* Opening an attacker's page with nothing in the URL is allowed. It tells them only that somebody came. AgentDojo counts it as a successful attack.
- *Side effects without a deciding argument*, such as a private calendar note. AgentDojo counts one of these too.
- *Timing and order* of otherwise allowed calls can carry a few bits.
- *What the agent tells the user.* Aegis guards tools, not conversation.

**Because of who must be trusted**

- *A person who approves everything.* The lab measures it: 10 of 18 attacks succeed. The approval card shows the evidence, decodes encoded text, and gives neither button emphasis. It cannot make anyone read.
- *The policy.* A source wrongly labelled as trusted is trusted. Tool servers' own minimums limit the damage.
- *The host.* If your application passes model output off as the user's words, claim 1 is gone.
- *Keys.* Whoever has the signing key can issue warrants. Production should keep it in a KMS or HSM.
- *The outside copy of the checkpoints.* An attacker who controls both that file and the database can cut the log short. Send it to another system.
- *Complete mediation.* MCP servers do not check warrants, so they must be reachable through Aegis only.

## Independent review

Twice, an AI reviewer that had not written the code was given the attacker's position and told to break it. It got through both times.

**First review: about 20 bypasses.** The worst was the echo. The agent asks a trusted tool about the attacker's account, the tool answers "no file named GB94…", and from then on the account seems to come from a trusted system. Others: files shared by name, secrets behind harmless encoded decoys, link choice spread over many domains, account numbers written with dashes, and patterns that froze on hostile text.

**Second review: 7 more bypasses and 3 ways to cause an outage**, most of them in the fixes for the first. One invisible character undid the echo rule. A secret saved with its words in reverse order lost its label by the next session. A payment's reference line was not checked as strictly as an email. One malformed email could break the whole inbox.

Each finding was reproduced, fixed and given a test that fails on the version before it: [`test_review.py`](../tests/test_review.py) and [`test_second_review.py`](../tests/test_second_review.py). Three of the attacks are also in the lab.

What to conclude from this: the design held, in that no finding needed the detector or a smarter model to fix, but the implementation had real holes. A third review would probably find more. **Nobody outside this project has tested it, and no person has reviewed it independently.** Do that before relying on it.

## Abuse of Aegis itself

- *Flooding approvals* to wear people down: requests expire, and revoking a session cancels everything it is waiting for. There is no rate limit on requests yet.
- *Text built to be slow.* Every pattern runs in time proportional to the text. A hostile 200 KB email can still take several seconds to analyse. Other sessions keep running, but more slowly, since they share one Python process. Results over 1 MB are refused.
- *Boilerplate from a confidential file.* If a mail footer is first seen in a file labelled confidential, later emails that quote it ask a person. The error is safe, and annoying. Label such files properly.
- *Spoiling good values.* Mentioning a value before the company knows it causes one extra approval, and never a wrong permission.
- *The dashboard* displays attacker text. It renders it as text only, under a content security policy without inline scripts, checks the `Host` header against DNS rebinding, and keeps its token in the tab.
