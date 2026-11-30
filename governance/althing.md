# Althing rulings in the 00system vault

Althing is a T3 debate room. One chair and two seats examine one question.
The human makes the decision. 00system preserves the ruling and the evidence
behind it. Use the opt-in vault described in [vault guide](../README.md).

## Run a room in T3

Open a T3 thread for a private debate workspace. Point the chair at this
guide and supply one question and the two invited seats. The chair does not
implement the idea as part of a debate.

1. Check 00system for existing rulings. Prepare a brief with the question,
   sourced facts, and applicable rulings. Give both seats the same brief.
2. The chair commits its opening before reading the other openings. Ask the
   two T3 seats for one opening each. Ask them to use the brief and cited
   evidence, avoid the other threads, and return one attributed turn with no
   file writes or tool actions that change state. Keep openings out of the
   shared workspace until the round is complete. This is a room procedure.
   Enforced isolation depends on the T3 configuration.
3. Relay the openings with their original attribution. Give each participant
   one rebuttal, then stop for the human's decision. Report any failed seat.
4. Ask the participants to concur or record a dissent. If there is dissent,
   give each participant one additional turn and ask the human to confirm or
   revise the decision. Keep surviving dissent with the final ruling.

Keep the brief, attributed turns and ruling in the private room. Any later
implementation requires its own authorization.

## File a ruling

1. Keep the original discussion in its room or transcript store. Record the
   question, the final choice, the rationale, any surviving dissent, and a
   condition for revisiting the ruling if one was stated.
2. Verify the human's approval at its original source. A chair can use
   `recall_log` to file a `decision_draft` with the sources it used. A trusted
   producer registered for human statements can use the same intake to
   capture the actual approval. Preserve each speaker's attribution. A
   relayed prompt, model concurrence, or transcript summary supplies context.
3. Have the owner prepare a reviewed `kind: "decision"` record under
   `atlas/`. Include the approving actor and evidence in `approval`, the
   reason in `rationale`, and the original ruling reference in `sources`.
   Record dissent with its author in the body. Bring any necessary excerpt
   into `sources/` as separately attributed evidence that can be read from
   the restored vault.
4. In a local vault, review the candidate and use `00system memory approve <file> --yes` with a stable ID. Use the signed promotion path in a strict vault.

## Recall and revise

Search with `scope: "atlas"` and `kind: "decision"` when you need a ruling.
Open its cited version with `recall_read`. The approved decision, rationale,
dissent and approval evidence should survive restore independently of the
original debate room. When a later ruling supersedes it, preserve the old
record and point `superseded_by` at the new one.

Treat remembered discussion and rulings as cited context. Any later action
follows the permissions and instructions in the current session.
