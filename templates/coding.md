# Coding Guardrails

Rules for an AI agent that writes code, pushes branches, or opens pull requests. Copy them into the instructions file your agent reads and edit them to suit.

Nothing enforces these rules. They work only when the agent follows them.

## Branches

- Work on an isolated branch or worktree. Never change the default branch directly.
- One pull request carries one change. New ideas found along the way become follow-up tickets.

## Review

- Before merge, get an independent cold review: a reviewer that did not write the code and starts without the author's conversation.
- Merge only after that review passes and checks are green on the exact commit being merged.

## Review-loop cap: 8 rounds

One round is one independent review of a pushed change, counted when the review starts. Count rounds per pull request, across every agent and session; open a draft one before the first review. Before each review, write the round number in its description.

- **Round 3:** Approach check. If blockers are not falling, redesign or cut scope now.
- **Round 4:** Spec freeze. Stop widening the agreed scope to chase new adversarial edge cases. Log out-of-scope findings as follow-up tickets.
- **A third new class of finding:** once reviews after round 1 have raised three kinds of problem that round 1 did not, consecutive or not, stop patching. Redesign or cut.
- **The last round the cap allows (8):** Hard stop. That review runs; when its result is in, make no further fix and start no further review.

At the hard stop:

1. Stop watching the pull request and cancel pending reviews.
2. Never promise or start "one more round".
3. Hand back to the human with what is still open (named) and the options: ship as is, cut scope, or shelve.

Only a human may restart the count.
