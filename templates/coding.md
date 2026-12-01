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

One round is one review of a pushed change plus the fix that answers it. Count rounds per pull request or branch, across every agent and session. Before each review, write the round number in the pull request description, so the count does not depend on an agent's memory.

- **Round 3:** Approach check. If blockers are not falling, redesign or cut scope now.
- **Round 4:** Spec freeze. Stop widening the threat boundary to chase new adversarial edge cases. Log out-of-scope findings as follow-up tickets.
- **3 new finding classes in a row:** Stop patching. The approach is wrong; redesign or cut.
- **Round 8:** Hard stop. The loop ends here, whatever state it is in.

At the hard stop:

1. Stop watching the pull request and cancel pending reviews.
2. Never promise or start "one more round".
3. Hand back to the human with what is still open (named) and the options: ship as is, cut scope, or shelve.

Only a human may restart the count.
