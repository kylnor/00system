# Coding Guardrails

These rules apply whenever an AI agent writes code, pushes a branch, or opens a pull request. You can edit this file. Once edited, 00system leaves it alone.

## Branches

- Work on an isolated branch or worktree. Never change the default branch directly.
- One pull request carries one change. New ideas found along the way become follow-up tickets.

## Review

- Before merge, get an independent cold review: a reviewer that did not write the code and starts without the author's conversation.
- Merge only after that review passes and checks are green on the exact commit being merged.

## Review-loop cap: {{MAX_ROUNDS}} rounds

One round is one review of a pushed change plus the fix that answers it. Count rounds per pull request or branch, across every agent and session.

- **Round 3:** Approach check. If blockers are not falling, redesign or cut scope now.
- **Round 4:** Spec freeze. Stop widening the threat boundary to chase new adversarial edge cases. Log out-of-scope findings as follow-up tickets.
- **3 new finding classes in a row:** Stop patching. The approach is wrong; redesign or cut.
- **Round {{MAX_ROUNDS}}:** Hard stop. The loop ends here, whatever state it is in.

At the hard stop:

1. Stop watching the pull request and cancel pending reviews.
2. Never promise or start "one more round".
3. Hand back to the human with what is still open (named) and the options: ship as is, cut scope, or shelve.

## The circuit breaker

`00system guard` keeps the count so it does not depend on an agent's memory.

- Name the work `owner/repo@branch`.
- Where the guard hook is installed, `git push`, `codex review`, and `@codex review` or `@claude review` pull request comments are counted automatically.
- Record any other review dispatch yourself: `00system guard record <ref> --kind review`.
- On a tool without hooks (rules only), also record each push: `00system guard record <ref> --kind push`.
- When the guard says stop, stop. Only a human runs `00system guard reset <ref>`.
