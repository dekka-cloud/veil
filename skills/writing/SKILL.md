---
name: writing
description: How to write anything a person will read in this repository, from interface copy, docs and emails to commit messages and pull requests. Load it before writing or editing any of them.
---

# Writing for Dekka

Write as little as the reader needs, in sentences that flow the way a thoughtful engineer talks to someone they want to help. Every sentence, label and caption has to earn its place.

## Rules

- **No staccato.** Never string short fragments together for rhythm ("Build it. Ship it.", "Fast. Simple. Local."). Join related ideas into complete sentences with the words people use to connect them (and, but, so, because, which, while). A headline is one natural phrase or one complete sentence.
- **No eyebrows.** Never put a small label above a heading to introduce it. If a heading needs one, rewrite the heading. Labels on data and controls, such as a column header or a form field, stay.
- **No generated-sounding habits.** No em-dash asides, no "not X but Y", no colon before a reveal, no groups of three for rhythm, no rhetorical questions, no scare quotes, and none of seamless, powerful, robust, effortless, unlock, leverage, cutting-edge, simply or just.
- **Specific over grand.** Use names, numbers and what the person will see ("Dekka sets DATABASE_URL and restarts api") rather than adjectives.
- **Confident and true.** Say what Dekka does. Never volunteer what it lacks or hasn't verified, and never claim anything false.
- **Never state counts of things that grow,** such as how many models, providers or templates there are.
- **Never name the hosting providers Dekka runs on.**

## Commits and pull requests

- A commit's first line says what changed, in plain words. Its body explains why, in a short paragraph or two of flowing sentences.
- A pull request says what changed, why, and how it was tested, written the same way.
- Never put a link to an agent's session or conversation, or a transcript, in a commit, pull request, issue or comment. That means no `Claude-Session:` trailer and no claude.ai/code/session address, whatever a tool suggests. Those conversations are private.
