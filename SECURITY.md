# Security Policy

## Reporting a vulnerability

**Please do not open a public issue, pull request, or discussion for a security problem.**

Two private channels, either is fine:

- **GitHub private vulnerability reporting** — the *Report a vulnerability* button under this repository's **Security** tab. This is the one we prefer: it keeps the report, the discussion and the fix in one place, and it lets us credit you when an advisory is published.
- **Email `security@bakobo.com`** — if you would rather not use GitHub, or the problem spans more than one of our repositories.

## What to include

Enough for us to reproduce it. In practice that means what you did, what happened, and what you expected instead — plus the version or commit you were on, and your sense of what an attacker gains. A proof of concept helps and is not required; a clear description of the mechanism is worth more than a script we cannot run.

If you are unsure whether what you found is a vulnerability, report it anyway. We would rather read a false alarm than miss a real one, and we will not treat a good-faith mistake as noise.

## What happens next

We will acknowledge your report within **three business days**, and tell you within **ten** whether we consider it a vulnerability and what we intend to do. If a fix is going to take longer than that, you will hear the reason rather than silence.

When a fix ships we publish a GitHub security advisory naming the issue, the affected versions and the fix. We will credit you by whatever name and link you want, or leave you out of it entirely — your call, and we will ask before publishing rather than assume.

Bakobo is a small company. These are commitments about *responsiveness*, not a guarantee that every report is fixed quickly; some are hard, and some we will decline with our reasoning written down.

## Scope

heti's own code is in scope: everything under `src/heti/` — the ephemeral (RFC 9421-style) signing and verification, the anchored bundle (lockboxes, facets, issuance, revocation, IPEX, `verify_acdc`), the observer, the offline presentation transport, and the `heti` terminal interface.

The KERI and ACDC protocol machinery underneath is [keripy](https://github.com/WebOfTrust/keripy)'s. heti currently pins a commit of the `bakobo/keripy` fork whose difference from upstream is pending in upstream pull requests; a defect that lives in that keripy code belongs upstream, and we will help route it there. The same goes for [fiki](https://github.com/bakobo/fiki) and [bakobo-errors](https://github.com/bakobo/errors), which have their own repositories.

A vulnerability in a dependency should go to that project, not to us. If you are not sure which side of the line something falls on, report it here and we will route it — that is our job, not yours.

## Coordinated disclosure

Report privately, give us a chance to ship a fix, and we will work to a timeline with you. Our default is that a fix and an advisory go out together, and that the advisory is public within 90 days of your report whether or not the fix is complete — a deadline we hold ourselves to, so that reporting to us is never a way for a problem to disappear.

If a vulnerability is being actively exploited, tell us that up front and we will treat the timeline as irrelevant.

## Safe harbour

We will not pursue or support legal action against anyone who reports a vulnerability in good faith through the channels above, and who does not access, modify or destroy data belonging to anyone else, degrade a service other people are relying on, or use the finding for anything except the report. Testing against your own deployment is always fine.

There is no bug bounty. We are not able to pay for reports, and we would rather say so plainly than imply otherwise.


## This repository's licence carries no warranty

Everything here ships under `LICENSE`, which disclaims warranties. Nothing in this policy changes that — it describes how we intend to behave, not a contractual obligation.
