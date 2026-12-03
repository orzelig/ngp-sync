# 0009. A non-material legal revision takes the merge day

- **Status:** accepted
- **Date:** 2026-12-03

## Context

ngp-sync#24 adds Delete my account and changes the Privacy Policy with three
approved sentences. They are a self-serve route to a deletion the policy
already offered, plus what the deletion keeps.

The policy's Changes section says: "We may update this policy by posting a
revised version here with a new effective date. If a change is material, we'll
post it at least 14 days before it takes effect and say at the top what
changed."

ADR 0007 set the legal pages' dates from the merge day, because merging to
`main` is posting. It covered only a material change. `site/index.test.js`
derived the Terms date from the Privacy date: Terms = Privacy + 14 days.
zelig, under Or's mandate, chose on ngp-sync#24 how a revision that is not
material is dated.

## Decision

- **A legal revision that is not material takes the merge day as its Effective
  date, and has no What changed note.** The builder writes the day it opens the
  pull request, and the pull request says the date must be corrected if it
  merges on another day.
- **The Terms date is pinned on its own.** `site/index.test.js` pins the Terms
  date to December 16, 2026 and checks that the archive's notice names it. It no
  longer derives the Terms date from the Privacy date.
- **The Privacy date is checked loosely.** It must parse, and it must not be
  before December 2, 2026. `privacy.html` has no `#what-changed`.
- **A material change still follows ADR 0007:** posted at least 14 days ahead,
  with a What changed note at the top. This ADR amends only the date rule of
  ADR 0007, for revisions that are not material.

## What this rules out

- **Keeping the old date on revised text.** The policy says a revised version
  gets a new effective date.
- **Treating every revision as material.** That would mean a 14-day wait and a
  note for a change that only adds a way to do what the page already offered.
- **Deriving the Terms date from the Privacy date.** The two pages are now
  revised on their own schedules.

## What would make this worth revisiting

- **Whether a change is material is a person's call, every time.** If Or calls a
  revision material, it follows ADR 0007, and the tests for that page change
  with it.
- **Both pages changing together again, with notice.** The dates may then need
  to be tied to each other again.
