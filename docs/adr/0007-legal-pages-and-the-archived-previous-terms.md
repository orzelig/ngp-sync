# 0007. Legal pages and the archived previous Terms

- **Status:** accepted
- **Date:** 2026-12-02

## Context

`site/privacy.html` and `site/terms.html` are legal text served live from
`main` (ADR 0002). Until ngp-sync#21, the Privacy Policy said a sync passphrase
made sync end-to-end encrypted. That was false: the server holds the keys. Or
approved new texts for both pages on 2026-12-02. The new texts promise that a
material change is posted at least 14 days before it takes effect, with a note
at the top saying what changed. During those 14 days, the Terms that are still
in effect have to be readable somewhere. The pages share one `<style>` block,
which has no note or callout class, and the site's styling rules (ADR 0004)
leave no room for page-specific CSS.

## Decision

- **The legal pages carry person-approved text.** Or approves every sentence.
  A design copies it and shows Or any new sentence in the pull request. A
  builder never rewords it. `site/index.test.js` pins the key sentences and the
  section order, so a wording change updates those tests in the same pull
  request.
- **A material change is posted at least 14 days before it takes effect.**
  Merging to `main` is posting, so the merge day sets the "Effective:" dates.
  The new Terms take effect 14 days after the Privacy Policy posted with them.
- **"What changed" is a plain paragraph at the top.** It is
  `<p id="what-changed">` directly after `.date`, with a `<strong>` lead-in,
  and it links to the previous Terms.
- **`site/terms-previous.html` is the permanent archive of the Terms that
  preceded the current ones.** It is a byte copy of `terms.html` at 7c24d64
  plus one `<p id="previous-notice">`. That paragraph says the page is the
  previous version and names the date the current Terms take effect. The
  sentence stays true after that date, so the archive never needs another
  edit. The archive is never removed. A test pins the archive's SHA-256 with
  the notice removed.
- **The legal pages share one unchanged `<style>` block** (`privacy.html`,
  `terms.html`, `terms-previous.html`). No page-specific CSS, class or inline
  style is added. A note is a `<p>` with a `<strong>` lead-in and an `id` for
  tests.
- **Sync encryption is described in one sentence only**: "it is not
  end-to-end encrypted: our server holds the keys and can read it". It is the
  only "end-to-end" in `site/`, and "passphrase" appears nowhere. The tests
  enforce both.

## What this rules out

- **Linking "What changed" to the old file on GitHub** instead of an archive
  page. zelig chose a frozen copy served on ngp.one at intake.
- **A byte-identical archive with no notice.** A reader who arrives at it
  directly would take it for the current Terms.
- **A new callout style for the notes.** It would change the shared style
  block and add page-specific styling.
- **Keeping straight quotes in the Terms sections that did not change**, so
  that they diff as untouched. The page would mix two quote styles. The test
  folds quotes before it compares those sections with the archive word for
  word.

## What would make this worth revisiting

- **A second change to the Terms.** The archive holds one version, and what
  happens to it then is undecided: replace it, or add a dated archive per
  version.
- **Or wants the "What changed" paragraph removed** once the Terms are in
  effect.
- **Sync becomes end-to-end encrypted**, which changes the pinned sentence.
