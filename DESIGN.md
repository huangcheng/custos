# Custos console — visual system

Custos shares the sibling projects' visual language (Portunus `DESIGN.md`,
Janus): **deep-ink structural frame, cool-gray workspace, near-white
surfaces, one chartreuse accent, Geist type**. The palette is family
property, not a local choice — do not retheme it.

## Tokens

| Token | Value | Use |
|---|---|---|
| `--ink` | `#10151a` | sidebar frame, drawer identity, secret banner, code blocks |
| `--ink-raised` | `#171e25` | active nav row, token box on ink |
| `--workspace` | `#eef1f3` | page background |
| `--surface` | `#fbfcfc` | cards |
| `--surface-sunk` | `#f7f9fa` | table head, sunk panels |
| `--line` / `--line-soft` | `#d7dde1` / `#eceff1` | card border / row rule |
| `--text` / `--text-dim` | `#131a20` / `#5b6a75` | body / secondary |
| `--text-label` | `#3e4a54` | form labels |
| `--accent` | `#c8f751` chartreuse | primary action, current nav, focus of attention |
| `--accent-soft` | `#f2fcd9` | accent pill / success notice fill |
| `--secondary` | `#e6eaed` | segmented-control track |
| `--danger` | `#b3261e` | destructive only |

WCAG AA on every text pair, including the ink rail (sign-out and nav copy
use `--text-on-ink-dim`, 8:1). The accent is for primary actions and the
current page — never decoration.

## Type

Geist Variable for interface, Geist Mono Variable for ids, counts and
micro-labels. Page titles fluid `clamp(30px, 3vw, 42px)` at line-height
1.05 / 660; lede 14.5px; card titles 17px / 650; body 14; supporting
13/12. **Table headers are mono 10px uppercase with 0.08em tracking**
(sibling convention); the page kicker above every title is mono 9px
uppercase 0.13em behind a 22px rule. Tabular numerals for counts;
identifiers truncate with `title`.

## Controls (Janus's scale, adopted verbatim 2026-11-30)

Operator report: 「buttons and inputs are fat, tall, ugly」 → 「you can use
100% janus's styles, layouts」. The tokens: `--control` 36px, `--control-sm`
32px, `--control-xs` 28px, button radius 8, input radius 6.

- Buttons **36px** tall, 0 14px padding, radius 8, weight 500, 13.5px,
  inline-flex with 7px gap — the same height on the sign-in form (no
  taller "auth" tier).
- Primary is flat: the accent fill with an inset bottom hairline; hover
  deepens the fill and **never lifts or glows** (a button that moves under
  the pointer reads heavier than it is); **press scales to 0.98**; disabled
  0.5.
- Ghost is 32px / 12.5px with no border; destructive is an outline that
  tints on hover. Hover states apply on pointer devices only.
- Inputs 36px, radius 6, 0 12px padding; focus ring is a 3px halo (no
  outline jump). Checkbox 16px.
- Forms lay out in `.form-grid` columns (2–3, collapsing to one at 680px);
  every field reserves its hint line so inputs align. Actions right-align.
- The section switcher is the **Settings rail** (below): a segmented control
  was tried and retired with it — no second switcher idiom in the console.
- Nav items are 36px in a 10px radius; the pager's controls are 28px.
- Transitions 150–160ms on the standard ease; honours reduced motion.

## Brand mark

A generated icon (Seedream via the company gateway, 2026-11-30): two
chartreuse brackets cradling a dot on the ink tile — "the keeper holds the
key" — flattened to the two family colours and shipped as
`console/public/icon.png` (512), `favicon-64.png` and
`apple-touch-icon.png`. It sits 44px in a 14px radius with a hairline ring
beside the wordmark (Janus's brand slot) and is the favicon. The accent
tile with a mono letter is retired.

## Layout

- Work surface fills the window (operator directive); prose keeps 78ch.
- Every screen opens with the same header: kicker, title, lede, and the
  primary action level with the title's first line; the first card sits
  24px under the lede.
- Grid tracks are `minmax(0, 1fr)`; wide tables scroll **inside** the card.
- Cards radius 18, hairline border, one soft shadow; grouping inside a card
  or drawer is a sunk **panel** (radius 12), never a nested card.
- Table rhythm 10/18 head, 8/18 rows (Janus's cell padding), accent-tinted
  hover on pointer devices only. A flush inventory card is a column: only the rows region
  (`.table-scroll`) scrolls, the header row pins to it and the pager is the
  card's fixed foot — a long inventory never carries the header or the pager
  away. On a desktop list page (Items, Keys, Audit; >900px) the page fits the
  viewport, so the document does not scroll at all; elsewhere the card is
  bounded to 72vh with the same foot. Row actions are right-aligned. Lists are
  paginated on the client (the Janus idiom): the whole list is loaded once,
  then sliced 20/50/100/200 with numbered pages and a "N rows · page X / Y"
  caption — never a "Load more" cursor. At 680px and below, inventory rows
  become labelled cards (`data-label` on every cell) and only the current page
  button stays between the arrows.
- Sidebar 248px: the generated icon as the brand mark, line icons in the nav, the sign-out
  styled as a nav item. At 900px it becomes a top bar that sizes to its
  content; at 680px the nav takes its own full-width row.
- 4-based spacing (8/12/16/24/32).

## Components

- **Drawer** (540px): ink header with a mono kicker, an explicit Close
  control, sunk panels, and a sticky action bar — destructive on the left,
  primary at the right end. The page behind is scroll-locked; Tab stays inside.
- **Confirmation**: a centred 26rem modal, never a side panel; destructive
  confirmations focus Cancel.
- **One-time value**: the ink secret banner with an accent token box — it
  outranks every card on the page.
- **Empty state**: mark, title, one line of copy, and the action that
  resolves it. A loading inventory says so instead of showing an empty state.
- **Search** (Items): Janus's search control — the icon inside a 36px input,
  up to 420px, above the card. It filters the already-loaded inventory
  client-side over item names, field names and notes; a no-match state offers
  **Clear search**, and the pager's caption adds "filtered from N items".
  Search resets to page 1.
- **Settings** follows the sibling account page (Janus): a summary card (the
  brand mark, the operator role — never a hard-coded username — and a `dl` of
  the sign-in methods), then a section rail with icons left of its cards from
  1024px; the current section carries a tinted accent fill rather than a
  second primary button. Below 1024px the rail is one row of equal cells.
  **One rail section is one sub-page** (2026-12-01, asked twice): each section
  opens with its own `.section-head` — mono kicker, a 19px title, one line of
  scope — above only its own cards. Sign-in protection (the human-verification
  card) is its own section, never a card buried in Account.
- **Human verification card** (Settings › Sign-in protection) is read-only: On/Off
  mirrors `/api/auth/status`'s sitekey, "Rejected (24h)" counts the audit's
  `auth.failure` rows with `detail.reason === "turnstile"` (newest time in the
  cell), the widget's public sitekey is shown truncated, and a quiet
  `.card-foot` link goes to the widget's home. The secret is never in the
  console; Off-state copy names the three server env vars.
- **Audit detail** expands behind a keyboard-reachable row toggle into
  `key=value` rows.
- **Item history** (drawer) is a timeline, not a bare snapshot list: the item's
  write activity from the audit trail (newest first — creation counts, so an
  item that was only ever created still has a history) plus the superseded
  field values. Each previous value has a **Compare** diff against the live
  one (`−` old / `+` now, an exact line LCS; a removed field says so). Times
  are wall-clock `EventTime`, never raw ISO. Both reads stay session-only
  (rev 41). Reads (reveal/list) are not activity.
- **Stats** sit in a labelled grid (`dl.stats`), counts in tabular numerals.
- **Time cells** show the operator's wall clock (`HH:MM:SS` today,
  `MM-DD HH:MM:SS` otherwise, older rows dimmed) with the raw UTC in the
  tooltip — APIs and storage stay UTC. **Loading** is a skeleton (pulsing bars
  where the rows will be, the sentence for assistive tech only), never a line
  of grey text. **Audit details** expand into `key=value` rows, not a JSON
  blob. One thin scrollbar language everywhere.
- **Login**: the Turnstile widget spans the form like every control
  (`size: flexible`), stays visible (`appearance: always` — the operator asked
  to see the human-verification step), and matches the console (light,
  English) — never the stock 300×65 box in the browser's locale. A blocked
  script or a Cloudflare error becomes a visible Notice with a retry, never a
  silent form. The passkey alternative is a full-width outline button with
  the fingerprint glyph below an "or" divider (the Janus idiom); the
  recovery-code fallback stays a centred text action.

## Rules

1. Palette is family property; polish layout and controls, don't retheme.
2. The accent marks action and location. Nothing else.
3. Numbers tabular, identifiers mono, prose sans.
4. Destructive actions confirm, and the confirmation names the object.
5. Motion answers an action only.
6. Verify by measurement — computed styles and geometry — not by eye;
   `scripts/e2e_console.sh` asserts the metrics above on the rendered page.
