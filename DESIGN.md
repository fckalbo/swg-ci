---
name: Amastan Admin UI
description: The self-hosted operator console, Ksar edition: one slate plane, white work panels, a dark petrol signal and gate-shaped verdicts.
colors:
  petrol: "#0E5A6E"
  petrol-deep: "#0A4757"
  petrol-wash: "#E3F0F3"
  slate-ground: "#F2F5F7"
  panel-white: "#FFFFFF"
  panel-sunk: "#F7F9FA"
  seam: "#DCE3E8"
  seam-strong: "#C3CDD5"
  rail-seam: "#E1E7EB"
  ink-night: "#0F1E2C"
  ink-slate: "#4A5A69"
  ink-faint: "#5E6E7C"
  verdict-allow: "#1B7340"
  verdict-allow-wash: "#E4F2E9"
  verdict-block: "#B3261E"
  verdict-block-wash: "#FBE6E4"
  verdict-safe: "#925A00"
  verdict-safe-wash: "#FCEFD8"
  night-ground: "#0E151C"
  night-panel: "#16202A"
  night-panel-sunk: "#121A23"
  night-seam: "#24313D"
  night-seam-strong: "#33424F"
  night-rail-seam: "#1F2A35"
  night-ink: "#E6EDF2"
  night-ink-slate: "#A3B1BD"
  night-ink-faint: "#8595A3"
  night-petrol-text: "#5FB3C9"
  night-petrol-fill: "#1B7A92"
  night-petrol-wash: "#13303A"
  night-allow: "#6CC796"
  night-block: "#F08A80"
  night-block-fill: "#B8372D"
  night-safe: "#F0B65A"
typography:
  headline:
    fontFamily: "Readex Pro, system-ui, sans-serif"
    fontSize: "1.625rem"
    fontWeight: 600
    letterSpacing: "-0.025em"
  title:
    fontFamily: "Readex Pro, system-ui, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 600
  body:
    fontFamily: "Readex Pro, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.45
  table:
    fontFamily: "Readex Pro, system-ui, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 400
  label:
    fontFamily: "Readex Pro, system-ui, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 600
  caption:
    fontFamily: "Readex Pro, system-ui, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 400
  host:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
rounded:
  chip: "4px"
  control: "6px"
  panel: "8px"
  dialog: "10px"
  pill: "10px"
  arch: "36px 36px 3px 3px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  page-y: "28px"
  page-x: "36px"
components:
  button-primary:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.panel-white}"
    rounded: "{rounded.control}"
    padding: "9px 14px"
  button-primary-hover:
    backgroundColor: "{colors.petrol-deep}"
  button-secondary:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.ink-night}"
    rounded: "{rounded.control}"
    padding: "9px 14px"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.ink-slate}"
    rounded: "{rounded.control}"
    padding: "9px 14px"
  button-danger:
    backgroundColor: "{colors.verdict-block}"
    textColor: "{colors.panel-white}"
    rounded: "{rounded.control}"
    padding: "9px 14px"
  button-danger-outline:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.verdict-block}"
    rounded: "{rounded.control}"
    padding: "9px 14px"
  input:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.ink-night}"
    rounded: "{rounded.control}"
    padding: "9px 12px"
  panel:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.ink-night}"
    rounded: "{rounded.panel}"
  chip-allow:
    backgroundColor: "{colors.verdict-allow-wash}"
    textColor: "{colors.verdict-allow}"
    rounded: "{rounded.chip}"
    padding: "3px 9px"
  chip-block:
    backgroundColor: "{colors.verdict-block-wash}"
    textColor: "{colors.verdict-block}"
    rounded: "{rounded.chip}"
    padding: "3px 9px"
  chip-safe:
    backgroundColor: "{colors.verdict-safe-wash}"
    textColor: "{colors.verdict-safe}"
    rounded: "{rounded.chip}"
    padding: "3px 9px"
  chip-forced:
    backgroundColor: "{colors.petrol-wash}"
    textColor: "{colors.petrol}"
    rounded: "{rounded.chip}"
    padding: "3px 9px"
  rail:
    backgroundColor: "{colors.slate-ground}"
    textColor: "{colors.ink-night}"
    width: "248px"
  rail-link-active:
    backgroundColor: "{colors.petrol-wash}"
    textColor: "{colors.petrol}"
    rounded: "0 6px 6px 0"
    padding: "7px 10px 7px 14px"
  top-bar:
    backgroundColor: "{colors.slate-ground}"
    textColor: "{colors.ink-night}"
    height: "60px"
  gate-arch:
    backgroundColor: "{colors.panel-sunk}"
    rounded: "{rounded.arch}"
    width: "72px"
    height: "52px"
---

# Design System: Amastan Admin UI

Scope: the operator console in `admin-ui/`. The marketing site in `website/` has its own stylesheet and is not described here.

Status: this is the target system, approved on 2026-11-07 and drawn in `design/protect-web-redesign.pen` (screens exported to `design/exports/`, rationale in `design/protect-web-redesign.md`). `admin-ui/` still ships the previous navy-and-cyan theme (`umbrella-*` classes, `#00bceb`). Migrate tokens first, then surfaces, starting with Protect web.

## Overview

**Creative North Star: "The Sovereign Console", Ksar edition**

Amastan means "protector". The console is a ksar seen from the inside: one calm slate plane carries the navigation, the top bar and the page, and the work happens on white panels set into it. A single dark petrol signal marks what is primary, selected or focused. Verdicts keep their own three colours, so an IT admin who is not a security specialist reads "allowed, blocked, opened safely" before reading any words. Depth is available for the SOC analyst one click away, never on the first screen.

Density is medium: 36px controls, 14px body, 13px tables, 28/36px page padding. Corners are softly squared (6px controls, 8px panels). Depth is flat: tone and a 1px seam separate surfaces, and shadows appear only on things that float above the page (drawers, dialogs, toasts). One family, Readex Pro, carries Latin and Arabic; JetBrains Mono is used only for hostnames and patterns.

The signature is the **gate passage**: every verdict is drawn as four arches (Your lists → Categories → AI check → Verdict), and the arch that decided is filled in its verdict colour. It appears wherever the admin has to understand or predict a decision.

Rejected on purpose: the dark navy rail and bright cyan of the old theme, which echoed Cisco Umbrella; a sidebar that contrasts with the page; section headings and chevrons in the navigation; eyebrow labels above page titles.

**Key Characteristics:**
- One slate plane for rail, top bar and page; white panels are the only raised surfaces.
- One accent, dark petrol, for primary action, selection and focus.
- Green, red and amber mean verdicts and health, nothing else.
- Gate-shaped arches explain every verdict.
- Light and dark from the same tokens; Arabic right-to-left is first-class.

## Colors

A cool slate field, navy ink, one dark petrol signal and three verdict hues. Every value exists in light and dark; the frontmatter lists light first and `night-*` for dark.

### Primary
- **Petrol** (#0E5A6E): primary buttons, active navigation text and edge, selected options, focus rings, "forced verdict" chips, links. In dark: text and rings use Night Petrol Text (#5FB3C9), filled buttons use Night Petrol Fill (#1B7A92) so white labels stay readable.
- **Petrol Deep** (#0A4757): hover and pressed state of primary buttons.
- **Petrol Wash** (#E3F0F3, dark #13303A): background of the active navigation item, the selected row or option, and the waiting-requests band.

### Neutral
- **Slate Ground** (#F2F5F7, dark #0E151C): the single plane behind everything: page, rail and top bar.
- **Panel White** (#FFFFFF, dark #16202A): content panels, tables, drawers, dialogs, inputs and the search field.
- **Panel Sunk** (#F7F9FA, dark #121A23): table headers, panel footers, quoted messages, input wells, idle gate arches.
- **Seam** (#DCE3E8, dark #24313D): 1px panel borders and row dividers. **Seam Strong** (#C3CDD5, dark #33424F): input and outline-button strokes, gate connectors. **Rail Seam** (#E1E7EB, dark #1F2A35): the faint line between rail, top bar and page.
- **Ink Night** (#0F1E2C, dark #E6EDF2): primary text.
- **Ink Slate** (#4A5A69, dark #A3B1BD): secondary text, descriptions, table metadata, idle icons.
- **Ink Faint** (#5E6E7C, dark #8595A3): placeholders and hints only; still ≥4.5:1 on Panel Sunk.

### Semantic
- **Allow** (#1B7340 on wash #E4F2E9; dark #6CC796 on #12301F): allow verdicts, success, healthy status dots.
- **Block** (#B3261E on wash #FBE6E4; dark #F08A80 on #3A1A16, fill #B8372D): block verdicts and destructive actions.
- **Safe / warning** (#925A00 on wash #FCEFD8; dark #F0B65A on #3A2A10): "open safely" (remote browser), conflicts, fail-open and other cautions.

### Named Rules
**The One Signal Rule.** Petrol means "primary, selected or focused". It never fills a large area and never decorates.

**The Verdict Is Sacred Rule.** Green, red and amber belong to verdicts and health. Petrol is never used for a verdict, and verdict colours are never used for decoration.

**The One Plane Rule.** Rail, top bar and page share Slate Ground; only a 1px Rail Seam divides them. Contrast between the navigation and the page is a defect, not a feature.

## Typography

**Body Font:** Readex Pro (with system-ui, sans-serif), covering Latin and Arabic.
**Label/Mono Font:** JetBrains Mono, for hostnames, wildcard patterns and raw values only.

**Character:** One open, slightly rounded grotesque that reads the same in Arabic and Latin; hierarchy comes from weight and size steps of about 1.15, never from display faces.

### Hierarchy
- **Headline** (600, 1.625rem / 26px, -0.025em): page titles. Nothing sits above them.
- **Title** (600, 1.125rem / 18px): drawer, dialog and detail-pane titles.
- **Body** (400, 0.875rem / 14px, 1.45): descriptions, form text, navigation. Page subtitles stop at about 680px wide.
- **Table** (400, 0.8125rem / 13px): table cells and dense metadata.
- **Label** (600, 0.8125rem / 13px, Ink Slate): small group headings inside panels ("How this site was checked", "If you approve").
- **Caption** (400, 0.75rem / 12px): hints, footnotes, column headers (500), chip labels (500).
- **Host** (JetBrains Mono, 13–15px): every hostname and pattern, so `micros0ft` and `microsoft` look different.

### Named Rules
**The Hostname Is Mono Rule.** Domains, URLs and patterns are always set in mono; nothing else is.

**The Numbers Align Rule.** Counts, scores and times use tabular figures.

## Layout

A 248px rail on the inline-start edge, a 60px top bar, then the page with 28px top and 36px side padding. Sections stack at 20–24px. The top bar holds the breadcrumb, the global search ("/" shortcut), the gateway sync status, the notifications bell and the signed-in person with their role.

Page pattern: headline and subtitle on the left, at most two actions on the right (secondary, then primary). Lists are one table with filter chips and a filter field in a toolbar, a sortable header and a pager that states "Showing 1–9 of 1,284". Review queues use a master–detail split (420px list, detail fills the rest) with the decision bar pinned to the bottom of the detail.

Navigation: seven top-level entries (Overview, Protect web, People & devices, App access, Investigate, Reports, System). Only the open section expands; its pages hang off a 1px guide line, without icons.

RTL: the whole shell mirrors. The rail moves to the right, the guide line and active edge flip, directional icons flip, and the gate passage reads right to left. Hostnames stay left-to-right inside their cells.

## Elevation & Depth

Flat. Surfaces are told apart by tone (slate ground versus white panel) and a 1px seam. Shadows appear only on elements that float above the page, and they always have an offset and a soft blur.

### Shadow Vocabulary
- **Drawer** (`box-shadow: -8px 0 32px rgba(15,30,44,0.20)`): the add-a-rule side panel.
- **Dialog** (`box-shadow: 0 12px 40px rgba(15,30,44,0.25)`): confirmation dialogs, over a `rgba(15,30,44,0.35)` scrim.
- **Toast** (`box-shadow: 0 8px 24px rgba(15,30,44,0.25)`): undo toasts on Ink Night.
- **Segment** (`box-shadow: 0 1px 3px rgba(15,30,44,0.12)`): the selected item of a segmented control.

### Named Rules
**The Flat-By-Default Rule.** Panels, tables and the rail never cast shadows. If something needs to stand out, change its tone or its position, not its elevation.

## Shapes

Softly squared: 4px for chips, 6px for buttons, inputs, navigation items and filter chips, 8px for panels and tables, 10px for dialogs. Badges are pills. The one curved form is the **arch** (36px top corners, 3px bottom), used for gate passage steps and for the icon of empty, error and locked states. Active navigation items are square on the guide-line side and rounded on the other (0 6px 6px 0).

## Components

### Buttons
Calm and legible; one primary per decision area.
- **Shape:** 6px corners, about 36px tall (9px × 14px padding), 14px medium label, 16px icon before the label.
- **Primary:** Petrol fill, white label; hover Petrol Deep.
- **Secondary:** white with a Seam Strong stroke and Ink Night label.
- **Ghost:** no fill or stroke, Ink Slate label; for Cancel, Re-check and low-priority links.
- **Danger:** solid Block red, white label, only inside a confirmation dialog. In lists and decision bars use **Danger outline** (white, red stroke and label).
- **Focus:** 2px Petrol ring.

### Chips
- **Rule and verdict chips:** 4px corners, wash background, a 7px dot and a 12px medium label in the matching colour: Always allow (green), Always block (red), Open safely (amber), Forced (petrol), Skip inspection (neutral).
- **Filter chips:** 6px corners; selected is solid Ink Night with white text, idle is white with a Seam Strong stroke. Each shows its count.

### Cards / Containers
- **Corner Style:** 8px.
- **Background:** Panel White.
- **Shadow Strategy:** none (see Elevation).
- **Border:** 1px Seam.
- **Internal Padding:** 16–24px; headers and footers sit on Panel Sunk with a seam between.
- No card inside a card. Group content with seams and spacing instead.

### Inputs / Fields
- **Style:** white, 1px Seam Strong, 6px corners, 9px × 12px padding, a 16px leading icon in Ink Faint; label above (13px medium), help text below (12px Ink Slate).
- **Focus:** 2px Petrol stroke.
- **Error / Disabled:** Block red stroke with the message under the field; disabled at reduced opacity on Panel Sunk.
- **Radio cards:** full-width options with a title and one-line explanation; selected uses Petrol Wash fill and a 2px Petrol stroke.

### Navigation
- **Rail:** Slate Ground, 1px Rail Seam on the inline-end edge, 14px items with 17px icons in Ink Slate, appliance status pinned at the bottom.
- **Open section:** parent item with a down chevron; child pages without icons hang off a 1px guide line.
- **Active:** Petrol Wash fill, 3px Petrol edge on the guide line, Petrol 600 label.
- **Counts:** a Petrol pill with a white number (for example, waiting access requests).

### Gate Passage (signature)
Four steps joined by 2px Seam Strong lines: Your lists → Categories → AI check → Verdict. Each step is an arch (72×52px) with an icon, a 13px semibold name and a 12px note.
- **Passed:** Panel Sunk arch with a check.
- **Decided:** wash fill and 2px stroke in the verdict colour, with a cross or check.
- **Verdict:** solid verdict-colour arch with a white shield icon.
- **Not reached / skipped:** whole step at 45% opacity with a dash.
- **AI did not answer:** amber arch with a clock icon; the verdict shows fail-open.

### States
Every list and panel ships loading (skeleton rows, never a spinner), empty (arch icon, one sentence, one next action), error (what failed, what keeps working, Try again) and view-only (a petrol-wash note naming the role needed).

## Do's and Don'ts

### Do:
- **Do** keep rail, top bar and page on Slate Ground, separated only by a 1px Rail Seam.
- **Do** show the gate passage wherever an admin approves, tests or predicts a verdict.
- **Do** set every hostname and pattern in JetBrains Mono.
- **Do** say what keeps working when something fails or is not licensed.
- **Do** use logical inline-start/end so the shell mirrors for Arabic.

### Don't:
- **Don't** bring back the dark rail, the cyan `#00bceb` or `umbrella-*` names.
- **Don't** use green, red or amber for anything but verdicts and health, or petrol for a verdict.
- **Don't** put an eyebrow or kicker above a page title, or section headings in the rail.
- **Don't** put shadows on panels, tables or the rail.
- **Don't** show engine internals (Redis, Wasm, Mongo, HTTP codes) to the admin; name the effect instead.
- **Don't** hard-code hex values in components; use the tokens so dark mode and RTL work.
