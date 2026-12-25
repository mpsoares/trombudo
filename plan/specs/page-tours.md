# Page tours (`UX-01`)

Status: built
Scope: `[frontend]` `[infra]` `[docs]`
Depends on: none
Locks: none
Contract impact: none

**Baseline (2026-12-25, `main` at `c239b07`):** every page explains itself only through card titles and short descriptions. New users have to read `docs/` to learn what a section means.

## 1. Objective

Someone who opens a page for the first time can have every section on it explained in place, without leaving the page and without changing anything.

## 2. Scope

* **Allowed:** `frontend/src/features/**` (texts, `data-tour` attributes), `frontend/src/components/layout/AppShell.tsx` (button), the frontend job in `.github/workflows/ci.yml` (unit tests).
* **Forbidden:** backend, API client, new npm packages.
* **Non-goals:** a tour across pages, starting by itself, translations, storing progress on the server.

## 3. Rules

1. Every page after sign-in has a tour. `PAGE_TOURS` in `features/tour/tours.ts` lists every `AppRoute` page, so a new page does not compile without a decision.
2. A step belongs to the element with the same `data-tour` value. It is shown only when that element is on screen. Roles, open tabs and missing data therefore need no rule of their own, and texts must be true for every role ("Auditors and Admins can ...").
3. A step answers three questions: what the section shows, how to read it, and what the reader can do there.
4. The first card says what the page is for. It needs no section, so it also works while data loads or when the role may not see the page.
5. If the section of the current step disappears, the next one takes over, or the one before it when nothing follows.
6. The tour changes nothing: it is a modal dialog, so the page behind it cannot be clicked.
7. It never starts by itself. A dot marks tours that this user has not opened in this browser (`localStorage`, `tromba-tours-taken:<user>`). Project tabs and Admin Console sections count separately. Tabs without an address of their own (Licenses, Reports) share the dot of their page.

## 7. UI

**Tour this page** is in the header of every page after sign-in. The page darkens except for the section, which scrolls into view with the card next to it. Buttons or arrow keys move, Esc or the cross closes, and focus returns to the button. Going to another page ends the tour.

## 9. Docs to Update

`docs/dashboard.md` (users), `AGENTS.md` (`npm test`), `plan/ARCHITECTURE.md` not needed.

## 10. Acceptance Criteria

1. `tours.test.ts`: every step has a marked element in the source, every marked element has a step, and no answer is empty.
2. `tour-engine.test.ts`: step selection, card placement, and damaged browser storage.
3. In the browser, every page and tab opens its tour, the card stays on screen, and focus returns to the button. Checked as Admin at 375 and 1440 pixels wide, and as Dev at 375.

## 11. Out of Scope / Follow-ups

None.

## 12. As Built

As described. On-screen notes that contradicted the shipped behaviour were corrected in the same change: package approvals do reach pipelines, and findings used only by test or dev-only components do not count by default.
