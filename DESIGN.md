# DESIGN.md — 쑥갓 농장 (Ssukgat Farm) Design System

Single Source of Truth (SSOT) for the **쑥갓 농장 (Ssukgat Farm)** Real-World DFIR & AI Security Workbench.
Generated and verified with the **Design Studio** pipeline (`ui-ux-pro-max`, `design-contrast.mjs`, `design-tokens.mjs`, `design-image.mjs`, `design-render-card.mjs`, `design-qa.mjs`, `modern-web-guidance`).

---

## 1. Brand Identity & Visual Concept

- **Brand Name**: **쑥갓 농장** (`Ssukgat Farm`)
- **Surface Mode**: `Operate` (real-world DFIR triage, SIEM search, detection rule grading, VM lab management, and AI engineering evaluation)
- **Visual Theme**: **Sunlit Edible Ssukgat Farm (먹는 쑥갓 · 자연 친화적 라이트 그린 침해사고 분석 농장)**
  - **Botanical Truth**: The emblem and motifs depict **edible Korean ssukgat (먹는 쑥갓 잎사귀)** — vibrant deeply-lobed serrated green leaves and crisp stems. **No yellow flowers, no daisies, no blossoms.**
  - **Daylight First (No Heavy Dark Surfaces)**: Pure sunlit meadow-white canvas (`#FAFDF8`) and crisp white cards (`#FFFFFF`). Zero dark-mode canvas, zero heavy `#212C42` dark-navy accordion headers, and zero copied third-party brand indigo (`#5B72F2`).
  - **Terminology Discipline**: All operational navigation, labels, grading criteria, and evidence workflows keep exact **DFIR professional terminology** (`사건 탐색`, `티켓 · 증거물`, `체크포인트`, `탐지 룰`, `IR 보고서`, `Splunk SIEM`, `랩 인프라`, `AI Lab`). The farm concept lives cleanly in the **brand mark**, **natural green palette**, **ssukgat growth-stage difficulty/progress icons** (`새싹 Lv.1` → `쑥갓 잎 Lv.2` → `쑥갓 단 Lv.3`), and the **sunlit ssukgat farm dashboard banner**.

---

## 2. Verified Color System (WCAG 2.1 AA/AAA & APCA Audited)

Canonical W3C DTCG source: [`portal/frontend/tokens.json`](./portal/frontend/tokens.json) → compiled via `design-tokens.mjs` into `portal/frontend/src/styles/tokens/`.

| Role | Token | Hex | Contrast Proof |
| :--- | :--- | :--- | :--- |
| Page Canvas | `--color-semantic-bg-page` (`--bg-page`) | `#FAFDF8` | Daylight sunlit meadow base |
| Card / Navbar Surface | `--color-semantic-bg-surface` (`--bg-surface`) | `#FFFFFF` | Pure crisp content container |
| Subtle Surface / Field Sidebar | `--color-semantic-bg-subtle` (`--bg-subtle`) | `#F3F8F0` | Soft botanical wash |
| Muted Pill / Info Box | `--color-semantic-bg-muted` (`--bg-muted`) | `#EAF3E5` | Inactive pills & right info card |
| Tag Surface / Text | `--bg-tag` / `--text-tag` | `#E7F1E2` / `#1F5432` | **7.62:1** (AAA, APCA 79.9) |
| Primary Brand (Ssukgat Leaf) | `--brand` | `#2E6F40` | **6.06:1** on white (AA, APCA -85.2) |
| Primary Hover (Deep Stem) | `--brand-hover` | `#235A33` | **8.13:1** on white (AAA, APCA -92.6) |
| Brand Soft Tint / Border | `--brand-soft` / `--brand-border` | `#E9F5E8` / `#9EC9A6` | Selected chips, active filters |
| Primary Text | `--text-primary` | `#182B1E` | **14.59:1** on `#FAFDF8` / **14.97:1** on `#FFFFFF` (AAA) |
| Secondary Text | `--text-secondary` | `#3A5442` | **8.31:1** on `#FFFFFF` (AAA) |
| Muted Text | `--text-muted` | `#4E6B57` | **5.89:1** on `#FFFFFF` / **5.47:1** on `#F3F8F0` (AA) |
| Task Accordion Header (Light) | `--task-header-bg` / `--text-primary` | `#EDF6EA` / `#182B1E` | **13.52:1** (AAA, APCA 94.8) |
| Task Accordion Label | `--brand-hover` on `#EDF6EA` | `#205730` | **7.69:1** (AAA, APCA 82.1) |
| Warm Clay Warning (`MOCKUP`) | `--warn-text` on `--warn-bg` | `#9A4A12` / `#FEF6E7` | **5.81:1** (AA, APCA 75.6) |
| Incident Alert / FAIL | `--bad-text` on `--bad-bg` | `#B42318` / `#FEF2F2` | **6.01:1** (AA, APCA 74.7) |
| Hairline Border | `--border` | `#DCE8D7` | Organic sage divider |
| Input Border | `--border-input` | `#9FB99A` | Crisp form boundary |

---

## 3. Typography & Rhythm

- **Primary UI Font**: `Pretendard Variable`, `Pretendard`, `Malgun Gothic`, system sans-serif.
- **Technical / Log / SPL / Hash Font**: `JetBrains Mono`, `Cascadia Code`, `Consolas`, monospace with `font-variant-numeric: tabular-nums`.
- **Scale**:
  - Page Display Title: `24px`, weight `700`, tracking `-0.025em`, line-height `1.3`.
  - Section Heading: `16px–18px`, weight `700`, color `--text-primary`.
  - Body Copy: `14px–15px`, line-height `1.65`, max readable measure `65–75ch`.
  - Technical Table / SPL / Logs: `12.5px–13.5px` monospace, zero wrapping on counts/timestamps.
- **Spacing Rhythm**: 4px / 8px grid (`4, 8, 12, 16, 20, 24, 32px`), more space above headings than below.

---

## 4. Brand Assets (`portal/frontend/public/`)

- **Vector Logo Mark**: `public/brand/ssukgat-logo.svg` (SVGO-optimized edible Korean ssukgat serrated leaf sprig — zero flowers).
- **Favicon Suite**: `public/favicons/` (`favicon.ico`, `favicon-16x16.png`, `favicon-32x32.png`, `apple-touch-icon.png`).
- **Dashboard Farm Illustration**: `public/brand/ssukgat-farm-banner.webp` (sunlit glasshouse & raised edible ssukgat farm beds, optimized WebP).
- **Social / OG Card**: `public/brand/og-card.png` (`1200×630` rendered via Satori + Resvg).

---

## 5. Component & Accessibility Rules

1. **No Dark Heavy Blocks**: Navigation, cards, sub-tabs, and task accordions stay daylight-light. Active sub-tab pills use `#2E6F40` white-on-leaf-green; task accordion headers use `#EDF6EA` (incomplete) / `#DFF2DF` (complete) with full `1px` borders — **no one-sided vertical bar decoration** and **no dark navy header**.
2. **State Beyond Color (WCAG 1.4.1)**: Every status (`PASS`, `FAIL`, `진행 중`, `완료`, `연결됨`, `Offline`) pairs color with an explicit icon and text label.
3. **Browser UI Theming**: `color-scheme: light`, `accent-color: var(--brand)`, custom green `::selection`, `caret-color: var(--brand)`, visible green `:focus-visible` outline, and `@media (forced-colors: active)` + `@media (prefers-reduced-motion: reduce)` support.
4. **Growth-Stage Difficulty Icon (`GrowthBadge`)**:
   - `beginner` (`초급`): Young 2-leaf sprout (`Lv.1`)
   - `intermediate` (`중급`): Serrated single edible ssukgat leaf (`Lv.2`)
   - `advanced` (`고급`): Harvested ssukgat leaf bundle (`Lv.3`)
5. **No Emoji as Structural UI Icons**: All icons are crisp SVG (`lucide-react` or custom botanical SVGs) with `aria-hidden="true"` when decorative beside visible text.
