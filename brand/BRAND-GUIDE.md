# 00system Brand Guide

- **Product:** `00system` (spoken **Double Zero System**)
- **Domain:** `00system.com`
- **Tagline:** *Start a fresh AI session without starting over.*

---

## 1. The Mark: Interlock · Tall 00 in Folio

The primary `00system` mark fuses two ideas into a single geometric glyph:

- **Folio Monolith:** A 52×52 square tile with a 45° top-right chamfer and a detached corner tab—referencing plain Markdown files, reviewed archival records, and the local vault.
- **Interlocked Tall `00`:** Two tall numeral zeros (`21 × 28`, `rx = 10.5`) woven over/under at exact symmetric crossings—representing continuity across fresh sessions, Memory linked to Zero, and human review linked to assistant execution.

### Paired Open Mark
When an open glyph fits better than a solid tile (minimal inline headers, sparse text rows, or light monochrome stamps), use the paired **Open Interlock** mark (`00system-open-dark.svg` / `00system-open-light.svg`).

---

## 2. Construction Geometry (`viewBox="0 0 64 64"`)

| Element | Specification |
| --- | --- |
| Monolith silhouette | `52 × 52` centered (`x: 6..58`, `y: 6..58`), `4px` outer corner radius, `16px` top-right 45° chamfer |
| Detached corner tab | `M 47.5,6 H 54.5 Q 58,6 58,9.5 V 16.5 Z` (`3.89u` uniform diagonal channel) |
| Left `0` (carved) | `x="15" y="18" width="21" height="28" rx="10.5"`, `stroke-width="4.2"` |
| Right `0` (accent) | `x="28" y="18" width="21" height="28" rx="10.5"`, `stroke-width="4.2"` |
| Top crossing (Left over Right) | `(32, 20.25)` — `r="4.7"` knockout on Right `0` |
| Bottom crossing (Right over Left) | `(32, 43.75)` — `r="4.5"` solid bridge on Left `0` |
| Open Interlock variant | `27 × 36` (`rx="13.5"`, `stroke-width="5.4"`), crossings at `(32, 17.01)` & `(32, 46.99)` |

---

## 3. Color System

| Token | Name | Hex | RGB | Role |
| --- | --- | --- | --- | --- |
| `--z0-obsidian` | Obsidian | `#0C0D0F` | `12, 13, 15` | Dark app canvas, terminal surfaces, dark app icon |
| `--z0-ink` | Archival Ink | `#111214` | `17, 18, 20` | Primary mark & typography on light surfaces |
| `--z0-paper` | Warm Paper | `#F6F5F0` | `246, 245, 240` | Light editorial canvas, docs, light app icon |
| `--z0-chalk` | Chalk | `#F4F4F2` | `244, 244, 242` | Primary mark & typography on dark surfaces |
| `--z0-vermilion-dark` | Signal Vermilion | `#E5482E` | `229, 72, 46` | Right `0`, corner tab, CLI prompt accent on dark |
| `--z0-vermilion-light` | Print Vermilion | `#D9381E` | `217, 56, 30` | Right `0`, corner tab, accent on light surfaces |
| `--z0-slate-dark` | Muted Slate (Dark) | `#A1A1AA` | `161, 161, 170` | Secondary labels & metadata on dark |
| `--z0-slate-light` | Muted Slate (Light) | `#52525B` | `82, 82, 91` | Secondary labels & metadata on light |

---

## 4. Wordmark, Typography & Naming

- **Wordmark:** Always lowercase **`00system`** in product copy, CLI examples, and lockups. Set `00` at **Bold (700)** and `system` at **Regular (400)** with `-0.035em` tracking and tabular lining figures.
- **Spoken name:** Say **Double Zero System** aloud.
- **Primary Sans:** `Inter` (fallback `-apple-system, BlinkMacSystemFont, "Helvetica Neue", sans-serif`).
- **Technical Mono:** `JetBrains Mono` (fallback `ui-monospace, SFMono-Regular, Menlo, monospace`).
- **User-facing pillars:** **00system Memory**, **00system Zero**, **00system Lab**, and **Decision Rooms (Althing)**.

---

## 5. Clearspace & Usage Rules

- Maintain at least **25% of mark height** clearspace on all four sides.
- Keep the tall `00` proportion (`21 × 28`)—never squish into pure circles (drifts toward generic rings/Venn diagrams) and never fuse into a continuous infinity loop.
- Never place `00system-mark-dark.svg` on light backgrounds or `00system-mark-light.svg` on dark backgrounds.
- For pure 1-color printing, engraving, or monochrome stamps, use `00system-mark-mono-dark.svg` or `00system-mark-mono-light.svg` (both zeros carved with preserved over/under bridges).
- For browser favicons, ship `00system-favicon.svg` (adapts automatically to light/dark OS chrome) alongside `favicon.ico` and `apple-touch-icon.png`.

---

## 6. Asset Inventory

- `BRAND-GUIDE.md` — this identity specification
- `tokens.css`, `tokens.json` — CSS custom properties and JSON design tokens
- `brand-sheet.html`, `brand-sheet.png` — self-contained editorial brand presentation sheet (`1600px`)
- `svg/` — 14 standalone vector files (dark/light/1-color marks, open marks, horizontal & stacked lockups, macOS app icons, adaptive favicon, 1200×630 OG card)
- `png/` — high-resolution transparent PNGs (`1024px` marks/icons, `1360×400` horizontal lockups), `favicon-16.png`, `favicon-32.png`, `favicon-dark-32.png`, `apple-touch-icon.png` (`180×180`), multi-size `favicon.ico`, and `00system-og-card.png` (`1200×630`)
