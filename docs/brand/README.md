# Flytrap brand

Flytrap shares its design system with VulnVerdict: same palette, same type, same mark construction.

## Files

| File | Use |
|---|---|
| `logo.svg` | The mark on dark backgrounds (light line work, amber fly) |
| `logo-on-light.svg` | The mark on light backgrounds (charcoal line work) |
| `favicon.svg` | Favicon and avatar: the mark on a charcoal tile, thickened for 16 px |
| `banner.png` | README header, 2560x960 |
| `social.png` | GitHub social preview (repository **Settings > Social preview**), 2560x1280 |
| `email-alert.png` | What an alert email looks like (sample data) |
| `source/*.html` | Sources for the PNGs. Re-render with any Chromium browser in headless mode at device scale 2 |
| `source/email_preview.py` | Writes sample alert emails to HTML with the real renderer, for checking the email design |

## Alert emails

The template is email-safe: tables and inline styles only, with no web fonts, SVG or remote
images. Outlook blocks remote images, and loading them would also report when an email is opened.
- **Header:** a charcoal bar with the wordmark set in text, amber A included.
- **Severity pills:** red for exploit attempts and blocked egress, amber for scans, probes and
  logins, slate for information.
- **Headline:** one plain sentence saying who did what to which decoy.
- **Body:** sections with amber headings.

## The mark

A Venus flytrap open on the same stand as the VulnVerdict scales:
- one lobe is filled and the other outlined, echoing VulnVerdict's half-filled shield;
- trigger hairs line the open rims;
- the amber fly is the single accent, as the amber weights are on VulnVerdict.

Keep clear space of at least the fly's width around the mark. Don't recolour the line work.

## Wordmark

`FLYTRAP` in Space Grotesk 700, all caps, with the **A** in amber: FLYTR**A**P. It sits beside
VULN**VERDICT**, whose VULN is amber. In running text, write the name as plain "Flytrap".

## Palette

| Token | Hex | Use |
|---|---|---|
| Charcoal | `#1E222A` | Backgrounds, ink on light |
| Charcoal 2 | `#2A2F39` | Panels on charcoal |
| Amber | `#FF9F0A` | Accent: the fly, the A, second headline lines, buttons |
| Green | `#28C840` | Good news only (counts, "all clear") |
| Light | `#F5F7FA` | Line work and text on charcoal |
| Muted | `#9AA3B2` | Secondary text on charcoal |

## Type

- Headings and wordmark: **Space Grotesk** 700.
- Body: **Inter** 400/600.

Both are free on Google Fonts (SIL Open Font License).

## Voice

Plain words for the one-person IT team. Use short declarative headlines, with the second line in
amber: *Quiet until touched. Then it tells you.*
