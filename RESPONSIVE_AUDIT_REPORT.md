# AuthGuard Responsive Design Audit — Final Results

**Audit date:** 2026-12-19  
**Overall result: Fully Responsive across the tested page and viewport matrix**

The two confirmed layout defects have been corrected. The Security Reports table now scrolls within its own labeled, keyboard-focusable region, and Login/Registration use one column below 900px. All application routes were checked at the seven requested viewport sizes in a real browser. No document-level horizontal overflow was found after the changes. The desktop auth layout remains two-column at 1024px and wider.

## Changes made

- `templates/reports.html`: wrapped the complete six-column Security Reports table in a labeled, keyboard-focusable region.
- `static/style.css`: contained horizontal overflow in that region and retained a 700px table minimum so every column stays available; added the auth single-column breakpoint at 900px.
- `RESPONSIVE_AUDIT_REPORT.md`: updated with the final audit results.

No backend, authentication, database schema, `.env`, or JavaScript changes were made.

## Viewport results

Every listed viewport was set explicitly in the browser. The nine authenticated application pages were opened at each size in light mode; the Login and Registration pages were also opened at each size. The dark theme was checked on every authenticated page at mobile width and on both corrected areas at tablet/mobile widths.

| Viewport | Category | Result |
| --- | --- | --- |
| 1920 × 1080 | Large desktop | All pages fit. Auth remains two-column. No document-level horizontal overflow. |
| 1366 × 768 | Standard laptop | All pages fit. Auth remains two-column. No document-level horizontal overflow. |
| 1024 × 768 | Small laptop | All pages fit. Auth remains two-column with 261px fields. Reports table fits its container. |
| 768 × 1024 | Tablet | All pages fit. Reports table scrolls inside its wrapper; auth is one-column with 416px fields and buttons. |
| 430 × 932 | Mobile | All pages fit. Reports scroll is contained; auth fields/buttons are 337px wide. |
| 390 × 844 | Mobile | All pages fit. Auth fields/buttons are 297px wide. |
| 360 × 800 | Narrow mobile | All pages fit. Auth fields/buttons are 267px wide. |

The measured root document width did not exceed the viewport for any route or listed size. At mobile sizes, the app content width is 15px less than the viewport due to the existing page gutters; this does not create overflow.

## Page results

“Desktop” covers 1920×1080, 1366×768, and 1024×768. “Tablet” is 768×1024. “Mobile” covers 430×932, 390×844, and 360×800. Every page below was opened at all seven exact viewport sizes; the two corrected pages were additionally checked in both themes.

| Page | Desktop | Tablet | Mobile | Issues |
| ---- | ------- | ------ | ------ | ------ |
| Dashboard | Pass | Pass | Pass | No document overflow. Cards and charts fit; mobile navigation/tabs use internal horizontal scrolling. |
| Password Strength Checker | Pass | Pass | Pass | No document overflow; form and results fit. |
| Attack Simulation Lab | Pass | Pass | Pass | No document overflow; its event table retains its own scroll wrapper. |
| Phishing Awareness | Pass | Pass | Pass | No document overflow; scenario content fits. |
| URL Safety Checker | Pass | Pass | Pass | No document overflow; inputs/results fit. |
| Email Analyzer | Pass | Pass | Pass | No document overflow; fields stack on mobile. |
| Security Reports | Pass | Pass | Pass | All six columns and Explain actions remain in a contained horizontal-scroll region. |
| AI Security Assistant | Pass | Pass | Pass | No document overflow; mobile controls stack. |
| Account Settings | Pass | Pass | Pass | No document overflow; settings form stacks on mobile. |
| Login | Pass | Pass | Pass | One column at 768px and below; fields and button fit. |
| Registration | Pass | Pass | Pass | One column at 768px and below; all three fields and button fit. |

## Corrected area verification

### Security Reports

The table wrapper is a `role="region"` named “Security reports table” and can receive keyboard focus. Browser checks found all six headers, all rendered report rows, and every Explain link in the table DOM. At 430×932, the table is 700px wide inside a 342px region, while the page document remains 415px wide, below the viewport. Tabbing from the region focuses an Explain link and scrolls the inner region to that action; the page itself does not scroll horizontally. Tablet and mobile were checked in dark and light themes.

### Login and Registration

At 768×1024, both forms now use one 460px content column inside the existing application shell; input and button width measured 416px. At 1024×768 and larger, the original two-column layout remains. At 430, 390, and 360px, form fields and buttons measured 337, 297, and 267px respectively, with no page overflow. Both routes were checked at every requested size in light mode; dark mode was checked at 768px for both and at 430px for Login.

## Theme and regression checks

- Light theme: all nine authenticated routes were checked at all seven sizes; Login and Registration were checked at all seven sizes.
- Dark theme: all nine authenticated routes were checked at 430×932; Reports was additionally checked at 430×932 and 768×1024; Login and Registration were checked at 768×1024 and Login at 430×932.
- No document-level horizontal overflow was detected in those checks.
- Other application pages were not modified.

## Tests and syntax check

- Focused existing auth tests: `python -m unittest tests.test_authguard -v` — **23 tests passed**.
- Full existing suite: `python -m unittest discover -s tests -v` — **93 tests passed**.
- JavaScript syntax: `node --check static/app.js` — **passed**.

The repository environment does not have `pytest` installed, so the existing `unittest` suite was run directly. No tests were added or changed because the fixes are CSS/template-only.

## Screenshots

All screenshots below are actual browser captures from the running AuthGuard application. The “before” Reports screenshot is the genuine capture from the original responsive audit. Login and Registration “before” captures were taken from the same application source served with a temporary copy of the original stylesheet, before the 900px auth breakpoint was added.

- Reports before, mobile: [security-reports-mobile-430x932-before.jpg](docs/responsive_audit/security-reports-mobile-430x932-before.jpg)
- Reports after, tablet light: [security-reports-tablet-768x1024-after.jpg](docs/responsive_audit/security-reports-tablet-768x1024-after.jpg)
- Reports after, tablet dark: [security-reports-tablet-dark-768x1024-after.jpg](docs/responsive_audit/security-reports-tablet-dark-768x1024-after.jpg)
- Reports after, mobile dark: [security-reports-mobile-430x932-after.jpg](docs/responsive_audit/security-reports-mobile-430x932-after.jpg)
- Reports after, mobile dark with Explain actions visible: [security-reports-mobile-430x932-after-scrolled.jpg](docs/responsive_audit/security-reports-mobile-430x932-after-scrolled.jpg)
- Reports after, mobile light: [security-reports-mobile-light-430x932-after.jpg](docs/responsive_audit/security-reports-mobile-light-430x932-after.jpg)
- Login before, tablet: [login-tablet-768x1024-before.jpg](docs/responsive_audit/login-tablet-768x1024-before.jpg)
- Registration before, tablet: [register-tablet-768x1024-before.jpg](docs/responsive_audit/register-tablet-768x1024-before.jpg)
- Login after, tablet light: [login-tablet-768x1024-after.jpg](docs/responsive_audit/login-tablet-768x1024-after.jpg)
- Login after, tablet dark: [login-tablet-dark-768x1024-after.jpg](docs/responsive_audit/login-tablet-dark-768x1024-after.jpg)
- Registration after, tablet light: [register-tablet-768x1024-after.jpg](docs/responsive_audit/register-tablet-768x1024-after.jpg)
- Registration after, tablet dark: [registration-tablet-dark-768x1024-after.jpg](docs/responsive_audit/registration-tablet-dark-768x1024-after.jpg)
- Login and Registration after, mobile: [login-mobile-430x932-after.jpg](docs/responsive_audit/login-mobile-430x932-after.jpg), [register-mobile-430x932-after.jpg](docs/responsive_audit/register-mobile-430x932-after.jpg)

The original responsive audit screenshots remain in `docs/responsive_audit/` as additional baseline evidence.

## Limitations and integrity

The audit covered rendered page layouts and the stated viewport/theme matrix. Native select popovers and the destructive account confirmation dialog were not opened as part of this targeted fix verification. The Reports table intentionally requires horizontal scrolling within its own region on tablet/mobile so all original columns and actions remain available.

The app was served from an isolated temporary SQLite database at `%TEMP%\authguard-responsive-fix\audit.sqlite` using a synthetic test account. The original `authguard.db` was not selected for the application session. `.env` was not modified; its SHA-256 remains `58C142762B4D2D8D787151DCF293F024577B00036ED4EFB04AD22B86CF7ACC20`.
