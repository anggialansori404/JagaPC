# JagaPC — Design Decisions

Locked 21 Dec 2026 by Sir. Concept stage; nothing built yet.

## Product
Second-layer Windows antivirus (Smadav model): USB + download protection,
Windows Defender stays the main antivirus. MVP is local-only: no VPS,
no cloud scan; ClamAV signature hashes ship in a signed local pack. Office console is standalone JagaPC — NOT
MonitorHub (that monitors institution digital services).

## Visual direction: Laut minimalist
Minimalism & Swiss style (ui-ux-pro-max): spacious, grid-based, essential
elements only, one primary action per screen, plain Indonesian labels.

- Layout: top bar exactly as Sir's reference screenshot
  (`mockups/topbar-reference.png`, confirmed 21 Dec 11:01 WIB): icon B +
  JagaPC on its own row; below it the nav row with line icons + labels
  Beranda (active pale-mint pill) · Scan · Karantina (red 3 badge) ·
  Kantor · Pengaturan (sliders); below that green dot + Terlindungi.
  One centered column, divided rows instead of card grids. No sidebar.
  NOT a single-row text nav, NOT icon-only Pengaturan.
- Colors: deep sea navy `#083344`, mint `#5EEAD4`, pale mint tint `#E3F2F0`,
  background `#F7FAFA`, ink `#0F222B`, muted `#55707A`, line `#E1EBE9`.
  Semantic only: green safe, amber warning, red danger.
- Type: Plus Jakarta Sans direction; big bold headlines, tight tracking.
- No gradients, no glassmorphism, no emoji icons.

## App icon: Perisai J / shield-J (LOCKED 21 Dec 2026, supersedes icon B)
Green bevel shield (#0a7d4f, right half #065f3c 50%, inner stroke
#a7f3d0) with white slab-serif J, letter box x8.3–15.7 centered on
shield axis x=12, NO cyan dot. One identity: app icon (always green),
installer, header/About plate, tray. Tray shield color = status:
ok green #0a7d4f, warn amber #b45309, bad red #b91c1c, scan cyan
#0e7490, same J. Master `mockups/icon/jagapc-shield-j.svg`, generator
`scripts/gen_icons.py`, PNG 1024/512/192/48 verified readable at 16.
Icon B ("Huruf J Penjaga", navy squircle + mint dot) retired.

## Nav icons (one line family)
Grid 24px, stroke 1.9px, round caps, no fills except quarantine keyhole dot.
Active: navy on pale mint pill. Inactive: sea grey `#55707A`.
Sprite: `mockups/icon/nav-icons.svg`.

- Beranda: shield + check
- Scan: scan corners + horizontal line
- Karantina: padlock (red count badge)
- Kantor: monitor
- Pengaturan: horizontal sliders (chosen 21 Dec; the earlier thin-spoke
  gear read as a sun and was discarded)

## Screens (mockup approved direction)
Beranda (status + protection toggles; the mockup's "Cek cloud file asing"
toggle becomes "Update database otomatis" in the local-only MVP), Scan USB (progress + findings +
"bersihkan & pulihkan"), Karantina (restore/delete + audit export),
Kantor (PC list + Telegram alerts + QRIS office pack).

## JagaPC x ClamAV UI (21 Dec 2026, corrected same day)
The locked Laut minimalist UI does NOT change for ClamAV. Sir caught a
redraw that replaced Kantor with Pengaturan, changed the headline and
buttons, swapped toggles for pills, dropped Karantina actions, and added
a navy card — all reverted. Only deltas allowed on the locked screens:
- Beranda: the old "Cek cloud file asing" row becomes "Mesin scan
  lengkap · ClamAV" (status text + Unduh button / MENGUNDUH / SIAP pill).
  Headline "Semua terlindungi.", both scan buttons, three protection
  toggles, and the database/ancaman footer stay exactly as locked.
- Scan: locked progress + findings stay; finding copy may credit the
  engine ("terdeteksi mesin ClamAV") and one plain note explains scan
  cepat vs mesin + RAM. No mode-picker cards.
- Karantina: locked ext chips + Kembalikan/Hapus stay; detector credit
  appended to the meta line only.
- Kantor: untouched.
- Pengaturan (sliders icon + label in the nav row): divided rows only, no cards —
  engine row with download/update/remove, update-otomatis toggle,
  Mode ringan toggle.
Copy rule: never "install ClamAV yourself"; JagaPC manages the engine.

## Lock status (21 Dec 2026 11:02 WIB)
Sir: "sementara lock dulu" — the Laut minimalist design with the
reference top bar is locked for now. Classic-style exploration below is
a comparison variant only and does not replace the lock unless Sir says so.

## Classic variant A "Klasik Warnet" (chosen for polish 21 Dec 11:05 WIB)
Sir picked blend A (Smadav x old AVG) over B (Avast x Kaspersky) and
C (ESET x Bitdefender), asked for a polish pass. Polished A: navy header
band (icon B tile white, title+tagline, shield ring + TERLINDUNGI),
tab strip Beranda/Scan/Karantina 3/Kantor/Pengaturan with mint underline,
section labels, icon rows with toggles, engine row with download action,
three action buttons, permanent status bar (Terlindungi · database ·
mesin ClamAV · ancaman). All five screens in this chrome; engine states
belum/mengunduh/siap reflected in Beranda, Pengaturan, and status bar.
Awaiting Sir's verdict: replace lock, alternate theme, or keep exploring.
Correction 11:07 WIB: Sir said the polish removed the classic feel.
Classic materials are the point and must stay: Tahoma, beige/gray chrome,
title bar + menu bar, raised tabs, group boxes with checkboxes, beveled
buttons, data tables, segmented progress blocks, inset status-bar panels.
Polish = spacing/alignment/hierarchy only, never modernizing toggles,
rounded cards, or icon tiles into the classic variant.

## Classic header + states (21 Dec 11:14 WIB)
Sir rejected the mint ring shield header as AI slop. Classic replacement:
square beveled J logo plate; status lamp panel (white beveled box) with a
filled classic icon + bold status + one-line reason; header band color
carries state. Four states defined and mockuped:
- Aman: navy band, filled green shield-check, TERLINDUNGI.
- Ada virus: dark red band, red octagon X, VIRUS DITEMUKAN + count;
  red alert box, findings table, red Bersihkan & Kembalikan File Saya button,
  quarantine badge grows.
- Perlu perhatian: brown/amber band, yellow warning triangle,
  PERLU PERHATIAN + reason (stale database / engine missing);
  amber alert + action list. Never fake urgency.
- Sedang scan: deep cyan band, magnifier, SEDANG MEMERIKSA + %;
  segmented progress, live findings table, Jeda/Berhenti.
Status bar mirrors state. No thin-line ring icons in classic variant.

## LOCKED TEMPORARILY: classic style (21 Dec 11:18 WIB)
Sir locked JagaPC temporarily in the classic A Klasik Warnet style,
superseding the Laut minimalist lock for now. Adjustments in the locked
mockup (widget-b50ebb62-2c45-4cfb-b131-f35541c10eb3):
- Compact header: 48px mascot plate, 28px status icons, tighter padding.
- Pixel-art mascot character in the header (guard kid, navy cap with mint
  band, J emblem on chest); chest emblem color follows state
  (green aman / red virus / amber perhatian / blue scan).
  Reference Sir gave: spritecook.ai pixel-art character generator.
- Four states remain: Aman / Ada Virus / Perlu Perhatian / Sedang Scan.
Do not redraw; only named deltas from here.
- Action buttons carry 16px filled classic icons (Sir, 11:20 WIB):
  Scan Flashdisk = USB stick, Scan Cepat PC = monitor + bolt,
  Update Database = database cylinder + green refresh arrow;
  state buttons likewise (broom clean, padlock quarantine, clock later,
  pause/stop). Locked mockup now widget-a8f03a86-a33e-4333-a377-b0db347e7cf5.
- Mascot replaced (Sir, 11:22 WIB): pixel robot knight with shield chest
  emblem, sword and tower shield, silver armor + cyan glow. Header plate
  52x66 portrait, state gem dot bottom-right (green/red/amber/blue).
  Assets: mockups/mascot-robot-knight-original.png (Sir's image),
  mockups/mascot-robot-knight.png (cropped), mockup
  mockups/classic-robot-mascot.html / widget-c9bbbc72-3e0b-4d84-9327-5de39564b76a.
  NOTE: check SpriteCook license before shipping the generated character.
- CORRECTION (Sir, 11:22 WIB): do not paste the generated image. Mascot
  recreated from scratch as original 24x34 pixel-grid SVG (robot knight:
  silver helmet + antenna, cyan visor eyes, cyan shoulder pauldron, chest
  core, energy sword, tower shield), transparent on the navy band.
  Assets: mockups/mascot-robot-knight-recreated.svg/.png. Sir's image is
  reference only.
- Mascot v2 (Sir: v1 grid drawing "jelek"): regenerated original robot
  knight pixel art (silver armor, cyan visor/chest shield, energy sword,
  tower shield) on flat navy matching header band; asset
  mockups/mascot-robot-knight-v2.png.
- Mascot REMOVED entirely (Sir, 11:24 WIB). Header back to compact
  beveled J logo plate + wordmark + status lamp. No character.

## DESIGN LOCKED (Sir, 21 Dec 11:25 WIB)
Final locked design = classic A Klasik Warnet, no mascot:
title bar + menu bar, navy header band with beveled J plate + wordmark +
compact status lamp (28px filled icon), raised tabs
(Beranda/Scan/Karantina/Kantor/Pengaturan), group boxes with checkboxes,
beveled buttons with 16px filled icons, data tables, segmented progress,
inset status bar. Four states: Aman / Ada Virus / Perlu Perhatian /
Sedang Scan, band + lamp + alert + status bar change together.
Reference mockup: mockups/classic-locked.html
(widget-73416515-0e75-410f-8c9c-3dcddb4d0a85).
Do not redraw. Only named deltas, freeze everything else.
- Multi-language (Sir, 11:26 WIB): UI not Indonesian-only. MVP id + en,
  default follows Windows system language, manual picker in
  Pengaturan → Bahasa (Ikuti sistem / Bahasa Indonesia / English),
  instant apply. All strings externalized incl. tray/notifications/verdicts.

## Real-app deltas (21 Dec 2026, Sir's Windows test)
- Mockup title bar = native Windows chrome in the real app. No fake
  in-app title bar row (double title/min-max-close bug, 13:35).
- Kantor tab removed until the office console is actually built;
  nav is Beranda/Scan/Karantina/Pengaturan. No placeholder data.
- Shell is 100vh flex: header + tabs fixed, content scrolls, status
  bar pinned to the bottom, always visible.

- Mini splash (22 Dec 2026, approved mockup): compact 340px classic card, navy header, shield-J, smooth sunken progress bar. Manual launch / first run / after update ONLY — never silent autostart boot. Real database check stage (download only if pack version changed).
