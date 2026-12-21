#!/usr/bin/env python3
"""Generate JagaPC shield-J icons (locked 21 Dec 2026, supersedes icon B).

Exact geometry on a 24 grid, slab J centered x8.3-15.7, no cyan dot.
Renders supersampled with PIL; writes app icons, tray state icons,
NSIS bitmaps, and mockup PNGs.
"""
import math
import os

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.join(os.path.dirname(__file__), "..")
SS = 170  # supersample factor: 24*170 = 4080px master


def cubic(p0, p1, p2, p3, n=120):
    pts = []
    for i in range(n + 1):
        t = i / n
        mt = 1 - t
        x = mt**3 * p0[0] + 3 * mt**2 * t * p1[0] + 3 * mt * t**2 * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt**2 * t * p1[1] + 3 * mt * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def shield_pts():
    # M12 1.6 L20.4 4.8 V12 C20.4 17.4 16.7 21 12 22.4
    # C7.3 21 3.6 17.4 3.6 12 V4.8 Z
    pts = [(12, 1.6), (20.4, 4.8), (20.4, 12)]
    pts += cubic((20.4, 12), (20.4, 17.4), (16.7, 21), (12, 22.4))
    pts += cubic((12, 22.4), (7.3, 21), (3.6, 17.4), (3.6, 12))
    pts += [(3.6, 4.8)]
    return pts


def inner_pts():
    # M12 3.4 L18.6 5.9 V11.8 C18.6 16.2 15.7 19.2 12 20.4
    # C8.3 19.2 5.4 16.2 5.4 11.8 V5.9 Z
    pts = [(12, 3.4), (18.6, 5.9), (18.6, 11.8)]
    pts += cubic((18.6, 11.8), (18.6, 16.2), (15.7, 19.2), (12, 20.4))
    pts += cubic((12, 20.4), (8.3, 19.2), (5.4, 16.2), (5.4, 11.8))
    pts += [(5.4, 5.9)]
    return pts


def hook_pts():
    # M15.3 13.4 a3.5 3.5 0 0 1 -7 0 v-1.1 h2.4 v1.1
    # a1.1 1.1 0 0 0 2.2 0 Z   (outer arc center 11.8,13.4 r3.5;
    # inner arc center 11.8,13.4 r1.1)
    pts = []
    for i in range(121):  # outer: right -> bottom -> left
        a = math.pi * i / 120
        pts.append((11.8 + 3.5 * math.cos(a), 13.4 + 3.5 * math.sin(a)))
    pts += [(8.3, 12.3), (10.7, 12.3), (10.7, 13.4)]
    for i in range(121):  # inner: left -> bottom -> right
        a = math.pi - math.pi * i / 120
        pts.append((11.8 + 1.1 * math.cos(a), 13.4 + 1.1 * math.sin(a)))
    pts += [(12.9, 13.4)]
    return pts


def hex_rgb(h):
    return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))


def darken(rgb, f=0.62):
    return tuple(int(c * f) for c in rgb)


def render(shield="#0a7d4f", size=1024):
    """Render shield-J at `size` px (transparent bg)."""
    master = Image.new("RGBA", (24 * SS, 24 * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(master, "RGBA")
    s = SS
    base = hex_rgb(shield)
    # shield body
    d.polygon([(x * s, y * s) for x, y in shield_pts()], fill=base + (255,))
    # right-half overlay: darker shade at 50% (classic bevel)
    overlay = Image.new("RGBA", master.size, (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    right = [(12, 1.6), (20.4, 4.8), (20.4, 12)]
    right += cubic((20.4, 12), (20.4, 17.4), (16.7, 21), (12, 22.4))
    od.polygon([(x * s, y * s) for x, y in right],
               fill=darken(base) + (128,))
    master.alpha_composite(overlay)
    d = ImageDraw.Draw(master, "RGBA")
    # inner stroke
    pts = [(x * s, y * s) for x, y in inner_pts()]
    d.line(pts + [pts[0]], fill=hex_rgb("#a7f3d0") + (179,),
           width=int(0.6 * s), joint="curve")
    # slab J (white), box x8.3-15.7 centered on axis x=12
    white = (255, 255, 255, 255)
    d.rectangle([8.3 * s, 6 * s, 15.7 * s, 7.5 * s], fill=white)      # top serif
    d.rectangle([12.9 * s, 6 * s, 15.3 * s, 13.4 * s], fill=white)    # stem
    d.polygon([(x * s, y * s) for x, y in hook_pts()], fill=white)    # hook
    d.rectangle([7.5 * s, 11.15 * s, 11.1 * s, 12.65 * s], fill=white)  # hook serif
    return master.resize((size, size), Image.LANCZOS)


def font(px, bold=True):
    names = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold
        else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold
        else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    for n in names:
        if os.path.exists(n):
            return ImageFont.truetype(n, px)
    return ImageFont.load_default()


def main():
    icons = os.path.join(ROOT, "src-tauri", "icons")
    mock = os.path.join(ROOT, "mockups", "icon")
    os.makedirs(icons, exist_ok=True)
    os.makedirs(mock, exist_ok=True)

    master = render(size=1024)
    master.save(os.path.join(icons, "icon.png"))            # 512 below
    render(size=512).save(os.path.join(icons, "icon.png"))
    render(size=32).save(os.path.join(icons, "32x32.png"))
    render(size=128).save(os.path.join(icons, "128x128.png"))
    render(size=256).save(os.path.join(icons, "128x128@2x.png"))
    master.save(os.path.join(icons, "icon.ico"),
                sizes=[(16, 16), (24, 24), (32, 32), (48, 48),
                       (64, 64), (128, 128), (256, 256)])
    master.save(os.path.join(icons, "icon.icns"))

    # tray state icons (shield color = status, same J)
    for name, color in [("ok", "#0a7d4f"), ("warn", "#b45309"),
                        ("bad", "#b91c1c"), ("scan", "#0e7490")]:
        render(shield=color, size=64).save(
            os.path.join(icons, f"tray-{name}.png"))

    # mockup/reference renders
    for px in (1024, 512, 192, 48):
        render(size=px).save(os.path.join(mock, f"jagapc-shield-j-{px}.png"))

    # NSIS header 150x57: beige classic, shield + wordmark
    hdr = Image.new("RGB", (150, 57), (236, 233, 216))
    hdr.paste(render(size=44), (8, 6), render(size=44))
    hd = ImageDraw.Draw(hdr)
    hd.text((58, 14), "JagaPC", font=font(19), fill=(8, 51, 68))
    hd.text((59, 36), "Antivirus lapisan kedua", font=font(9, bold=False),
            fill=(85, 112, 122))
    hdr.save(os.path.join(icons, "nsis-header.bmp"))

    # NSIS sidebar 164x314: navy band, big shield, wordmark
    side = Image.new("RGB", (164, 314), (8, 51, 68))
    big = render(size=110)
    side.paste(big, (27, 56), big)
    sd = ImageDraw.Draw(side)
    sd.text((82, 186), "JagaPC", font=font(24), fill=(255, 255, 255),
            anchor="ma")
    sd.text((82, 220), "Proteksi USB & unduhan", font=font(10, bold=False),
            fill=(94, 234, 212), anchor="ma")
    sd.text((82, 238), "Defender tetap utama", font=font(10, bold=False),
            fill=(200, 220, 225), anchor="ma")
    side.save(os.path.join(icons, "nsis-sidebar.bmp"))
    print("icons generated")


if __name__ == "__main__":
    main()
