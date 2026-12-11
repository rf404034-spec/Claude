"""Quantitative check of a film-simulation change from same-RAW conversions.

Inputs are JPEGs made by in-camera RAW CONVERSION of ONE raw file, so geometry and
exposure match and only the film simulation differs:
  base    : PROVIA (card boot or normal boot; PROVIA is unchanged by the RA test)
  test    : the slot under test on the card boot (Velvia slot = RA in the test build)
  stock   : the same slot on a normal boot (official Velvia)
The firmware's film matrices (3x3, 1024 = 1.0) come from the X-E4 parameter area.
The prediction applies M_test * inverse(M_base) to the base image in linear sRGB.
That is an approximation: the camera applies the matrix in its own RGB space,
before its tone curve.

Prints mean and 95th-percentile CIEDE2000 between the images, a fitted 3x3 matrix
(linear RGB, mid-tones), and writes a side-by-side strip.

Usage: py -I colorcheck.py <FWUP0026.DAT> <base.jpg> <test.jpg> <stock.jpg> <out.png> [test matrix row]
       The test matrix defaults to the RA values written by the test build.
"""
import struct
import sys

import numpy as np
from PIL import Image

CFG = 0xC0274
MATRIX = 0xA090          # cfg offset of the 31 x 9 int16 matrix table (13-bit signed)
RA_TEST = [1022, 55, -53, -60, 1144, -60, 88, -253, 1189]


def matrices(dat):
    cfg = bytes(255 - x for x in open(dat, 'rb').read()[CFG:CFG + 0x80000])
    rows = []
    for r in range(31):
        v = [struct.unpack_from('<H', cfg, MATRIX + r * 18 + 2 * k)[0] & 0x1FFF for k in range(9)]
        rows.append(np.array([x - 8192 if x >= 4096 else x for x in v], float).reshape(3, 3) / 1024)
    return rows


def load(path, width=800):
    im = Image.open(path).convert('RGB')
    h = round(im.height * width / im.width)
    return np.asarray(im.resize((width, h), Image.LANCZOS), float) / 255


def lin(s):
    return np.where(s <= 0.04045, s / 12.92, ((s + 0.055) / 1.055) ** 2.4)


def enc(l):
    l = np.clip(l, 0, 1)
    return np.where(l <= 0.0031308, l * 12.92, 1.055 * l ** (1 / 2.4) - 0.055)


def lab(s):
    l = lin(s)
    m = np.array([[0.4124, 0.3576, 0.1805], [0.2126, 0.7152, 0.0722], [0.0193, 0.1192, 0.9505]])
    xyz = l @ m.T / np.array([0.95047, 1.0, 1.08883])
    f = np.where(xyz > 216 / 24389, np.cbrt(xyz), (24389 / 27 * xyz + 16) / 116)
    return np.stack([116 * f[..., 1] - 16, 500 * (f[..., 0] - f[..., 1]), 200 * (f[..., 1] - f[..., 2])], -1)


def de2000(a, b):
    L1, a1, b1 = a[..., 0], a[..., 1], a[..., 2]
    L2, a2, b2 = b[..., 0], b[..., 1], b[..., 2]
    C1, C2 = np.hypot(a1, b1), np.hypot(a2, b2)
    Cm = (C1 + C2) / 2
    G = 0.5 * (1 - np.sqrt(Cm ** 7 / (Cm ** 7 + 25 ** 7)))
    a1p, a2p = (1 + G) * a1, (1 + G) * a2
    C1p, C2p = np.hypot(a1p, b1), np.hypot(a2p, b2)
    h1p, h2p = np.degrees(np.arctan2(b1, a1p)) % 360, np.degrees(np.arctan2(b2, a2p)) % 360
    dLp, dCp = L2 - L1, C2p - C1p
    dh = h2p - h1p
    dh = np.where(np.abs(dh) > 180, dh - 360 * np.sign(dh), dh)
    dHp = 2 * np.sqrt(C1p * C2p) * np.sin(np.radians(dh / 2))
    Lm, Cmp = (L1 + L2) / 2, (C1p + C2p) / 2
    hm = np.where(np.abs(h1p - h2p) > 180, (h1p + h2p + 360) / 2, (h1p + h2p) / 2) % 360
    T = (1 - 0.17 * np.cos(np.radians(hm - 30)) + 0.24 * np.cos(np.radians(2 * hm))
         + 0.32 * np.cos(np.radians(3 * hm + 6)) - 0.20 * np.cos(np.radians(4 * hm - 63)))
    SL = 1 + 0.015 * (Lm - 50) ** 2 / np.sqrt(20 + (Lm - 50) ** 2)
    SC, SH = 1 + 0.045 * Cmp, 1 + 0.015 * Cmp * T
    RT = -2 * np.sqrt(Cmp ** 7 / (Cmp ** 7 + 25 ** 7)) * np.sin(np.radians(60 * np.exp(-((hm - 275) / 25) ** 2)))
    return np.sqrt((dLp / SL) ** 2 + (dCp / SC) ** 2 + (dHp / SH) ** 2 + RT * (dCp / SC) * (dHp / SH))


def stats(name, a, b, mask):
    d = de2000(lab(a), lab(b))[mask]
    print(f'{name:34} mean dE2000 {d.mean():5.2f}   p95 {np.percentile(d, 95):5.2f}')
    return d.mean()


def main():
    dat, base_p, test_p, stock_p, out = sys.argv[1:6]
    rows = matrices(dat)
    m_base, m_stock = rows[0], rows[1]                       # PROVIA = id 1, Velvia = id 2
    m_test = np.array(RA_TEST, float).reshape(3, 3) / 1024 if len(sys.argv) < 7 else \
        np.array([float(x) for x in sys.argv[6].split(',')]).reshape(3, 3) / 1024
    base, test, stock = load(base_p), load(test_p), load(stock_p)
    assert base.shape == test.shape == stock.shape, 'images must come from the same RAW'
    rel = m_test @ np.linalg.inv(m_base)
    pred = enc(lin(base) @ rel.T)
    lum = lin(base) @ np.array([0.2126, 0.7152, 0.0722])
    mask = (lum > 0.02) & (lum < 0.8) & (base.max(-1) < 0.98)
    print(f'pixels used: {mask.sum()} of {mask.size}')
    print('expected relative matrix (test x inverse(PROVIA)):')
    print(np.round(rel, 3))
    x, y = lin(base)[mask], lin(test)[mask]
    fit, *_ = np.linalg.lstsq(x, y, rcond=None)
    print('fitted matrix, linear RGB, test vs PROVIA:')
    print(np.round(fit.T, 3))
    d_base = stats('test vs PROVIA', base, test, mask)
    d_pred = stats('test vs predicted (PROVIA x rel)', pred, test, mask)
    d_stock = stats('test vs stock slot (normal boot)', stock, test, mask)
    stats('stock slot vs PROVIA', base, stock, mask)
    print('verdict:', 'slot changed' if d_stock > 1.0 else 'slot NOT changed (same as stock)',
          '| closer to prediction than to PROVIA' if d_pred < d_base else '| not closer to prediction')
    strip = np.concatenate([base, test, pred, stock], 1)
    Image.fromarray((np.clip(strip, 0, 1) * 255).astype(np.uint8)).save(out)
    print('wrote', out, '(PROVIA | test | predicted | stock)')


if __name__ == '__main__':
    main()
