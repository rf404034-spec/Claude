"""Column-aware pairing of X-E4 / X-M5 slot tables; compares PROVIA (id 1) and NN (ids 27, 28) rows.

The 2-D table (identical in both) maps profile id -> 7 slot numbers; columns 0-2 share a slot.
A slot table belongs to one column: only that column's slots are meaningful in it.
For each X-E4 table and column, pair with the X-M5 table that matches best on the stock
ids' rows of that column, then compare rows for PROVIA and NN.

Usage: py -I nnmap2.py <xe4 ram> <FWUP0026.DAT> <xm5 recording-app.bin> <FWUP0034.DAT> <nnmap.json> <out.json>
"""
import importlib.util
import json
import sys
from pathlib import Path

# Load nnmap.py by path: putting tools/ on sys.path would let tools/dis.py shadow the stdlib.
_spec = importlib.util.spec_from_file_location('nnmap', Path(__file__).with_name('nnmap.py'))
_nn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_nn)
M_BASE, E_CODE, M_DATA, E_CFG_DAT, M_CFG_DAT = _nn.M_BASE, _nn.E_CODE, _nn.M_DATA, _nn.E_CFG_DAT, _nn.M_CFG_DAT
arm_tables, a64_refs, cfg_of, desc_row = _nn.arm_tables, _nn.a64_refs, _nn.cfg_of, _nn.desc_row

STOCK_IDS = [i for i in range(1, 27) if i not in (9, 10, 19, 20)]


def main():
    e_img = open(sys.argv[1], 'rb').read()
    ecfg = cfg_of(open(sys.argv[2], 'rb').read(), E_CFG_DAT)
    mo = open(sys.argv[3], 'rb').read()
    mcfg = cfg_of(open(sys.argv[4], 'rb').read(), M_CFG_DAT)
    two_d = {int(k): v for k, v in json.load(open(sys.argv[5]))['2d']['xe4'].items()}
    et = sorted(arm_tables(e_img, *E_CODE))
    mt = sorted(a64_refs(mo, M_BASE, *M_DATA))
    out, seen = [], set()
    for t, n in et:
        if not 0 < n < 64:
            continue
        for col in (0, 3, 4, 5, 6):
            rows = [two_d[i][col] for i in STOCK_IDS]
            ev = {s: desc_row(e_img, 0, ecfg, t, n, s) for s in rows}
            if sum(1 for v in ev.values() if v is not None) < len(rows) * 0.8 or \
               sum(1 for v in ev.values() if v and any(v)) < 6:
                continue
            best, bs = None, 0
            for c in mt:
                sc = sum(1 for s in rows if ev[s] is not None and desc_row(mo, M_BASE, mcfg, c, n, s) == ev[s])
                if sc > bs:
                    best, bs = c, sc
            if bs < len(rows) * 0.5 or (t, best) in seen:
                continue
            seen.add((t, best))
            pv = two_d[1][col]
            nn = [two_d[27][col], two_d[28][col]]
            rec = {'xe4': hex(t), 'n': n, 'col': col, 'xm5': hex(best), 'stock_rows_equal': f'{bs}/{len(rows)}',
                   'provia_equal': desc_row(e_img, 0, ecfg, t, n, pv) == desc_row(mo, M_BASE, mcfg, best, n, pv),
                   'nn': {}}
            for s in nn:
                m = desc_row(mo, M_BASE, mcfg, best, n, s)
                e = desc_row(e_img, 0, ecfg, t, n, s)
                rec['nn'][s] = {'xm5': m, 'xe4': e, 'equal': m == e, 'xe4_row_valid': e is not None}
            out.append(rec)
            nn_txt = ' '.join(f'{s}:{"=" if r["equal"] else ("diff" if r["xe4_row_valid"] else "none")}'
                              for s, r in rec['nn'].items())
            print(f"X-E4 {rec['xe4']} N={n:2} col {col} ~ X-M5 {rec['xm5']} stock {rec['stock_rows_equal']:6} "
                  f"PROVIA {'=' if rec['provia_equal'] else 'diff'}  NN {nn_txt}")
    json.dump(out, open(sys.argv[6], 'w'), indent=1, default=str)
    print(len(out), 'pairs written')


if __name__ == '__main__':
    main()
