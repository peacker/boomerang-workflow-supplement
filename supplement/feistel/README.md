# Three-round quadratic Feistel window

`rank_window.py` implements the compatibility and key-averaged rank calculation for the specified isolated window. `fixed_key_window.py` implements the fixed-middle-key count. The verification scripts compare these calculations with exhaustive small-word evaluations; the matching saved outputs are the JSON files here. `inputs/` contains the two archived SIMON48 candidate trails used by the rank check.

From this directory, with Python 3 and NumPy for the wider check:

```sh
python3 verify_rank_window.py --output /tmp/rank-window-audit.json
python3 verify_fixed_key_window.py
python3 verify_wider_windows.py --output /tmp/wider-window-audit.json
```

The full checks can take substantial time. The 15-round SIMON48 input supplies the isolated three-round window with exact probability 2^-5 for every fixed middle-round key. This local calculation does not determine the probability of the surrounding 15-round trail.
