"""Exhaustive paired-key comparison of candidate and published external quartets.

Each key is sampled uniformly with NumPy PCG64(seed=20261120). For each of
the prespecified keys, all 2**31 unordered plaintext delta-pairs are evaluated.
Success fractions are exact for each key; uncertainty remains over the key
population. The same master keys are used for candidate/reference comparisons.
"""
import argparse
import concurrent.futures
import json
from pathlib import Path
import subprocess
import time
import numpy as np

CASES = {
    'simon_candidate': ('simon',13,0x00014004,0x40040001),
    'simon_reference': ('simon',13,0x00100044,0x11000400),
    'speck_candidate': ('speck',10,0x28000010,0x850a9520),
    'speck_reference': ('speck',10,0x28000010,0x81028108),
}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--cases',nargs='+',choices=sorted(CASES),default=list(CASES))
    parser.add_argument('--keys',type=int,default=64)
    parser.add_argument('--seed',type=int,default=20261120)
    parser.add_argument('--threads',type=int,default=8)
    parser.add_argument('--workers',type=int,default=2)
    args=parser.parse_args()
    rng=np.random.Generator(np.random.PCG64(args.seed))
    keys=[int(v) for v in rng.bit_generator.random_raw(args.keys)]
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.with_suffix('.keys.json').write_text(json.dumps(dict(seed=args.seed,keys=[hex(k) for k in keys]),indent=2)+'\n')
    jobs=[(i,key,name,case) for i,key in enumerate(keys) for name,case in CASES.items() if name in args.cases]
    def run(job):
        i,key,name,(cipher,rounds,delta,nabla)=job
        cmd=[str(args.executable),cipher,str(rounds),hex(delta),hex(nabla),hex(key),'31',str(args.threads),'exhaustive']
        completed=subprocess.run(cmd,capture_output=True,text=True,check=True)
        record=json.loads(completed.stdout)
        # This comparison concerns the external event only.
        for field in ('arms','selected','first_selected_plaintext'):
            record.pop(field,None)
        assert record['trials']==1<<31 and record['mode']=='exhaustive'
        assert (record['successes']-record['degenerate'])%2==0
        return dict(key_index=i,case=name,**record)
    with args.output.open('w') as out, concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for count,record in enumerate(pool.map(run,jobs),1):
            out.write(json.dumps(record)+'\n');out.flush()
            if count%16==0:print(f'{count}/{len(jobs)} exhaustive sweeps completed',flush=True)


if __name__=='__main__':
    main()
