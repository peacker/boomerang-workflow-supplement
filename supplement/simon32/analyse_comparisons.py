"""Summarize exact per-key sweeps and paired key-bootstrap comparisons.

Each plaintext domain is exhausted. Bootstrap resampling is over master keys,
never over individual plaintext pairs. Intervals describe sampled-key inference,
not a theorem about every key or a PAC bound on the entire key space.
"""
import argparse, json, math
from pathlib import Path
import numpy as np


def analyse(path, comparisons, expected_keys, seed=20261122, confidence=.975):
    rows=[json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    by={}
    for row in rows:
        by.setdefault(row['case'],{})[row['key_index']]=row
        assert row['trials']==1<<31
    assert all(len(items)==expected_keys for items in by.values())
    cases={}
    for name,items in by.items():
        records=[items[i] for i in range(expected_keys)]
        hits=np.array([r['successes'] for r in records],dtype=np.float64)
        probability=float(hits.mean()/(1<<31))
        cases[name]=dict(keys=expected_keys,total_pairs=expected_keys*(1<<31),
            total_successes=int(hits.sum()),mean_probability=probability,
            mean_weight=-math.log2(probability) if probability else None,
            key_counts=[int(v) for v in hits],zero_success_keys=int((hits==0).sum()),
            total_degenerate=sum(r['degenerate'] for r in records))
    rng=np.random.Generator(np.random.PCG64(seed));result={}
    for candidate,reference in comparisons:
        a=np.array(cases[candidate]['key_counts'],dtype=float)
        b=np.array(cases[reference]['key_counts'],dtype=float)
        ratios=[];differences=[];nondeg_ratios=[]
        an=a-np.array([by[candidate][i]['degenerate'] for i in range(expected_keys)])
        bn=b-np.array([by[reference][i]['degenerate'] for i in range(expected_keys)])
        for _ in range(100):
            index=rng.integers(0,expected_keys,size=(1000,expected_keys))
            aa=a[index].mean(axis=1);bb=b[index].mean(axis=1)
            with np.errstate(divide='ignore',invalid='ignore'):
                ratios.extend((aa/bb).tolist())
                nondeg_ratios.extend((an[index].mean(axis=1)/bn[index].mean(axis=1)).tolist())
            differences.extend(((aa-bb)/(1<<31)).tolist())
        alpha=(1-confidence)/2
        def interval(values):
            values=np.asarray(values)
            if not np.isfinite(values).all():
                return None
            return np.quantile(values,[alpha,1-alpha]).tolist()
        wins=int((a>b).sum());losses=int((a<b).sum());n=wins+losses
        sign_p=sum(math.comb(n,k) for k in range(wins,n+1))/2**n if n else 1
        result[candidate+'_vs_'+reference]=dict(ratio=float(a.mean()/b.mean()),
             ratio_interval=interval(ratios),
             probability_difference_interval=np.quantile(differences,[alpha,1-alpha]).tolist(),
             nondegenerate_ratio=float(an.mean()/bn.mean()),
             nondegenerate_ratio_interval=interval(nondeg_ratios),
             winning_keys=wins,losing_keys=losses,tied_keys=expected_keys-n,
             sign_test_one_sided_p=sign_p,bootstrap_replicates=100000,
             interval_confidence=confidence,
             ratio_interval_note='Unavailable if any bootstrap replicate has an undefined or infinite ratio; use the probability-difference interval.')
    return dict(cases=cases,comparisons=result,seed=seed,
                uncertainty='Paired percentile key bootstrap; exact plaintext counts, sampled master keys')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('input',type=Path);p.add_argument('output',type=Path);p.add_argument('--katan',action='store_true');a=p.parse_args()
    if a.katan:
        comparisons=[(name,'katan_reference') for name in ['katan_audit','katan_archive_2middle','katan_archive_1middle']]
        result=analyse(a.input,comparisons,16,confidence=1-.05/3)
    else:
        result=analyse(a.input,[('speck_candidate','speck_reference'),('simon_candidate','simon_reference')],64)
    a.output.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n')
    print(json.dumps({k:{'weight':v['mean_weight'],'hits':v['total_successes']} for k,v in result['cases'].items()},indent=2))
    print(json.dumps(result['comparisons'],indent=2))
