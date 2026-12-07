"""F.6.1 synthetic workload sizing; not a provider or live workload."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Sample:
    pairs: int
    signals: int
    head_reads: int
    head_encodes: int
    mirror: int
    head_encode_bytes: int
    def __post_init__(self):
        if any(type(v) is not int or v < 0 for v in vars(self).values()) or not self.pairs or self.signals > self.pairs:
            raise ValueError('invalid sample')

SAMPLES = (Sample(550,5,3496,1199,1121,17080658), Sample(550,5,3496,1197,1121,16790554))

def estimate(cycles_per_day, *, samples=SAMPLES):
    """Conservative observed-max model, not API quota or committed write count."""
    if type(cycles_per_day) is not int or not 1 <= cycles_per_day <= 86400 or not samples:
        raise ValueError('invalid cycle count or missing samples')
    if len({(s.pairs,s.signals) for s in samples}) != 1:
        raise ValueError('mixed workloads')
    return {k: cycles_per_day*max(getattr(s,k) for s in samples) for k in ('pairs','signals','head_reads','head_encodes','mirror','head_encode_bytes')}

def quota_cycles(daily_limit, *, units_per_cycle, reserve_percent=20):
    """Hypothetical one-unit-per-operation mapping; provider must verify."""
    if any(type(v) is not int for v in (daily_limit,units_per_cycle,reserve_percent)) or daily_limit<0 or units_per_cycle<=0 or not 0<=reserve_percent<100:
        raise ValueError('invalid quota model')
    return daily_limit*(100-reserve_percent)//(100*units_per_cycle)

if __name__=='__main__':
    import json
    print(json.dumps({n:estimate(n) for n in (24,48,96,288)},indent=2))
