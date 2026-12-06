"""F.5 read-validation optimization must preserve checkpoint safety."""
import copy
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from delivery_state import new_record
from state_store import _validate, validated, encoded, read_copy, StateRecoveryError
from tools.f5_benchmark import stats
from test_signal_outbox import snap


def state():
    fields={'symbol':'A-USDT','timeframe':'1h','direction':'LONG','rsi':4.0,'price':'12.3','detected_at':datetime.now(timezone.utc)}
    rec=new_record('long',fields,['123','-100456'])
    rec['destinations']['123']['status']='in_flight'
    return {'zones':{},'deliveries':{'A-USDT|1h':rec},'signal_outbox':{'version':1,'next_id':2,'items':[{'id':1,'session':'fixture','snapshot':snap()}]}}


class ReadValidationTests(unittest.TestCase):
    def test_read_validation_preserves_inflight_and_input(self):
        raw=state(); original=copy.deepcopy(raw)
        self.assertIs(_validate(raw,normalize=False),raw)
        self.assertEqual(raw,original)
        normalized=validated(raw)
        self.assertEqual(normalized['deliveries']['A-USDT|1h']['destinations']['123']['status'],'uncertain')
        self.assertEqual(raw,original)
        normalized['signal_outbox']['items'].clear()
        self.assertEqual(raw,original)

    def test_read_path_has_no_state_deepcopy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'state.json'; raw=state(); p.write_bytes(encoded(1,raw))
            with patch('state_store.copy.deepcopy',side_effect=AssertionError('Unexpected clone')):
                generation, actual=read_copy(p)
            self.assertEqual((generation,actual),(1,raw))

    def test_invalid_shapes_rejected_on_both_paths(self):
        mutations=[lambda x:x['zones'].update({'x':'bad'}),lambda x:x['deliveries']['A-USDT|1h']['destinations']['123'].update(status='bad'),lambda x:x['deliveries']['A-USDT|1h']['destinations']['123'].update(status='acknowledged',message_id=0),lambda x:x['signal_outbox'].update(next_id=1),lambda x:x.update(scan_priority=[['x','bad']]),lambda x:x.update(signal_quarantine={'blocked':{},'entries':[{}]})]
        for mutate in mutations:
            raw=state(); mutate(raw)
            for normalize in (False,True):
                with self.subTest(mutate=mutate,normalize=normalize), self.assertRaises(ValueError):
                    _validate(raw,normalize=normalize)
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/'state.json'; p.write_bytes(encoded(1,raw))
                with self.assertRaises(StateRecoveryError): read_copy(p)

    def test_checksum_still_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'state.json'; p.write_bytes(encoded(1,state()).replace(b'12.3',b'99.9'))
            with self.assertRaises(StateRecoveryError): read_copy(p)

    def test_percentiles_nearest_rank_and_empty(self):
        self.assertEqual(stats([])['p99_ms'],None)
        result=stats([i/1000 for i in range(1,101)])
        self.assertEqual((result['n'],result['p50_ms'],result['p95_ms'],result['p99_ms']),(100,50,95,99))
