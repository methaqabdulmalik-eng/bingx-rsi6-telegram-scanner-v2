"""R00.4.1-B deterministic fixtures; never connect to exchange or Telegram."""
import unittest
from unittest.mock import Mock, patch
from collections import Counter
from candle_history import fetch_history, launch_metadata, MAX_BACKFILL_REQUESTS, KLINE_PATH
from market_data import MarketDataError
from bingx_client import BingXRequestError
from test_baseline import s
from test_market_data import fixture, NOW

STEP = 3_600_000

class CandleHistoryTests(unittest.TestCase):
    def setUp(self):
        self.rows = fixture()
        self.counts = Counter()
        self.get = Mock()

    def run_history(self, *pages, launch=None, times=None, stop=lambda: False):
        self.get.side_effect = list(pages)
        clock = Mock(side_effect=times) if times is not None else lambda: NOW + 1000
        return fetch_history(self.get, 'X-USDT', '1h', 100, clock_ms=clock,
                             stop_requested=stop, launch_ms=launch,
                             metric=lambda k: self.counts.update([k]))

    def test_full_unsorted_single_request(self):
        result = self.run_history(self.rows[::-1])
        self.assertEqual([r['time'] for r in result], [r['time'] for r in self.rows])
        self.get.assert_called_once_with(KLINE_PATH, {'symbol':'X-USDT','interval':'1h','limit':100})
        self.assertEqual(result[-1]['status'], 'Live')

    def test_short_history_repaired_exact_window(self):
        result = self.run_history(self.rows[40:], self.rows[:40][::-1])
        self.assertEqual(len(result), 100)
        self.assertEqual(self.get.call_args_list[1].args[1]['startTime'], self.rows[0]['time'])
        self.assertEqual(self.get.call_args_list[1].args[1]['endTime'], self.rows[40]['time']-1)
        self.assertEqual(self.counts['history_backfill_recovered'], 1)

    def test_two_disjoint_gaps(self):
        first = self.rows[:20]+self.rows[21:60]+self.rows[61:]
        result = self.run_history(first, [self.rows[20]], [self.rows[60]])
        self.assertEqual(len(result), 100)
        self.assertEqual(self.get.call_count, 1+MAX_BACKFILL_REQUESTS)

    def test_partial_page_progress_then_finish(self):
        result = self.run_history(self.rows[30:], self.rows[:10], self.rows[10:30])
        self.assertEqual(len(result), 100)
        self.assertEqual(self.get.call_count, 3)

    def test_identical_closed_overlap(self):
        overlap = dict(self.rows[20], close='11.000')
        self.assertEqual(len(self.run_history(self.rows[20:], self.rows[:20]+[overlap])),100)

    def test_conflicting_overlap(self):
        overlap = dict(self.rows[20], close='10')
        with self.assertRaisesRegex(MarketDataError,'Conflicting'):
            self.run_history(self.rows[20:], self.rows[:20]+[overlap])

    def test_duplicate_in_initial(self):
        with self.assertRaisesRegex(MarketDataError,'Duplicate'):
            self.run_history(self.rows[:-1]+[self.rows[-2]])
        self.assertEqual(self.get.call_count,1)

    def test_duplicate_in_page(self):
        with self.assertRaisesRegex(MarketDataError,'Duplicate'):
            self.run_history(self.rows[20:],self.rows[:19]+[self.rows[18]])

    def test_no_progress_stops(self):
        with self.assertRaisesRegex(MarketDataError,'incomplete_history_unverified_cause'):
            self.run_history(self.rows[20:],self.rows[20:25])
        self.assertEqual(self.get.call_count,2)
        self.assertEqual(self.counts['history_backfill_no_progress'],1)

    def test_empty_historical_page(self):
        with self.assertRaisesRegex(MarketDataError,'Not enough candles'):
            self.run_history(self.rows[20:],[])
        self.assertEqual(self.get.call_count,2)

    def test_empty_initial_is_unverified(self):
        with self.assertRaisesRegex(MarketDataError,'cause unverified'):
            self.run_history([])
        self.assertEqual(self.get.call_count,1)

    def test_bounded_even_if_progress(self):
        with self.assertRaisesRegex(MarketDataError,'Not enough candles'):
            self.run_history(self.rows[40:],self.rows[:1],self.rows[1:2])
        self.assertEqual(self.get.call_count,3)

    def test_recent_listing_corroborated(self):
        with self.assertRaisesRegex(MarketDataError,'recent_listing_metadata_consistent'):
            self.run_history(self.rows[20:],launch=self.rows[20]['time']+1000)
        self.assertEqual(self.get.call_count,1)

    def test_recent_metadata_does_not_hide_internal_gap(self):
        with self.assertRaisesRegex(MarketDataError,'incomplete_history_unverified_cause'):
            self.run_history(self.rows[20:50]+self.rows[51:],[],launch=self.rows[20]['time']+1000)
        self.assertEqual(self.get.call_count,2)

    def test_metadata_requires_consistency(self):
        row={'symbol':'X-USDT','launchTime':NOW}
        self.assertEqual(launch_metadata([row],['X-USDT']),{'X-USDT':NOW})
        self.assertEqual(launch_metadata([row,dict(row,launchTime=NOW-1)],['X-USDT']),{})
        self.assertEqual(launch_metadata([dict(row,launchTime=True)],['X-USDT']),{})
        self.assertEqual(launch_metadata([dict(row,launchTime=0)],['X-USDT']),{})

    def test_stale_initial_rejected(self):
        with self.assertRaisesRegex(MarketDataError,'Stale'):
            self.run_history(self.rows[:-3])
        self.assertEqual(self.get.call_count,1)

    def test_malformed_page_rejected(self):
        with self.assertRaises(MarketDataError):
            self.run_history(self.rows[20:],[dict(self.rows[0],close='NaN')])

    def test_page_cannot_replace_latest(self):
        with self.assertRaisesRegex(MarketDataError,'outside closed target'):
            self.run_history(self.rows[20:],[self.rows[-1]])

    def test_page_outside_requested_gap(self):
        with self.assertRaisesRegex(MarketDataError,'outside requested gap'):
            self.run_history(self.rows[20:50]+self.rows[51:],[self.rows[50]])

    def test_boundary_crossing_rejected(self):
        anchor=self.rows[-1]['time']
        with self.assertRaisesRegex(MarketDataError,'finality unknown'):
            self.run_history(self.rows[20:],self.rows[:20],times=[anchor+STEP-10,anchor+STEP-9,anchor+STEP-8,anchor+STEP+1])

    def test_backwards_clock_rejected(self):
        with self.assertRaisesRegex(MarketDataError,'clock moved backwards'):
            self.run_history(self.rows[20:],self.rows[:20],times=[NOW+100,NOW+200,NOW+190,NOW+210])

    def test_shutdown_before_backfill(self):
        with self.assertRaises(BingXRequestError) as ctx:
            self.run_history(self.rows[20:],stop=Mock(side_effect=[False,True]))
        self.assertTrue(ctx.exception.deferred)
        self.assertEqual(self.get.call_count,1)

    def test_transport_failure_propagates(self):
        err=BingXRequestError('rate limited',retryable=True,systemic=True)
        with self.assertRaises(BingXRequestError) as ctx:
            self.run_history(self.rows[20:],err)
        self.assertIs(ctx.exception,err)

    def test_scanner_recovered_rsi_matches_full(self):
        # Unique descending closes expose order/rounding errors.
        rows=[dict(row,open=str(100-i),close=str(100-i),high=str(100-i),low=str(100-i)) for i,row in enumerate(self.rows)]
        with patch.object(s,'bingx_get',side_effect=[rows[25:],rows[:25]]),patch.object(s,'session_stopping',return_value=False),patch.object(s,'_contract_launch_snapshot',({},0)),patch.object(s.time,'time_ns',return_value=(NOW+1000)*1_000_000):
            item=s.scan_one_timeframe('X-USDT','1h')
        self.assertEqual(item['rsi'],s.calculate_rsi([str(100-i) for i in range(100)]))
        self.assertEqual(item['candle_count'],100)

    def test_scanner_incomplete_never_reaches_rsi(self):
        with patch.object(s,'bingx_get',side_effect=[self.rows[20:],[]]),patch.object(s,'session_stopping',return_value=False),patch.object(s,'_contract_launch_snapshot',({},0)),patch.object(s.time,'time_ns',return_value=(NOW+1000)*1_000_000),patch.object(s,'calculate_rsi') as rsi:
            with self.assertRaises(MarketDataError): s.scan_one_timeframe('X-USDT','1h')
        rsi.assert_not_called()

if __name__=='__main__': unittest.main()
