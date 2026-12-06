import unittest
from datetime import datetime
from unittest.mock import patch
from test_baseline import s
from market_data import MarketDataError
from message_formatter import build_message,volume_text

class R003a(unittest.TestCase):
    def test_exact_both_messages(self):
        t=datetime(2026,12,6,16,20,1,125000,tzinfo=s.LOCAL_TZ)
        for direction,emoji,rsi in [('LONG','🟢',5),('SHORT','🔴',98)]:
            fields=dict(symbol='BTC-USDT',timeframe='1h',direction=direction,rsi=rsi,price='85420.50',detected_at=t,volume_text=volume_text('125500000',0),candle_time=0,candle_status='Live',sent_at=t.replace(microsecond=480000),delay_seconds=.355)
            expected=f'BingX (VIP trading coins)\nCoin: BTC-USDT\n\nTimeframe: 1H\nSignal: {direction} {emoji}\nLEVERAGE : 10X (safety)\nPrice: 85,420.50 USDT\n\nDetection Time: 16:20:01.125\nSend Time: 16:20:01.480\nTotal Delay: 355 ms\n\n24H Volume: 125.50M USDT\nCandle Status: Live\n\nDeveloper: Alhakimi'
            self.assertEqual(build_message(**fields),expected)
            with self.assertRaises(ValueError): build_message(**dict(fields,timeframe='1d'))
    def test_excluded_no_network(self):
        with patch.object(s,'bingx_get') as get:
            for symbol,tf in [('RATS-USDT','1h'),('BTC-USDT','1d')]:
                with self.assertRaises(MarketDataError): s.get_klines(symbol,tf)
            get.assert_not_called()
    def test_contract_filter(self):
        rows=[dict(symbol=x,currency='USDT',status=1) for x in ('BTC-USDT','RATS-USDT')]
        with patch.object(s,'bingx_get',return_value=rows): self.assertEqual(s.get_active_usdt_contracts(),['BTC-USDT'])
    def test_short_history_never_calculates_rsi(self):
        for count in (0,3,7,40,99):
            with patch.object(s,'bingx_get',return_value=[{}]*count),patch.object(s,'calculate_rsi') as rsi:
                with self.assertRaisesRegex(MarketDataError,'Not enough candles'): s.scan_one_timeframe('BTC-USDT','1h')
                rsi.assert_not_called()
    def test_unknown_never_calculates(self):
        with patch.object(s,'get_klines',return_value=[{'status':'Unknown'}]*100),patch.object(s,'calculate_rsi') as rsi:
            with self.assertRaisesRegex(MarketDataError,'finality unknown'): s.scan_one_timeframe('BTC-USDT','1h')
            rsi.assert_not_called()
    def test_excluded_never_dispatches(self):
        with patch.object(s,'send_telegram_alert') as send:
            for symbol,tf in [('RATS-USDT','1h'),('BTC-USDT','1d')]:
                state={'zones':{}}
                self.assertEqual(s.process_scan_result(state,dict(symbol=symbol,timeframe=tf,rsi=0),{}),'excluded_by_policy')
                self.assertEqual(state,{'zones':{}})
            send.assert_not_called()
