"""Fresh synthetic scope allowing alert work during exposed manual copy.
No real network, cross-process parallelism, or automatic recovery.
"""
import hashlib
import hmac
from manual_confirmation_ledger import ManualConfirmationLedger
from delta_ledger import canonical

class ParallelManualLedger(ManualConfirmationLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3c.3b.1 bounded overlap',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['parallel-manual-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['parallel-manual-v1-event',self.scope,rev,previous])

    def _manual_blocks_alert(self,state):
        if state.get('confirmation_active'):
            return True
        op=state.get('manual_active')
        return bool(op and state['manual_copies'][op]['phase']!='exposed')
