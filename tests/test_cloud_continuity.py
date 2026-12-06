"""R00.4.1-E: fail-closed run lineage, authenticated handoff, no network."""
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import cloud_continuity as c
import session_state as h
from state_store import SessionCheckpoint, atomic_write, backup_path, encoded
from tools.continuity_rehearsal import KEY, FIRST, SECOND, THIRD, SHA, FixtureAPI, row, produce, consume
from test_baseline import s


def env(ctx):
    return {'GITHUB_REPOSITORY':ctx.repo, 'GITHUB_REPOSITORY_ID':str(ctx.repo_id),
            'GITHUB_REF_NAME':ctx.branch, 'GITHUB_REF_TYPE':'branch',
            'GITHUB_WORKFLOW_REF':f'{ctx.repo}/{c.WORKFLOW}@refs/heads/{ctx.branch}',
            'GITHUB_RUN_ID':str(ctx.run_id), 'GITHUB_RUN_NUMBER':str(ctx.number),
            'GITHUB_RUN_ATTEMPT':'1', 'GITHUB_SHA':ctx.sha, 'GITHUB_EVENT_NAME':ctx.event,
            'STATE_ENCRYPTION_KEY':KEY.hex(), 'SCANNER_CLOUD_HANDOFF':'true', 'GH_TOKEN':'fixture'}


def prep(root, api, ctx, bootstrap=False):
    return c.prepare(root, api, KEY, ctx, bootstrap=bootstrap, owner=123, channel='-100456',
                     restore_fn=h.restore, initialize_fn=h.initialize)


class ContextTests(unittest.TestCase):
    def test_environment_verified(self):
        self.assertEqual(c.Context.from_env(env(SECOND)),SECOND)

    def test_wrong_workflow_path_rejected(self):
        with self.assertRaises(ValueError): c.Context.from_env(dict(env(SECOND),GITHUB_WORKFLOW_REF='other.yml'))

    def test_tag_rejected(self):
        with self.assertRaises(ValueError): c.Context.from_env(dict(env(SECOND),GITHUB_REF_TYPE='tag'))

    def test_rerun_rejected(self):
        with self.assertRaises(ValueError): c.Context.from_env(dict(env(SECOND),GITHUB_RUN_ATTEMPT='2'))

    def test_unknown_event_rejected(self):
        with self.assertRaises(ValueError): c.Context.from_env(dict(env(SECOND),GITHUB_EVENT_NAME='push'))

    def test_invalid_sha_or_ids_rejected(self):
        for k,v in [('GITHUB_SHA','latest'),('GITHUB_REPOSITORY_ID','0'),('GITHUB_RUN_ID','-1'),('GITHUB_RUN_NUMBER','0')]:
            with self.subTest(k=k),self.assertRaises(ValueError): c.Context.from_env(dict(env(SECOND),**{k:v}))


class RunProofTests(unittest.TestCase):
    def setUp(self): self.api = FixtureAPI(THIRD)

    def reject_row(self, row_number, **changes):
        target=next(x for x in self.api.rows if x['run_number']==row_number)
        target.update(changes)
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)

    def test_exact_previous_success(self):
        self.assertEqual(c.resolve(self.api,THIRD),(9,102,()))

    def test_first_manual_bootstrap(self):
        self.assertEqual(c.resolve(FixtureAPI(FIRST),FIRST,bootstrap=True),(9,None,()))

    def test_bootstrap_not_scheduled(self):
        ctx=replace(FIRST,event='schedule')
        with self.assertRaises(ValueError): c.resolve(FixtureAPI(ctx),ctx,bootstrap=True)

    def test_bootstrap_cannot_reset_after_first(self):
        with self.assertRaises(ValueError): c.resolve(FixtureAPI(SECOND),SECOND,bootstrap=True)

    def test_first_scheduled_without_predecessor(self):
        ctx=replace(FIRST,event='schedule')
        with self.assertRaises(ValueError): c.resolve(FixtureAPI(ctx),ctx)

    def test_missing_current(self):
        self.api.rows.pop(0)
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)

    def test_missing_predecessor_not_fallback(self):
        self.api.rows=[r for r in self.api.rows if r['run_number']!=2]
        with self.assertRaisesRegex(ValueError,'Missing predecessor'): c.resolve(self.api,THIRD)

    def test_duplicate_run_number(self):
        self.api.rows.append(dict(self.api.rows[0],id=999))
        with self.assertRaisesRegex(ValueError,'Duplicate'): c.resolve(self.api,THIRD)

    def test_duplicate_run_id(self):
        self.api.rows.append(dict(self.api.rows[0],run_number=4,status='queued'))
        with self.assertRaisesRegex(ValueError,'Duplicate'): c.resolve(self.api,THIRD)

    def test_wrong_workflow(self): self.reject_row(2,workflow_id=10)
    def test_wrong_repo(self): self.reject_row(2,repository={'id':43})
    def test_fork_rejected(self): self.reject_row(2,head_repository={'id':43})
    def test_wrong_branch(self): self.reject_row(2,head_branch='dev')
    def test_previous_rerun(self): self.reject_row(2,run_attempt=2)
    def test_previous_active(self): self.reject_row(2,status='in_progress',conclusion=None)
    def test_older_active_run_rejected_even_if_predecessor_successful(self):
        self.reject_row(1,status='in_progress',conclusion=None)
    def test_older_queued_run_rejected_even_if_predecessor_successful(self):
        self.reject_row(1,status='queued',conclusion=None)
    def test_current_mismatched_sha(self): self.reject_row(3,head_sha='b'*40)
    def test_current_rerun(self): self.reject_row(3,run_attempt=2)
    def test_current_not_active(self): self.reject_row(3,status='queued')

    def test_newer_pending_allowed(self):
        self.api.rows.append(row(replace(THIRD,run_id=104,number=4),status='queued'))
        self.assertEqual(c.resolve(self.api,THIRD),(9,102,()))

    def test_newer_started_rejected(self):
        self.api.rows.append(row(replace(THIRD,run_id=104,number=4)))
        with self.assertRaisesRegex(ValueError,'Newer run'): c.resolve(self.api,THIRD)

    def test_newer_failed_rejected(self):
        self.api.rows.append(row(replace(THIRD,run_id=104,number=4),status='completed',conclusion='failure'))
        with self.assertRaisesRegex(ValueError,'Newer run'): c.resolve(self.api,THIRD)

    def setup_skip(self, *, conclusion='failure', step='skipped', sha=SHA, count=1, attempt=1):
        old=next(x for x in self.api.rows if x['run_number']==2)
        old.update(conclusion=conclusion,head_sha=sha,run_attempt=attempt)
        get=self.api.get
        jobs={'total_count':count,'jobs':[dict(run_id=102,run_attempt=1,head_sha=SHA,name='scan',status='completed',
                                              steps=[dict(name='Run continuous REST scanner',status='completed',conclusion=step)])]}
        self.api.get=Mock(side_effect=lambda p:jobs if p=='/actions/runs/102/attempts/1/jobs?per_page=100' else get(p))
        return jobs

    def test_safe_skip_only_before_scanner(self):
        self.setup_skip(); self.assertEqual(c.resolve(self.api,THIRD),(9,101,(102,)))

    def test_cancelled_before_scanner_safe_skip(self):
        self.setup_skip(conclusion='cancelled'); self.assertEqual(c.resolve(self.api,THIRD),(9,101,(102,)))

    def test_timeout_after_scanner_no_fallback(self):
        self.setup_skip(conclusion='timed_out',step='cancelled')
        with self.assertRaisesRegex(ValueError,'may have delivered'): c.resolve(self.api,THIRD)

    def test_failed_scanner_no_fallback(self):
        self.setup_skip(step='failure')
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)

    def test_successful_scanner_but_failed_upload_no_fallback(self):
        self.setup_skip(step='success')
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)

    def test_missing_job_proof_no_fallback(self):
        self.setup_skip(count=0)
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)

    def test_multiple_jobs_no_fallback(self):
        self.setup_skip(count=2)
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)

    def test_unknown_revision_not_safe_skip(self):
        self.setup_skip(sha='b'*40)
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)
        self.assertFalse(any('/jobs?' in call.args[0] for call in self.api.get.call_args_list))

    def test_missing_scanner_step_no_fallback(self):
        jobs=self.setup_skip(); jobs['jobs'][0]['steps']=[]
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)

    def test_inconsistent_job_run_no_fallback(self):
        jobs=self.setup_skip(); jobs['jobs'][0]['run_id']=103
        with self.assertRaises(ValueError): c.resolve(self.api,THIRD)


class ArtifactProofTests(unittest.TestCase):
    def check(self, rows, total=None):
        api=Mock(); api.get.return_value={'total_count':len(rows) if total is None else total,'artifacts':rows}
        return c.artifact_id(api,101)

    def item(self,**kw): return dict({'id':7,'name':c.ARTIFACT,'expired':False,'workflow_run':{'id':101}},**kw)
    def test_exact_artifact(self): self.assertEqual(self.check([self.item()]),7)
    def test_missing_artifact(self):
        with self.assertRaises(ValueError): self.check([])
    def test_expired_artifact(self):
        with self.assertRaises(ValueError): self.check([self.item(expired=True)])
    def test_duplicate_artifact_even_if_expired(self):
        with self.assertRaises(ValueError): self.check([self.item(),self.item(id=8,expired=True)])
    def test_incomplete_page(self):
        with self.assertRaises(ValueError): self.check([self.item()],total=2)
    def test_wrong_run_binding(self):
        with self.assertRaises(ValueError): self.check([self.item(workflow_run={'id':102})])
    def test_invalid_id(self):
        with self.assertRaises(ValueError): self.check([self.item(id=True)])


class LineageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.first=self.root/'first'; self.first.mkdir(); self.second=self.root/'second'; self.second.mkdir()
        self.api1=FixtureAPI(FIRST); prep(self.first,self.api1,FIRST,True); c.finish(self.first,self.api1,KEY,FIRST,seal_fn=h.seal)
        self.api2=FixtureAPI(SECOND,(self.first/'state.enc').read_bytes()); prep(self.second,self.api2,SECOND)

    def complete(self): c.mark_scanner_complete(self.second,KEY,SECOND)
    def seal(self): c.finish(self.second,self.api2,KEY,SECOND,seal_fn=h.seal)
    def advance(self):
        cp=SessionCheckpoint(self.second/'alert_state.json'); state=cp.load(); state['zones']['TEST|1h']='long'; cp.save(state)

    def test_clean_handoff_exact_anchors(self):
        c.begin_scanner(self.second,KEY,SECOND); self.advance(); self.complete(); self.seal()
        target=self.root/'third'; target.mkdir(); api=FixtureAPI(THIRD,(self.second/'state.enc').read_bytes()); prep(target,api,THIRD)
        self.assertEqual(SessionCheckpoint(target/'alert_state.json').load()['zones'],{'TEST|1h':'long'})

    def test_bootstrap_cannot_start_scanner(self):
        with self.assertRaises(ValueError): c.verify_start(self.first,KEY,FIRST)

    def test_bootstrap_refuses_changed_state(self):
        (self.first/'state.enc').unlink(); cp=SessionCheckpoint(self.first/'alert_state.json'); cp.save(cp.load())
        with self.assertRaises(ValueError): c.finish(self.first,self.api1,KEY,FIRST,seal_fn=h.seal)

    def test_no_overwrite_existing_lineage(self):
        with self.assertRaises(ValueError): prep(self.second,self.api2,SECOND)

    def test_missing_marker_prevents_start(self):
        (self.second/c.MARKER).unlink()
        with self.assertRaises(OSError): c.verify_start(self.second,KEY,SECOND)

    def test_missing_completion_prevents_seal(self):
        with self.assertRaises(OSError): self.seal()
        self.assertFalse((self.second/'state.enc').exists())

    def test_authenticated_marker_tampering(self):
        path=self.second/c.MARKER; data=json.loads(path.read_text()); data['payload']['previous']=42; path.write_text(json.dumps(data))
        with self.assertRaises(ValueError): c.verify_start(self.second,KEY,SECOND)

    def test_wrong_run_or_key_marker(self):
        with self.assertRaises(ValueError): c.verify_start(self.second,KEY,THIRD)
        with self.assertRaises(ValueError): c.verify_start(self.second,bytes(32),SECOND)

    def test_start_rejects_changed_restored_state(self):
        self.advance()
        with self.assertRaises(ValueError): c.verify_start(self.second,KEY,SECOND)

    def test_same_generation_replacement(self):
        p=self.second/'alert_state.json'; payload=encoded(1,{'zones':{'TEST|1h':'short'}})
        atomic_write(p,payload); atomic_write(backup_path(p),payload)
        with self.assertRaises(ValueError): c.verify_start(self.second,KEY,SECOND)

    def test_rollback_after_complete_rejected(self):
        p=self.second/'alert_state.json'; old=p.read_bytes(); c.begin_scanner(self.second,KEY,SECOND); self.advance(); self.complete()
        atomic_write(p,old); atomic_write(backup_path(p),old)
        with self.assertRaises(ValueError): self.seal()

    def test_forward_change_after_complete_rejected(self):
        c.begin_scanner(self.second,KEY,SECOND); self.complete(); self.advance()
        with self.assertRaises(ValueError): self.seal()

    def test_completion_wrong_marker_mac(self):
        c.begin_scanner(self.second,KEY,SECOND); self.complete(); path=self.second/c.COMPLETION; data=json.loads(path.read_text()); data['payload']['restore_mac']='bad'; path.write_text(json.dumps(data))
        with self.assertRaises(ValueError): self.seal()

    def test_missing_backup_refuses_seal(self):
        c.begin_scanner(self.second,KEY,SECOND); self.complete(); backup_path(self.second/'manual_state.json').unlink()
        with self.assertRaises(ValueError): self.seal()

    def test_newer_session_started_before_seal_rejected(self):
        c.begin_scanner(self.second,KEY,SECOND); self.complete(); self.api2.rows.append(row(THIRD))
        with self.assertRaises(ValueError): self.seal()

    def test_second_seal_and_restart_refused(self):
        c.begin_scanner(self.second,KEY,SECOND); self.complete(); self.seal()
        with self.assertRaises(ValueError): self.seal()
        with self.assertRaises(ValueError): c.verify_start(self.second,KEY,SECOND)

    def test_marker_symlink_rejected(self):
        p=self.second/c.MARKER; target=self.root/'target'; p.rename(target); p.symlink_to(target)
        with self.assertRaises(OSError): c.verify_start(self.second,KEY,SECOND)

    def test_marker_hardlink_rejected(self):
        os.link(self.second/c.MARKER,self.root/'hardlink')
        with self.assertRaises(ValueError): c.verify_start(self.second,KEY,SECOND)

    def test_production_cli_guard_before_scanner(self):
        self.advance()
        with patch.dict(os.environ,env(SECOND)),patch.object(s,'validate_config'),patch.object(s,'STATE_FILE',self.second/'alert_state.json'),patch.object(s,'MANUAL_STATE_FILE',self.second/'manual_state.json'),patch.object(s,'_run_session') as run:
            with self.assertRaises(ValueError): s.main()
            run.assert_not_called()

    def test_production_cli_creates_completion_only_on_clean_return(self):
        with patch.dict(os.environ,env(SECOND)),patch.object(s,'validate_config'),patch.object(s,'STATE_FILE',self.second/'alert_state.json'),patch.object(s,'MANUAL_STATE_FILE',self.second/'manual_state.json'),patch.object(s,'_run_session') as run:
            s.main(); run.assert_called_once()
        self.assertTrue((self.second/c.COMPLETION).is_file()); self.seal()

    def test_production_cli_failure_no_completion(self):
        with patch.dict(os.environ,env(SECOND)),patch.object(s,'validate_config'),patch.object(s,'STATE_FILE',self.second/'alert_state.json'),patch.object(s,'MANUAL_STATE_FILE',self.second/'manual_state.json'),patch.object(s,'_run_session',side_effect=RuntimeError('fixture')):
            with self.assertRaises(RuntimeError): s.main()
        self.assertFalse((self.second/c.COMPLETION).exists())
        with self.assertRaises(OSError): self.seal()

    def test_rehearsal_fixture_transfer(self):
        path=self.root/'fixture.enc'; produce(path); consume(path)
        self.assertLess(path.stat().st_size,16384)

    def test_rehearsal_tampered_ciphertext(self):
        path=self.root/'fixture.enc'; produce(path); data=bytearray(path.read_bytes()); data[-1]^=1; path.write_bytes(data)
        from cryptography.exceptions import InvalidTag
        with self.assertRaises(InvalidTag): consume(path)


    def test_cli_restore_uses_verified_context_and_lineage(self):
        target=self.root/'cli'; target.mkdir()
        with patch.dict(os.environ,dict(env(SECOND),BOOTSTRAP_STATE='false')),                 patch.object(h,'Path',side_effect=lambda p:target if p=='.' else Path(p)),                 patch.object(h,'Github',return_value=self.api2),patch('sys.argv',['session_state.py','restore']):
            h.main()
        c.verify_start(target,KEY,SECOND)
        self.assertEqual(c.read_lineage(target,KEY,SECOND)['previous'],101)

    def test_restore_across_proven_prescan_failure(self):
        target=self.root/'safe-skip'; target.mkdir()
        blob=(self.first/'state.enc').read_bytes(); api=FixtureAPI(THIRD,blob)
        row2=next(x for x in api.rows if x['run_number']==2); row2['conclusion']='failure'
        get=api.get
        job={'run_id':102,'run_attempt':1,'head_sha':SHA,'name':'scan','status':'completed',
             'steps':[{'name':'Run continuous REST scanner','status':'completed','conclusion':'skipped'}]}
        def metadata(path):
            if path=='/actions/runs/102/attempts/1/jobs?per_page=100': return {'total_count':1,'jobs':[job]}
            if path=='/actions/runs/101/artifacts?per_page=100': return {'total_count':1,'artifacts':[{'id':7,'name':c.ARTIFACT,'expired':False}]}
            return get(path)
        api.get=Mock(side_effect=metadata)
        proof=prep(target,api,THIRD)
        self.assertEqual((proof['previous'],proof['skipped']),(101,[102]))
        c.verify_start(target,KEY,THIRD)

    def test_corrupt_predecessor_never_bootstraps(self):
        target=self.root/'corrupt'; target.mkdir()
        blob=bytearray((self.first/'state.enc').read_bytes()); blob[-1]^=1
        from cryptography.exceptions import InvalidTag
        with self.assertRaises(InvalidTag): prep(target,FixtureAPI(SECOND,bytes(blob)),SECOND)
        self.assertEqual(list(target.iterdir()),[])

    def test_missing_predecessor_artifact_never_bootstraps(self):
        target=self.root/'missing'; target.mkdir(); api=FixtureAPI(SECOND,b'not used'); get=api.get
        api.get=Mock(side_effect=lambda p:{'total_count':0,'artifacts':[]} if '/artifacts?' in p else get(p))
        api.download=Mock()
        with self.assertRaises(ValueError): prep(target,api,SECOND)
        api.download.assert_not_called(); self.assertEqual(list(target.iterdir()),[])


    def test_started_marker_prevents_second_invocation_without_state_change(self):
        c.begin_scanner(self.second,KEY,SECOND)
        with self.assertRaisesRegex(ValueError,'already started'):
            c.begin_scanner(self.second,KEY,SECOND)
        self.assertFalse((self.second/c.COMPLETION).exists())

    def test_completion_without_start_proof_rejected(self):
        with self.assertRaises(OSError): self.complete()
        self.assertFalse((self.second/c.COMPLETION).exists())

    def test_tampered_start_marker_prevents_completion(self):
        c.begin_scanner(self.second,KEY,SECOND)
        p=self.second/c.STARTED; data=json.loads(p.read_text())
        data['payload']['restore_mac']='forged'; p.write_text(json.dumps(data))
        with self.assertRaises(ValueError): self.complete()

    def test_deleted_start_marker_after_completion_prevents_seal(self):
        c.begin_scanner(self.second,KEY,SECOND); self.complete()
        (self.second/c.STARTED).unlink()
        with self.assertRaises(OSError): self.seal()
        self.assertFalse((self.second/'state.enc').exists())

    def test_start_marker_symlink_rejected_without_writing_target(self):
        target=self.root/'unrelated'; target.write_text('fixture')
        (self.second/c.STARTED).symlink_to(target)
        with self.assertRaises(ValueError): c.begin_scanner(self.second,KEY,SECOND)
        self.assertEqual(target.read_text(),'fixture')

    def test_bootstrap_with_start_marker_refuses_seal(self):
        (self.first/'state.enc').unlink(); (self.first/c.STARTED).write_text('invalid')
        with self.assertRaises(ValueError): c.finish(self.first,self.api1,KEY,FIRST,seal_fn=h.seal)

    def test_scanner_failure_cannot_restart_same_workspace(self):
        with patch.dict(os.environ,env(SECOND)),patch.object(s,'validate_config'),patch.object(s,'STATE_FILE',self.second/'alert_state.json'),patch.object(s,'MANUAL_STATE_FILE',self.second/'manual_state.json'),patch.object(s,'_run_session',side_effect=RuntimeError('fixture')) as run:
            with self.assertRaises(RuntimeError): s.main()
            with self.assertRaisesRegex(ValueError,'already started'): s.main()
            run.assert_called_once()
        self.assertTrue((self.second/c.STARTED).exists())
        self.assertFalse((self.second/c.COMPLETION).exists())

    def test_start_write_failure_prevents_scanner_traffic(self):
        with patch.dict(os.environ,env(SECOND)),patch.object(s,'validate_config'),patch.object(s,'STATE_FILE',self.second/'alert_state.json'),patch.object(s,'MANUAL_STATE_FILE',self.second/'manual_state.json'),patch.object(s,'_run_session') as run,patch.object(c,'atomic_write',side_effect=OSError('fixture')):
            with self.assertRaises(OSError): s.main()
            run.assert_not_called()

class WorkflowTests(unittest.TestCase):
    def test_disabled_template_requires_explicit_gate(self):
        text=(Path(__file__).resolve().parents[1]/'docs/P16_production_scan.yml.disabled').read_text()
        self.assertIn("vars.SCANNER_PRODUCTION_APPROVED == 'true'",text)
        self.assertIn('SCANNER_CLOUD_HANDOFF: "true"',text)
        self.assertIn('python-version: "3.12.14"',text)
        self.assertFalse((Path(__file__).resolve().parents[1]/'.github/workflows/scan.yml').exists())

    def test_rehearsal_isolated_no_production_secrets(self):
        text=(Path(__file__).resolve().parents[1]/'.github/workflows/recovery-ci.yml').read_text()
        self.assertIn('needs: offline-tests',text)
        self.assertIn('retention-days: 1',text)
        # The benchmark adds a fourth isolated container invocation.
        # Verify every invocation individually; a count alone is insufficient.
        self.assertEqual(text.count('--network none'),4)
        runs=[]
        for line in text.splitlines():
            line=line.strip()
            if line.startswith('docker run '):
                runs.append(line)
            elif runs and runs[-1].endswith(chr(92)):
                runs[-1]=runs[-1][:-1]+' '+line
        self.assertEqual(len(runs),4)
        for run in runs:
            for flag in ('--network none','--read-only','--cap-drop ALL',
                         '--security-opt no-new-privileges','--user 65534:65534',
                         'dst=/workspace,readonly'):
                self.assertIn(flag,run)
            self.assertNotIn('--privileged',run)
            self.assertNotIn('docker.sock',run)
        self.assertEqual(sum('python -m tools.f54b_benchmark --repeats 2' in run
                             for run in runs),1)
        self.assertNotIn('secrets.',text)
        self.assertNotIn('scanner.py',text)
        self.assertNotIn('schedule:',text)


if __name__=='__main__': unittest.main()
