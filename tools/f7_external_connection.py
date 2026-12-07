"""Read-only actual external PostgreSQL connectivity gate. No scanner/Telegram.
Only dedicated approved Neon and Supabase PostgreSQL DSNs, supplied as secrets.
No SQL data mutation, no credential output, no local fixture fallback.
"""
import os
import sys
import time
import psycopg2
from psycopg2.extensions import parse_dsn

class ConfigurationError(ValueError):
    pass

def config(name,provider):
    raw=os.environ.get(name)
    if not raw:
        raise ConfigurationError('missing required secret: '+name)
    try:
        p=parse_dsn(raw)
    except Exception:
        raise ConfigurationError('invalid connection configuration: '+name) from None
    # Whitelist fields and explicit TLS certificate verification. Avoid libpq
    # service files, socket paths, address override, and alternate hosts.
    if set(p)-{'host','port','dbname','user','password','sslmode','channel_binding','connect_timeout'}:
        raise ConfigurationError('unsupported connection parameters: '+name)
    host=p.get('host','').lower()
    allowed=('.neon.tech',) if provider=='neon' else ('.supabase.co','.pooler.supabase.com')
    if not any(host.endswith(s) for s in allowed) or ',' in host or not p.get('dbname') or not p.get('user') or not p.get('password'):
        raise ConfigurationError('dedicated provider connection required: '+name)
    if p.get('port','5432')!='5432':
        raise ConfigurationError('direct or session-mode PostgreSQL port 5432 required: '+name)
    if p.get('sslmode','require') not in ('require','verify-ca','verify-full'):
        raise ConfigurationError('TLS configuration required: '+name)
    p.update(host=host,port='5432',sslmode='verify-full',
             sslrootcert='/etc/ssl/certs/ca-certificates.crt',connect_timeout=12,
             application_name='bingx_external_readonly_gate')
    return p

def check(label,kwargs):
    start=time.monotonic()
    db=psycopg2.connect(**kwargs)
    try:
        db.set_session(readonly=True,autocommit=False)
        with db.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout = '8s'")
            cur.execute("SELECT current_setting('server_version_num')::int, current_setting('transaction_read_only'), EXISTS(SELECT 1 FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl), clock_timestamp()")
            version,readonly,tls,stamp=cur.fetchone()
            if readonly!='on' or tls is not True or version<160000 or stamp is None:
                raise RuntimeError('server failed TLS/version/read-only checks')
            cur.execute("SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='f63_candidate')")
            schema=cur.fetchone()[0]
        db.rollback()
        print(label+' TLS=verified PostgreSQL='+str(version)+' read_only=true candidate_schema='+str(schema).lower()+' elapsed_ms='+str(round((time.monotonic()-start)*1000)),flush=True)
    finally:
        db.close()

def main():
    try:
        primary=config('F7_PRIMARY_DATABASE_URL','neon')
        archive=config('F7_ARCHIVE_DATABASE_URL','supabase')
    except ConfigurationError as exc:
        print('BLOCKED: '+str(exc),file=sys.stderr)
        return 2
    # Suppress provider exception details (may contain sensitive DSN data).
    for label,p in [('PRIMARY',primary),('ARCHIVE',archive)]:
        try: check(label,p)
        except Exception as exc:
            print(label+' FAILED: '+type(exc).__name__,file=sys.stderr)
            return 1
    print('EXTERNAL_CONNECTION_GATE_PASS; no data written; integration and recovery still require acceptance')
    return 0
if __name__=='__main__':
    sys.exit(main())
