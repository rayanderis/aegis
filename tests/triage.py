"""Aegis shadow classifier, offline extract of Round 13C. Uses synthetic fixtures only."""
import copy
import datetime

DATA = ('conn', 'dns', 'ssl', 'http', 'notice', 'weird')


def require(ok):
    if not ok:
        raise ValueError('invalid evidence')


def count(x):
    require(type(x) is int and x >= 0)
    return x


def timestamp(s):
    t = datetime.datetime.fromisoformat(s)
    require(t.tzinfo is not None)
    return t.timestamp()


def assess(e, now):
    age = now - timestamp(e['timestamp'])
    alerts = count(e['sampled_alert_count'])
    sev = [count(e['severity_counts'].get(str(i), 0)) for i in (1, 2, 3)]

    flags = []
    if not 0 <= age <= 180:
        flags.append('time')
    if e.get('sample_window_seconds') != 300:
        flags.append('window')
    for k in ('monitoring_interface_up', 'required_containers_ready'):
        if e.get(k) is not True:
            flags.append(k)
    for k in ('correlation_truncated', 'signature_enrichment_truncated'):
        if e.get(k) is not False:
            flags.append(k)
    for name in DATA:
        row = e['coverage'].get(name, {})
        for k in ('unavailable', 'bounded_read'):
            if row.get(k) is not False:
                flags.append(name + '.' + k)
    if sum(sev) != alerts or e.get('examined_alerts') != alerts:
        flags.append('counts')

    items = e['signatures']
    require(isinstance(items, list))
    ids = [count(i['sid']) for i in items]
    if len(ids) != len(set(ids)) or sum((count(i['sampled_alert_count']) for i in items)) != alerts:
        flags.append('signature_totals')
    if any((i.get('configured_revision_matches') is not True for i in items)):
        flags.append('revision')
    if any((count(i['sampled_alert_count']) == 0 for i in items)):
        flags.append('empty_signature')

    # This pattern alone cannot identify the source.
    ping = (
        ids == [2100366]
        and items[0].get('observed_revisions') == [8]
        and (items[0].get('configured_revision_matches') is True)
        and (items[0].get('correlation', {}).get('icmp_alerts') == alerts)
        and (items[0].get('correlation', {}).get('distinct_observed_endpoints') == 2)
    )
    if sev[0]:
        reason = 'P1'
    elif sev[1]:
        reason = 'P2'
    elif not alerts:
        reason = 'NO_SAMPLED_ALERTS'
    elif ping and alerts == 5 and (sev[2] == 5):
        reason = 'FIVE_PING_PATTERN'
    else:
        reason = 'OTHER_OR_UNVERIFIED'

    if reason in ('P1', 'P2', 'OTHER_OR_UNVERIFIED'):
        decision = 'REVIEW'
    elif flags:
        decision = 'HOLD'
    else:
        decision = 'OBSERVE'
    return dict(
        sample_utc=datetime.datetime.fromtimestamp(now - age, datetime.timezone.utc).isoformat(),
        age_s=round(age, 1),
        alerts=alerts,
        p1=sev[0],
        p2=sev[1],
        p3=sev[2],
        sids=ids[:30],
        decision=decision,
        reason=reason,
        gaps=flags,
        execution='NONE',
    )


def tests():
    now = 1798243200
    e = dict(
        timestamp=datetime.datetime.fromtimestamp(now, datetime.timezone.utc).isoformat(),
        sample_window_seconds=300,
        monitoring_interface_up=True,
        required_containers_ready=True,
        sampled_alert_count=5,
        examined_alerts=5,
        severity_counts={'1': 0, '2': 0, '3': 5},
        correlation_truncated=False,
        signature_enrichment_truncated=False,
        coverage={n: dict(unavailable=False, bounded_read=False) for n in DATA},
        signatures=[dict(
            sid=2100366,
            sampled_alert_count=5,
            configured_revision_matches=True,
            observed_revisions=[8],
            correlation=dict(icmp_alerts=5, distinct_observed_endpoints=2),
        )],
    )

    def test(label, out, mut=None, offset=0):
        x = copy.deepcopy(e)
        if mut:
            mut(x)
        a = assess(x, now + offset)
        require(a['decision'] == out and a['execution'] == 'NONE')
        print('PASS', label, out)

    test('five simulated pings', 'OBSERVE')
    test('quiet', 'OBSERVE', lambda x: x.update(sampled_alert_count=0, examined_alerts=0, severity_counts={}, signatures=[]))
    test('missing DNS', 'HOLD', lambda x: x['coverage']['dns'].update(unavailable=True))
    test('bounded', 'HOLD', lambda x: x['coverage']['conn'].update(bounded_read=True))
    test('expired', 'HOLD', offset=181)
    test('future', 'HOLD', offset=-5)
    test('truncated', 'HOLD', lambda x: x.update(correlation_truncated=True))
    test('counts', 'HOLD', lambda x: x.update(examined_alerts=4))
    test('revision', 'REVIEW', lambda x: x['signatures'][0].update(configured_revision_matches=False))
    test('unknown', 'REVIEW', lambda x: x['signatures'][0].update(sid=999999))
    test('P2', 'REVIEW', lambda x: x.update(severity_counts={'2': 5}))
    test('P1 with missing data', 'REVIEW', lambda x: x.update(severity_counts={'1': 5}, coverage={}))
    try:
        assess(dict(e, sampled_alert_count=-1), now)
    except ValueError:
        print('PASS invalid count rejected')
    else:
        raise RuntimeError('invalid count accepted')

if __name__ == '__main__':
    tests()
