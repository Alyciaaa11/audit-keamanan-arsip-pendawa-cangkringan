from datetime import date
from modules.analytics.document_security import summarize


def test_empty():
    assert all(x.empty for x in summarize([],[]))


def test_scope_period_and_risk():
    docs=[dict(id='a',name='A',integrity_status='Hash berbeda',sensitivity='Internal')]
    events=[dict(document_id=i,actor_role='security_analyst',action='verification',status='Hash berbeda',created_at=t) for i,t in [('a','2026-12-10T18:00:00Z'),('b','2026-12-10T18:00:00Z'),('a','2026-12-09T18:00:00Z')]]
    d,l,c,t,a,r=summarize(docs,events,date(2026,12,11),date(2026,12,11))
    assert len(d)==len(l)==len(c)==len(r)==1
    assert t.iloc[0,0]==1 and a.iloc[0,0]==1
    assert r.iloc[0]['Perhatian']=='Tinggi'
