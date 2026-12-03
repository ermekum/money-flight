"""Run against a disposable PostgreSQL database, never a production DB."""
import os, unittest, uuid
from datetime import date
os.environ.setdefault('SECRET_KEY','test-only-'+ 'x'*40)
os.environ.setdefault('COOKIE_SECURE','0')
from app import app, init_db, db, today, month_value, amount_value, tx_value, BadInput

class Validation(unittest.TestCase):
    def test_dates(self):
        self.assertEqual(month_value('2024-02'),date(2024,2,1))
        for value in ('2024-13','0000-01','2024-2',None,'9999-12'):
            with self.assertRaises(BadInput): month_value(value)
        self.assertEqual(tx_value(dict(date='2024-02-29',kind='expense',amount=1),date(2024,2,1))[0],date(2024,2,29))
        with self.assertRaises(BadInput): tx_value(dict(date='2023-02-29',kind='expense',amount=1),date(2023,2,1))
    def test_amount(self):
        for value in (True,-1,1.5,'1',None,10**16):
            with self.assertRaises(BadInput): amount_value(value)
        self.assertEqual(amount_value(0,0),0)

@unittest.skipUnless(os.environ.get('RUN_DB_TESTS')=='1','Set RUN_DB_TESTS=1 with disposable PostgreSQL')
class Integration(unittest.TestCase):
    def setUp(self):
        init_db(); self.names=[]; self.m=today().isoformat()[:7]; self.path='/api/months/'+self.m
    def tearDown(self):
        with db() as c:
            for name in self.names: c.execute('DELETE FROM users WHERE username=%s',(name,))
    def new_user(self):
        client=app.test_client(); name='test_'+uuid.uuid4().hex[:20]; self.names.append(name)
        csrf=client.get('/api/session').json['csrf']; password='test-password-123'
        result=client.post('/api/register',json=dict(username=name,password=password),headers={'X-CSRF-Token':csrf})
        self.assertEqual(result.status_code,200,result.json)
        with db() as c:
            digest=c.execute('SELECT password_hash FROM users WHERE username=%s',(name,)).fetchone()['password_hash']
        self.assertTrue(digest.startswith('scrypt:')); self.assertNotIn(password,digest)
        return client,{'X-CSRF-Token':result.json['csrf']},name,password
    def test_finances_and_isolation(self):
        a,ha,name,password=self.new_user(); b,hb,_,_=self.new_user()
        self.assertEqual(app.test_client().get(self.path).status_code,401)
        self.assertEqual(a.put(self.path+'/start',json={'start':10000}).status_code,403)
        self.assertEqual(a.put(self.path+'/start',json={'start':10000},headers=ha).status_code,200)
        r=a.post(self.path+'/transactions',json={'date':today().isoformat(),'kind':'expense','amount':2500,'description':'test'},headers=ha)
        self.assertEqual(r.status_code,200,r.json); tid=r.json['tx'][0]['id']
        self.assertEqual(b.get(self.path).json,{'start':0,'tx':[]})
        self.assertEqual(b.delete(self.path+'/transactions/'+tid,headers=hb).status_code,404)
        self.assertEqual(a.get('/api/months').json[0]['expense'],2500)
        self.assertEqual(a.post('/api/import',json={'version':1,'months':{self.m:{'start':-1,'tx':[]}}},headers=ha).status_code,400)
        self.assertEqual(len(a.get(self.path).json['tx']),1)
        self.assertEqual(a.post('/api/logout',headers=ha).status_code,200)
        self.assertEqual(a.get(self.path).status_code,401)
        csrf=a.get('/api/session').json['csrf']
        self.assertEqual(a.post('/api/login',json={'username':name,'password':password},headers={'X-CSRF-Token':csrf}).status_code,200)
        self.assertEqual(a.get(self.path).json['start'],10000)
        self.assertEqual(a.get('/api/export').json['months'][self.m]['tx'][0]['id'],tid)
