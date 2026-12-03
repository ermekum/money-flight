import os, re, secrets, hmac, time, uuid, hashlib
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from flask import Flask, request, session, jsonify, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

MAX_AMOUNT = 99999999999900  # integer tiyn; never float in the database
MAX_TX = 5000
MAX_TOTAL = 9_000_000_000_000_000
ROOT = Path(__file__).resolve().parent
app = Flask(__name__, static_folder='static', static_url_path='/static')
secret = os.environ.get('SECRET_KEY', '')
if len(secret) < 32:
    raise RuntimeError('Set SECRET_KEY to a random secret of at least 32 characters')
app.config.update(SECRET_KEY=secret, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE='Lax',
                  SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE','1') == '1',
                  PERMANENT_SESSION_LIFETIME=timedelta(days=7),
                  MAX_CONTENT_LENGTH=5_000_000)
if os.environ.get('TRUST_PROXY') == '1':
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
TZ = ZoneInfo(os.environ.get('APP_TIMEZONE','Asia/Almaty'))
HASH_METHOD = 'scrypt:32768:8:3'
DUMMY_HASH = generate_password_hash(secrets.token_hex(32), method=HASH_METHOD)

class BadInput(Exception): pass

def db():
    return psycopg.connect(os.environ['DATABASE_URL'], row_factory=dict_row, connect_timeout=5)

def init_db():
    with db() as c:
        c.execute((ROOT/'schema.sql').read_text())

def today(): return datetime.now(TZ).date()

def month_value(value):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9]{4}-(0[1-9]|1[0-2])',value):
        raise BadInput('Некорректный месяц.')
    try: result = date.fromisoformat(value+'-01')
    except ValueError: raise BadInput('Некорректный месяц.')
    if result.year < 1900 or result > today().replace(day=1):
        raise BadInput('Выберите текущий или прошедший месяц.')
    return result

def amount_value(value, minimum=1):
    if type(value) is not int or not minimum <= value <= MAX_AMOUNT:
        raise BadInput('Некорректная сумма.')
    return value

def tx_value(data, month):
    if not isinstance(data,dict): raise BadInput('Некорректная операция.')
    try: day = date.fromisoformat(data.get('date',''))
    except (ValueError,TypeError): raise BadInput('Некорректная дата.')
    if day.replace(day=1) != month or day > today(): raise BadInput('Дата должна быть в выбранном месяце и не позднее сегодня.')
    kind = data.get('kind')
    if kind not in ('income','expense'): raise BadInput('Некорректный тип операции.')
    desc = data.get('description','')
    if not isinstance(desc,str) or len(desc)>120 or '\x00' in desc: raise BadInput('Некорректное описание.')
    return day,kind,amount_value(data.get('amount')),desc.strip()

def payload():
    data = request.get_json(silent=True)
    if not isinstance(data,dict): raise BadInput('Ожидается JSON-объект.')
    return data

def csrf_token():
    if 'csrf' not in session: session['csrf'] = secrets.token_urlsafe(32)
    return session['csrf']

@app.before_request
def csrf_check():
    if request.path.startswith('/api/') and request.method not in ('GET','HEAD','OPTIONS'):
        token = session.get('csrf','')
        supplied = request.headers.get('X-CSRF-Token','')
        if not token or not supplied or not hmac.compare_digest(token.encode(), supplied.encode()):
            return jsonify(error='Сессия устарела. Обновите страницу.'),403

@app.after_request
def secure_headers(response):
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    if request.path.startswith('/api/') or request.path=='/': response.headers['Cache-Control']='no-store'
    if app.config['SESSION_COOKIE_SECURE']: response.headers['Strict-Transport-Security']='max-age=31536000'
    return response

@app.errorhandler(BadInput)
def bad_input(e): return jsonify(error=str(e)),400
@app.errorhandler(413)
def too_large(e): return jsonify(error='Файл или запрос слишком большой.'),413
@app.errorhandler(psycopg.Error)
def db_error(e):
    app.logger.error('Database error (%s)', type(e).__name__)
    return jsonify(error='База данных недоступна. Попробуйте позже.'),503


def auth_required(f):
    @wraps(f)
    def wrapped(*a,**kw):
        if not session.get('uid'): return jsonify(error='Войдите в аккаунт.'),401
        return f(session['uid'],*a,**kw)
    return wrapped

def rate_allowed(action, limit, seconds):
    ip = request.remote_addr or 'unknown'
    bucket = hmac.new(secret.encode(),(action+':'+ip).encode(),hashlib.sha256).hexdigest()
    now=int(time.time()); window=now//seconds*seconds
    with db() as c:
        c.execute('DELETE FROM auth_limits WHERE window_start < %s',(now-86400,))
        r=c.execute('INSERT INTO auth_limits(bucket,window_start,hits) VALUES(%s,%s,1) ON CONFLICT(bucket,window_start) DO UPDATE SET hits=auth_limits.hits+1 RETURNING hits',(bucket,window)).fetchone()
    return r['hits']<=limit

def credentials(data, registration=False):
    name=data.get('username'); password=data.get('password')
    if not isinstance(name,str) or not isinstance(password,str): raise BadInput('Укажите логин и пароль.')
    name=name.strip().lower()
    if not re.fullmatch(r'[a-z0-9_.-]{3,32}',name): raise BadInput('Логин: 3–32 символа, латиница, цифры, . _ -')
    if len(password)>128 or len(password)<(10 if registration else 1) or '\x00' in password:
        raise BadInput('Пароль: от 10 до 128 символов.' if registration else 'Неверный логин или пароль.')
    return name,password

def login_session(uid,username):
    session.clear(); session.permanent=True; session['uid']=uid; session['username']=username
    return jsonify(user=username,csrf=csrf_token(),today=today().isoformat())

@app.get('/')
def index(): return send_from_directory(ROOT/'static','index.html')
@app.get('/healthz')
def health():
    with db() as c: c.execute('SELECT 1')
    return jsonify(ok=True)
@app.get('/api/session')
def session_info(): return jsonify(user=session.get('username'),csrf=csrf_token(),today=today().isoformat())
@app.post('/api/register')
def register():
    if not rate_allowed('register',10,3600): return jsonify(error='Слишком много попыток. Повторите позже.'),429
    name,password=credentials(payload(),True)
    digest=generate_password_hash(password,method=HASH_METHOD,salt_length=16)
    with db() as c:
        row=c.execute('INSERT INTO users(username,password_hash) VALUES(%s,%s) ON CONFLICT(username) DO NOTHING RETURNING id',(name,digest)).fetchone()
    if not row: return jsonify(error='Логин уже занят.'),409
    return login_session(row['id'],name)
@app.post('/api/login')
def login():
    if not rate_allowed('login',30,900): return jsonify(error='Слишком много попыток. Повторите позже.'),429
    name,password=credentials(payload())
    with db() as c: row=c.execute('SELECT id,password_hash FROM users WHERE username=%s',(name,)).fetchone()
    ok=check_password_hash(row['password_hash'] if row else DUMMY_HASH,password)
    if not row or not ok: return jsonify(error='Неверный логин или пароль.'),401
    return login_session(row['id'],name)
@app.post('/api/logout')
def logout():
    session.clear(); return jsonify(user=None,csrf=csrf_token(),today=today().isoformat())


def lock_user(c,uid):
    if not c.execute('SELECT id FROM users WHERE id=%s FOR UPDATE',(uid,)).fetchone():
        raise BadInput('Аккаунт не найден.')
def ensure_month(c,uid,m):
    c.execute('INSERT INTO months(user_id,month) VALUES(%s,%s) ON CONFLICT DO NOTHING',(uid,m))
def book(c,uid,m):
    row=c.execute('SELECT opening_balance FROM months WHERE user_id=%s AND month=%s',(uid,m)).fetchone()
    rows=c.execute('SELECT id::text AS id,day::text AS date,kind,amount,description FROM transactions WHERE user_id=%s AND month=%s ORDER BY day,created_at,id',(uid,m)).fetchall()
    return dict(start=row['opening_balance'] if row else 0,tx=rows)

@app.get('/api/months/<month>')
@auth_required
def get_month(uid,month):
    m=month_value(month)
    with db() as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        return jsonify(book(c,uid,m))
@app.put('/api/months/<month>/start')
@auth_required
def set_start(uid,month):
    m=month_value(month); amount=amount_value(payload().get('start'),0)
    with db() as c:
        lock_user(c,uid); ensure_month(c,uid,m)
        if amount+sum(t['amount'] for t in book(c,uid,m)['tx'])>MAX_TOTAL: raise BadInput('Сумма операций слишком велика.')
        c.execute('UPDATE months SET opening_balance=%s WHERE user_id=%s AND month=%s',(amount,uid,m))
        return jsonify(book(c,uid,m))
@app.post('/api/months/<month>/transactions')
@auth_required
def add_tx(uid,month):
    m=month_value(month); day,kind,amount,desc=tx_value(payload(),m)
    with db() as c:
        lock_user(c,uid); ensure_month(c,uid,m)
        existing=book(c,uid,m)
        if existing['start']+amount+sum(t['amount'] for t in existing['tx'])>MAX_TOTAL: raise BadInput('Сумма операций слишком велика.')
        if len(existing['tx'])>=MAX_TX: raise BadInput('Лимит операций за месяц достигнут.')
        c.execute('INSERT INTO transactions(id,user_id,month,day,kind,amount,description) VALUES(%s,%s,%s,%s,%s,%s,%s)',(uuid.uuid4(),uid,m,day,kind,amount,desc))
        return jsonify(book(c,uid,m))
@app.delete('/api/months/<month>/transactions/<uuid:tid>')
@auth_required
def delete_tx(uid,month,tid):
    m=month_value(month)
    with db() as c:
        lock_user(c,uid)
        r=c.execute('DELETE FROM transactions WHERE user_id=%s AND month=%s AND id=%s',(uid,m,tid))
        if not r.rowcount: return jsonify(error='Операция не найдена.'),404
        return jsonify(book(c,uid,m))
@app.get('/api/months')
@auth_required
def history(uid):
    with db() as c:
        rows=c.execute('''SELECT to_char(m.month,'YYYY-MM') AS month, m.opening_balance AS start,
            COALESCE(SUM(t.amount) FILTER (WHERE t.kind='income'),0)::bigint AS income,
            COALESCE(SUM(t.amount) FILTER (WHERE t.kind='expense'),0)::bigint AS expense
            FROM months m LEFT JOIN transactions t ON t.user_id=m.user_id AND t.month=m.month
            WHERE m.user_id=%s GROUP BY m.month,m.opening_balance ORDER BY m.month DESC''',(uid,)).fetchall()
        return jsonify(rows)
@app.get('/api/export')
@auth_required
def export(uid):
    with db() as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        months=c.execute('SELECT month FROM months WHERE user_id=%s ORDER BY month',(uid,)).fetchall()
        return jsonify(version=1,months={r['month'].isoformat()[:7]:book(c,uid,r['month']) for r in months})
@app.post('/api/import')
@auth_required
def import_data(uid):
    data=payload(); months=data.get('months')
    if data.get('version')!=1 or not isinstance(months,dict) or len(months)>1200: raise BadInput('Неверный формат файла.')
    validated=[]; total=0
    for key,b in months.items():
        m=month_value(key)
        if not isinstance(b,dict) or not isinstance(b.get('tx'),list) or len(b['tx'])>MAX_TX: raise BadInput('Неверные данные месяца.')
        start=amount_value(b.get('start'),0); txs=[tx_value(t,m) for t in b['tx']]; total+=len(txs)
        if total>30000: raise BadInput('Слишком много операций для импорта.')
        if start+sum(t[2] for t in txs)>MAX_TOTAL: raise BadInput('Сумма операций слишком велика.')
        validated.append((m,start,txs))
    with db() as c:
        lock_user(c,uid)
        c.execute('DELETE FROM months WHERE user_id=%s',(uid,))
        for m,start,txs in validated:
            c.execute('INSERT INTO months(user_id,month,opening_balance) VALUES(%s,%s,%s)',(uid,m,start))
            if txs:
                with c.cursor() as cur:
                    cur.executemany('INSERT INTO transactions(id,user_id,month,day,kind,amount,description,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s,clock_timestamp())',[(uuid.uuid4(),uid,m,*t) for t in txs])
    return jsonify(ok=True)

if __name__=='__main__':
    import sys
    if sys.argv[1:]==['init-db']: init_db()
    else: app.run(host='127.0.0.1',port=8000,debug=False)
