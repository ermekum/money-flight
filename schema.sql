CREATE TABLE IF NOT EXISTS users (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 username varchar(32) UNIQUE NOT NULL,
 password_hash text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS months (
 user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 month date NOT NULL CHECK (EXTRACT(day FROM month)=1),
 opening_balance bigint NOT NULL DEFAULT 0 CHECK (opening_balance BETWEEN 0 AND 99999999999900),
 PRIMARY KEY(user_id,month)
);
CREATE TABLE IF NOT EXISTS transactions (
 id uuid PRIMARY KEY,
 user_id bigint NOT NULL,
 month date NOT NULL,
 day date NOT NULL CHECK (day >= month AND day < month + interval '1 month'),
 kind text NOT NULL CHECK (kind IN ('income','expense')),
 amount bigint NOT NULL CHECK (amount BETWEEN 1 AND 99999999999900),
 description varchar(120) NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(user_id,month) REFERENCES months(user_id,month) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS tx_user_month_day ON transactions(user_id,month,day,created_at,id);
CREATE TABLE IF NOT EXISTS auth_limits (
 bucket text NOT NULL, window_start bigint NOT NULL, hits integer NOT NULL,
 PRIMARY KEY(bucket,window_start)
);
