"""TG-Reader: business chat revision notifications."""
import difflib
import html
import json
import logging
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.fernet import Fernet

TTL = 24 * 60 * 60
REVOKE = '/tgreader_off'
ALLOWED = ['message', 'business_connection', 'business_message',
           'edited_business_message', 'deleted_business_messages']
LOG = logging.getLogger('tg-reader')


def load_env(path='.env'):
    if Path(path).exists():
        for line in Path(path).read_text().splitlines():
            if line.strip() and not line.lstrip().startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"\''))


def escape(s):
    return html.escape(str(s), quote=False)


def diff(old, new):
    """Return pairs of (text, changed) using words and punctuation as tokens."""
    a, b = [re.findall(r'\w+|\s+|[^\w\s]', x) for x in (old, new)]
    left, right = [], []
    for tag, i, j, k, l in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        left.append((''.join(a[i:j]), tag != 'equal'))
        right.append((''.join(b[k:l]), tag != 'equal'))
    return left, right


def parts(segments, limit=2800):
    """Split escaped HTML by visible UTF-16 length, preserving formatting."""
    result, current, count = [], [], 0
    for value, bold in segments:
        fragment = []
        for c in value:
            units = 2 if ord(c) > 0xffff else 1
            if count + units > limit:
                if fragment:
                    f = escape(''.join(fragment))
                    current.append(f'<b>{f}</b>' if bold else f)
                result.append(''.join(current))
                current, fragment, count = [], [], 0
            fragment.append(c)
            count += units
        if fragment:
            f = escape(''.join(fragment))
            current.append(f'<b>{f}</b>' if bold else f)
    if current:
        result.append(''.join(current))
    return result or ['<i>(пусто)</i>']


def plain_len(s):
    return len(s.encode('utf-16-le')) // 2


def edit_alert(chat, mid, old, new):
    head = f'✏️ <b>Сообщение изменено</b>\nЧат: {escape(chat)} • #{mid}\n'
    left, right = diff(old, new)
    a, b = parts(left), parts(right)
    if len(a) == len(b) == 1 and plain_len(old) + plain_len(new) < 2800:
        return [head + '\nБыло:\n' + a[0] + '\n\nСтало:\n' + b[0]]
    return [head + f'\n{label} ({i}/{len(p)}):\n' + chunk
            for label, p in [('Было', a), ('Стало', b)]
            for i, chunk in enumerate(p, 1)]


def delete_alert(chat, mid, content):
    p = parts([(content, False)])
    return [f'🗑 <b>Сообщение удалено</b>\nЧат: {escape(chat)} • #{mid}\n'
            f'Статус прочтения неизвестен.\n\nТекст ({i}/{len(p)}):\n{chunk}'
            for i, chunk in enumerate(p, 1)]


def chat_name(chat):
    return ((' '.join(str(chat.get(k, '')) for k in ('first_name', 'last_name')).strip())
            or chat.get('username') or str(chat['id']))[:120]


class ApiError(Exception):
    def __init__(self, code, retry=0):
        self.code, self.retry = code, retry
        super().__init__(f'Telegram API error {code}')


class Telegram:
    def __init__(self, token):
        self.base = 'https://api.telegram.org/bot' + token + '/'

    def call(self, method, **params):
        req = urllib.request.Request(self.base + method,
                                     data=json.dumps(params).encode(),
                                     headers={'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=40) as response:
                data = json.load(response)
        except urllib.error.HTTPError as err:
            try:
                data = json.load(err)
            except Exception:
                raise ApiError(err.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise ApiError(0) from None
        if not data.get('ok'):
            raise ApiError(data.get('error_code', 0), data.get('parameters', {}).get('retry_after', 0))
        return data.get('result')


class Reader:
    def __init__(self, db, key, owner, api, now=time.time):
        self.owner, self.api, self.now = owner, api, now
        self.box = Fernet(key)
        self.db = sqlite3.connect(db)
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS connections(id TEXT PRIMARY KEY, owner_chat INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS opted_out(peer INTEGER PRIMARY KEY);
        DROP TABLE IF EXISTS consent;
        CREATE TABLE IF NOT EXISTS messages(conn TEXT, peer INTEGER, mid INTEGER, original BLOB, content BLOB, expires INTEGER,
          PRIMARY KEY(conn,peer,mid));
        CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, conn TEXT, peer INTEGER,
          content BLOB NOT NULL, expires INTEGER NOT NULL);
        ''')

    def seal(self, text):
        return self.box.encrypt(text.encode())

    def open(self, cipher):
        return self.box.decrypt(cipher).decode()

    def setting(self, k, default='0'):
        row = self.db.execute('SELECT v FROM settings WHERE k=?', (k,)).fetchone()
        return row[0] if row else default

    def set(self, k, v):
        self.db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', (k, str(v)))

    def purge(self, conn=None, peer=None):
        for table in ('messages', 'outbox'):
            if conn is None:
                self.db.execute(f'DELETE FROM {table}')
            elif peer is None:
                self.db.execute(f'DELETE FROM {table} WHERE conn=?', (conn,))
            else:
                self.db.execute(f'DELETE FROM {table} WHERE conn=? AND peer=?', (conn, peer))

    def cleanup(self):
        for table in ('messages', 'outbox'):
            self.db.execute(f'DELETE FROM {table} WHERE expires<=?', (int(self.now()),))

    def queue(self, content, conn='', peer=0, expires=None):
        self.db.execute('INSERT INTO outbox(conn,peer,content,expires) VALUES(?,?,?,?)',
                        (conn, peer, self.seal(content), expires or int(self.now()) + TTL))

    def update_connection(self, connection):
        if connection.get('user', {}).get('id') != self.owner:
            return False
        conn = connection['id']
        if not connection.get('is_enabled'):
            self.purge(conn)
            self.db.execute('DELETE FROM connections WHERE id=?', (conn,))
            return False
        self.db.execute('INSERT OR REPLACE INTO connections VALUES(?,?)', (conn, connection['user_chat_id']))
        return True

    def connection(self, conn):
        if not conn:
            return False
        if self.db.execute('SELECT 1 FROM connections WHERE id=?', (conn,)).fetchone():
            return True
        try:
            connection = self.api.call('getBusinessConnection', business_connection_id=conn)
        except ApiError as error:
            if error.code not in (400, 403, 404):
                raise
            LOG.warning('Telegram Business connection unavailable (code %s)', error.code)
            return False
        return connection.get('id') == conn and self.update_connection(connection)

    def opted_out(self, peer):
        return bool(self.db.execute('SELECT 1 FROM opted_out WHERE peer=?', (peer,)).fetchone())

    def opt_out(self, peer):
        self.db.execute('INSERT OR IGNORE INTO opted_out VALUES(?)', (peer,))
        for table in ('messages', 'outbox'):
            self.db.execute(f'DELETE FROM {table} WHERE peer=?', (peer,))

    def command(self, msg):
        if msg.get('chat', {}).get('type') != 'private':
            return
        sender = msg.get('from', {}).get('id')
        command = msg.get('text', '').split('@', 1)[0].strip()
        if sender != self.owner:
            if sender is not None and command == REVOKE:
                self.opt_out(sender)
            return
        if command in ('/start', '/help'):
            self.queue('<b>TG-Reader</b>\nАрхив работает в чатах, выбранных в Telegram Business.\n'
                       'Перед включением сообщите собеседникам, что текст и подписи хранятся до 24 часов, '
                       'а при правках и удалении копии приходят вам и могут остаться в Telegram. '
                       'Для отказа: /tgreader_off в бизнес-чате или в личке с ботом.\n\n'
                       '/status — состояние\n/pause — остановить и очистить\n/resume — включить\n'
                       '/clear — удалить весь локальный архив')
        elif command == '/status':
            count = self.db.execute('SELECT COUNT(*) FROM opted_out').fetchone()[0]
            connected = self.db.execute('SELECT COUNT(*) FROM connections').fetchone()[0]
            self.queue(f'TG-Reader: {"пауза" if self.setting("archive_enabled") != "1" else "активен"}\n'
                       f'Подключений Telegram Business: {connected}\n'
                       f'Собеседников с отключённым архивом: {count}\nХранение: до 24 часов.\n'
                       'Статус прочтения недоступен.')
        elif command == '/pause':
            self.purge()
            self.set('archive_enabled', 0)
            self.queue('Архивирование остановлено, локальные данные очищены.')
        elif command == '/resume':
            self.set('archive_enabled', 1)
            self.queue('Архив включён для выбранных в Telegram Business чатов с учётом отказов.')
        elif command == '/clear':
            self.purge()
            self.queue('Локальные данные удалены. Уже доставленные уведомления могут остаться в Telegram.')

    def process(self, update):
        uid = int(update['update_id'])
        with self.db:
            if uid < int(self.setting('offset')):
                return
            self.cleanup()
            if 'business_connection' in update:
                self.update_connection(update['business_connection'])
            elif 'message' in update:
                self.command(update['message'])
            elif 'business_message' in update:
                self.incoming(update['business_message'], False)
            elif self.setting('archive_enabled') == '1':
                if 'edited_business_message' in update:
                    self.incoming(update['edited_business_message'], True)
                elif 'deleted_business_messages' in update:
                    self.deleted(update['deleted_business_messages'])
            self.set('offset', uid + 1)

    def incoming(self, msg, edited):
        conn = msg.get('business_connection_id')
        chat = msg.get('chat', {})
        peer = chat.get('id')
        if chat.get('type') != 'private' or peer is None:
            return
        if peer == self.owner or msg.get('from', {}).get('id') != peer:
            return
        text = msg.get('text', msg.get('caption'))
        if not isinstance(text, str):
            return  # no media downloads, no disappearing media
        if msg.get('has_protected_content') or msg.get('is_paid_post'):
            return
        if not edited and text.strip() == REVOKE:
            if self.connection(conn):
                self.opt_out(peer)
            return
        if self.setting('archive_enabled') != '1' or self.opted_out(peer) or not self.connection(conn):
            return
        mid = int(msg['message_id'])
        row = self.db.execute('SELECT content,expires,original FROM messages WHERE conn=? AND peer=? AND mid=?', (conn, peer, mid)).fetchone()
        if edited:
            if row:
                old, expires = self.open(row[0]), row[1]
                if old != text:
                    for item in edit_alert(chat_name(chat), mid, self.open(row[2]), text):
                        self.queue(item, conn, peer, expires)
                    self.db.execute('UPDATE messages SET content=? WHERE conn=? AND peer=? AND mid=?',
                                    (self.seal(text), conn, peer, mid))
            return  # no fabricated previous version, no archiving old-history edits
        self.db.execute('INSERT OR IGNORE INTO messages VALUES(?,?,?,?,?,?)',
                        (conn, peer, mid, self.seal(text), self.seal(text), int(self.now()) + TTL))

    def deleted(self, event):
        conn, chat = event.get('business_connection_id'), event.get('chat', {})
        peer = chat.get('id')
        if chat.get('type') != 'private' or peer is None or self.opted_out(peer) or not self.connection(conn):
            return
        for mid in event.get('message_ids', []):
            row = self.db.execute('SELECT content,expires FROM messages WHERE conn=? AND peer=? AND mid=?',
                                  (conn, peer, mid)).fetchone()
            if row:
                for item in delete_alert(chat_name(chat), mid, self.open(row[0])):
                    self.queue(item, conn, peer, row[1])
                self.db.execute('DELETE FROM messages WHERE conn=? AND peer=? AND mid=?', (conn, peer, mid))

    def flush(self):
        with self.db:
            self.cleanup()
        for id_, cipher in self.db.execute('SELECT id,content FROM outbox ORDER BY id LIMIT 30').fetchall():
            try:
                self.api.call('sendMessage', chat_id=self.owner, text=self.open(cipher), parse_mode='HTML',
                              link_preview_options={'is_disabled': True}, protect_content=True)
            except ApiError as e:
                LOG.warning('Notification not delivered (code %s); will retry', e.code)
                return max(3, e.retry)
            with self.db:
                self.db.execute('DELETE FROM outbox WHERE id=?', (id_,))
        return 0


def main():
    load_env()
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    token = os.environ['BOT_TOKEN']
    path = Path(os.environ.get('DB_PATH', 'data/tg-reader.sqlite3'))
    path.parent.mkdir(parents=True, exist_ok=True)
    api = Telegram(token)
    reader = Reader(str(path), os.environ['STORAGE_KEY'].encode(), int(os.environ['OWNER_ID']), api)
    LOG.info('TG-Reader started; message contents are never logged')
    while True:
        try:
            wait = reader.flush()
            updates = api.call('getUpdates', offset=int(reader.setting('offset')), timeout=20 if not wait else 1,
                               allowed_updates=ALLOWED)
            for update in updates:
                reader.process(update)
            wait = max(wait, reader.flush())
            if wait:
                time.sleep(min(wait, 60))
        except ApiError as e:
            LOG.warning('Polling error %s', e.code)
            time.sleep(max(5, min(e.retry, 60)))
        except KeyboardInterrupt:
            break
        except Exception as e:
            LOG.error('Stopped due to internal error: %s', type(e).__name__)
            raise SystemExit(1) from None


if __name__ == '__main__':
    main()
