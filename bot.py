"""TG-Reader: consent-based business chat revision notifications."""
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
CONSENT = ('Согласен на хранение моих сообщений в TG-Reader до 24 часов '
           'и отправку владельцу копий при правках и удалении; '
           'уведомления могут остаться у получателя.')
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
        CREATE TABLE IF NOT EXISTS consent(conn TEXT, peer INTEGER, since INTEGER, consent_mid INTEGER, PRIMARY KEY(conn,peer));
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
        for table in ('consent', 'messages', 'outbox'):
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

    def connection(self, conn):
        return bool(self.db.execute('SELECT 1 FROM connections WHERE id=?', (conn,)).fetchone())

    def permitted(self, conn, peer):
        return bool(self.db.execute('SELECT 1 FROM consent WHERE conn=? AND peer=?', (conn, peer)).fetchone())

    def command(self, msg):
        if msg.get('from', {}).get('id') != self.owner or msg.get('chat', {}).get('type') != 'private':
            return
        command = msg.get('text', '').split('@', 1)[0].strip()
        if command in ('/start', '/help'):
            self.queue('<b>TG-Reader</b>\nАрхив только по явному согласию собеседника.\n'
                       '/status — состояние\n/pause — остановить и очистить\n/resume — включить\n'
                       '/clear — удалить весь локальный архив и согласия\n\n'
                       'Чтобы включить архив для собеседника, объясните условия и попросите его '
                       'отправить в обычном бизнес-чате точную фразу:\n\n' + escape(CONSENT) +
                       '\n\nОтзыв согласия: ' + escape(REVOKE))
        elif command == '/status':
            count = self.db.execute('SELECT COUNT(*) FROM consent').fetchone()[0]
            self.queue(f'TG-Reader: {"пауза" if self.setting("paused") == "1" else "активен"}\n'
                       f'Чатов с согласием: {count}\nХранение: до 24 часов.\n'
                       'Статус прочтения недоступен.')
        elif command == '/pause':
            self.purge(); self.set('paused', 1); self.queue('Архивирование остановлено, локальные данные очищены.')
        elif command == '/resume':
            self.set('paused', 0); self.queue('Включено. Для каждого чата необходимо новое согласие.')
        elif command == '/clear':
            self.purge(); self.queue('Локальные данные и согласия удалены. Уже доставленные уведомления могут остаться в Telegram.')

    def process(self, update):
        uid = int(update['update_id'])
        with self.db:
            if uid < int(self.setting('offset')):
                return
            self.cleanup()
            if 'business_connection' in update:
                c = update['business_connection']
                if c.get('user', {}).get('id') == self.owner:
                    if c.get('is_enabled'):
                        self.db.execute('INSERT OR REPLACE INTO connections VALUES(?,?)', (c['id'], c['user_chat_id']))
                    else:
                        self.purge(c['id']); self.db.execute('DELETE FROM connections WHERE id=?', (c['id'],))
            elif 'message' in update:
                self.command(update['message'])
            elif self.setting('paused') != '1':
                if 'business_message' in update:
                    self.incoming(update['business_message'], False)
                elif 'edited_business_message' in update:
                    self.incoming(update['edited_business_message'], True)
                elif 'deleted_business_messages' in update:
                    self.deleted(update['deleted_business_messages'])
            self.set('offset', uid + 1)

    def incoming(self, msg, edited):
        conn = msg.get('business_connection_id')
        chat = msg.get('chat', {})
        peer = chat.get('id')
        if not conn or not self.connection(conn) or chat.get('type') != 'private':
            return
        if peer == self.owner or msg.get('from', {}).get('id') != peer:
            return
        text = msg.get('text', msg.get('caption'))
        if not isinstance(text, str):
            return  # no media downloads, no disappearing media
        if msg.get('has_protected_content') or msg.get('is_paid_post'):
            return
        consent_row = self.db.execute('SELECT consent_mid FROM consent WHERE conn=? AND peer=?', (conn, peer)).fetchone()
        if edited and consent_row and consent_row[0] == msg.get('message_id') and text.strip() != CONSENT:
            self.purge(conn, peer)
            self.queue('Сообщение с согласием изменено. Архив этого чата отключён и очищен.')
            return
        if text.strip() == REVOKE:
            self.purge(conn, peer)
            self.queue('Собеседник отозвал согласие. Локальный архив этого чата удалён.')
            return
        if text.strip() == CONSENT and not edited:
            self.db.execute('INSERT OR IGNORE INTO consent VALUES(?,?,?,?)', (conn, peer, int(self.now()), int(msg['message_id'])))
            self.queue(f'Получено явное согласие: {escape(chat_name(chat))}. Архив включён.', conn, peer)
            return
        if not self.permitted(conn, peer):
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
        if not self.connection(conn) or not self.permitted(conn, peer):
            return
        consent = self.db.execute('SELECT consent_mid FROM consent WHERE conn=? AND peer=?', (conn, peer)).fetchone()
        if consent and consent[0] in event.get('message_ids', []):
            self.purge(conn, peer)
            self.queue('Сообщение с согласием удалено. Архив этого чата отключён и очищен.')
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
