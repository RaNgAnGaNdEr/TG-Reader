import unittest
from cryptography.fernet import Fernet
from bot import Reader, CONSENT, TTL, diff, edit_alert, parts


class FakeAPI:
    def __init__(self): self.calls = []
    def call(self, method, **kwargs): self.calls.append((method, kwargs))


class TestReader(unittest.TestCase):
    def setUp(self):
        self.clock = 100000
        self.api = FakeAPI()
        self.r = Reader(':memory:', Fernet.generate_key(), 1, self.api, lambda: self.clock)
        self.uid = 0
        self.chat = {'id': 2, 'type': 'private', 'first_name': '<Test>'}
        self.send('business_connection', {'id': 'c', 'user': {'id': 1}, 'user_chat_id': 1, 'is_enabled': True})

    def send(self, key, payload):
        self.uid += 1
        self.r.process({'update_id': self.uid, key: payload})

    def message(self, text, mid=10, edited=False, sender=2, **extra):
        self.send('edited_business_message' if edited else 'business_message', {
            'business_connection_id': 'c', 'chat': self.chat, 'from': {'id': sender},
            'message_id': mid, 'text': text, **extra})

    def delete(self, *mids):
        self.send('deleted_business_messages', {'business_connection_id': 'c', 'chat': self.chat, 'message_ids': mids})

    def count(self, table='messages'):
        return self.r.db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]

    def sent(self):
        self.r.flush()
        return '\n'.join(x[1]['text'] for x in self.api.calls)

    def test_no_consent_no_archive(self):
        self.message('private')
        self.delete(10)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.sent(), '')

    def test_edit_and_delete_with_consent(self):
        self.message(CONSENT, mid=1)
        self.message('Встреча в понедельник <3')
        self.message('Встреча в пятницу <3', edited=True)
        self.message('Встреча в субботу <3', edited=True)
        self.delete(10)
        output = self.sent()
        self.assertIn('<b>понедельник</b>', output)
        self.assertIn('<b>пятницу</b>', output)
        self.assertIn('<b>субботу</b>', output)
        self.assertIn('Встреча в субботу &lt;3', output)
        self.assertIn('&lt;Test&gt;', output)
        self.assertEqual(self.count(), 0)
        self.assertTrue(all(x[0]=='sendMessage' and x[1]['chat_id']==1 for x in self.api.calls))

    def test_revoke_purges(self):
        self.message(CONSENT, mid=1)
        self.message('secret')
        self.message('changed', edited=True)
        self.message('/tgreader_off', mid=2)
        self.delete(10)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.count('consent'), 0)
        self.assertNotIn('secret', self.sent())

    def test_expiry(self):
        self.message(CONSENT, mid=1)
        self.message('secret')
        self.clock += TTL + 1
        self.delete(10)
        self.assertEqual(self.count(), 0)
        self.assertNotIn('secret', self.sent())

    def test_protected_outgoing_and_unknown_edit(self):
        self.message(CONSENT, mid=1)
        self.message('protected', has_protected_content=True)
        self.message('out', sender=1)
        self.message('unknown', edited=True)
        self.assertEqual(self.count(), 0)

    def test_remove_consent_message(self):
        self.message(CONSENT, mid=1)
        self.message('private')
        self.delete(1, 10)
        self.assertEqual(self.count('consent'), 0)
        self.assertNotIn('private', self.sent())

    def test_long_emoji_and_html(self):
        chunks = parts([('😀<&' * 3000, True)])
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(x.startswith('<b>') and x.endswith('</b>') for x in chunks))

    def test_dedup(self):
        self.message(CONSENT, mid=1)
        self.message('a')
        self.message('b', edited=True)
        self.r.process({'update_id': self.uid, 'edited_business_message': {'business_connection_id': 'c'}})
        self.assertEqual(self.count('outbox'), 2)


if __name__ == '__main__': unittest.main()
