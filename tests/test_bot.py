import unittest
from cryptography.fernet import Fernet
from bot import Reader, TTL, diff, edit_alert, parts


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

    def owner_command(self, command):
        self.send('message', {'from': {'id': 1}, 'chat': {'id': 1, 'type': 'private'}, 'text': command})

    def test_requires_owner_to_enable_archive(self):
        self.send('message', {'from': {'id': 2}, 'chat': self.chat, 'text': '/resume'})
        self.message('private')
        self.delete(10)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.sent(), '')

    def test_edit_and_delete_without_confirmation_in_chat(self):
        self.owner_command('/resume')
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
        self.owner_command('/resume')
        self.message('secret')
        self.message('changed', edited=True)
        self.message('/tgreader_off', mid=2)
        self.delete(10)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.count('opted_out'), 1)
        self.assertNotIn('secret', self.sent())

    def test_expiry(self):
        self.owner_command('/resume')
        self.message('secret')
        self.clock += TTL + 1
        self.delete(10)
        self.assertEqual(self.count(), 0)
        self.assertNotIn('secret', self.sent())

    def test_protected_outgoing_and_unknown_edit(self):
        self.owner_command('/resume')
        self.message('protected', has_protected_content=True)
        self.message('out', sender=1)
        self.message('unknown', edited=True)
        self.assertEqual(self.count(), 0)

    def test_opt_out_while_paused_survives_resume_and_clear(self):
        self.message('/tgreader_off', mid=2)
        self.owner_command('/clear')
        self.owner_command('/resume')
        self.message('private')
        self.delete(10)
        self.assertEqual(self.count('opted_out'), 1)
        self.assertNotIn('private', self.sent())

    def test_direct_opt_out_purges_queued_edits(self):
        self.owner_command('/resume')
        self.message('private')
        self.message('changed', edited=True)
        self.send('message', {'from': {'id': 2}, 'chat': self.chat, 'text': '/tgreader_off'})
        self.message('more private text', mid=11)
        self.delete(10, 11)
        self.assertEqual(self.count(), 0)
        self.assertNotIn('private', self.sent())
        self.assertNotIn('changed', self.sent())

    def test_long_emoji_and_html(self):
        chunks = parts([('😀<&' * 3000, True)])
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(x.startswith('<b>') and x.endswith('</b>') for x in chunks))

    def test_dedup(self):
        self.owner_command('/resume')
        self.message('a')
        self.message('b', edited=True)
        self.r.process({'update_id': self.uid, 'edited_business_message': {'business_connection_id': 'c'}})
        self.assertEqual(self.count('outbox'), 2)


if __name__ == '__main__': unittest.main()
