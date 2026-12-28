"""Offline tests for the native task protocol. No browser client packages required."""

import json
import subprocess
import tempfile
import threading
import unittest
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from test_e2e_mcp import BIN, McpClient


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def page(self, body, status=200):
        content = ('<!doctype html><html><head><title>Catalog</title></head><body>'
                   + body + '</body></html>').encode()
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        self.server.visits.append(self.path)
        url = urlsplit(self.path)
        if url.path == '/results':
            query = escape(parse_qs(url.query)['q'][0])
            cards = '' if query == 'missing' else (
                '<article data-product-id="1">Laptop</article>'
                '<article itemscope itemtype="https://schema.org/Product">Monitor</article>')
            self.page(f'<h1>Results for {query}</h1>{cards}'
                      '<article data-product-id="3" style="display:none">Unavailable</article>')
        elif url.path == '/many':
            self.page(''.join(f'<p>സാധനം {i}</p><button>സാധനം {i}</button>' for i in range(100)))
        elif url.path == '/reorder':
            self.page("""
              <div id="fields"><input aria-label="City" name="city"></div>
              <input aria-label="Move" id="move">
              <script>document.getElementById('move').addEventListener('input', function() {
                document.getElementById('fields').innerHTML =
                  '<input aria-label="Country" name="country"><input aria-label="City" name="city">';
              });</script>""")
        elif url.path == '/long':
            self.page('<p>' + 'മലയാളം "quoted" ' * 900 + '</p>')
        elif url.path == '/dynamic':
            self.page("""<form id="f" method="get" action="/results">
              <input type="search" name="q" formmethod="get"></form>
              <script>document.getElementById("f").addEventListener("submit", function() {
                this.setAttribute("method", "post");
              });</script>""")
        elif url.path == '/post':
            self.page('<form method="post" action="/send"><input type="search" name="q">'
                      '<button>Submit</button></form>')
        elif url.path == '/error':
            self.page('<h1>Success</h1>', 503)
        else:
            self.page("""
              <form action="/results" method="get" aria-label="Catalog">
                <input type="search" name="q" aria-label="Search catalog">
                <button type="submit">Search</button>
              </form>
              <section aria-label="Billing"><input name="city" aria-label="City"></section>
              <section aria-label="Shipping"><input name="city" aria-label="City"></section>
              <input type="checkbox" aria-label="Express">
              <select aria-label="Size"><option value="s">Small</option><option value="l">Large</option></select>
              <input type="password" aria-label="Password">
              <button type="button">Nothing</button>
            """)

    def do_POST(self):
        self.server.visits.append(self.rfile.read(int(self.headers['Content-Length'])).decode())
        self.page('<h1>Sent</h1>')


class Tasks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = ThreadingHTTPServer(('127.0.0.1', 0), Site)
        cls.url = f'http://127.0.0.1:{cls.http.server_port}'
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()

    def setUp(self):
        self.http.visits = []
        self.client = self.connect()

    def connect(self, *args):
        client = McpClient(['--allow-localhost', '--agent-only', *args])
        self.addCleanup(client.close)
        return client

    def task(self, client=None, **payload):
        response = (client or self.client).call_tool('browser_task', payload)
        raw = response['content'][0]['text']
        data = json.loads(raw)
        self.assertEqual(bool(response.get('isError')), not data['ok'])
        self.assertEqual(data['tokens_used'], (len(raw.encode()) + 3) // 4)
        self.assertLessEqual(data['tokens_used'], payload.get('token_budget', 800))
        return data

    def cli(self, payload, *args):
        proc = subprocess.run([BIN, 'agent', '-', '--allow-localhost', *args],
                              input=json.dumps(payload), capture_output=True, text=True, timeout=15)
        self.assertIn(proc.returncode, (0, 2), proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(proc.returncode == 0, data['ok'])
        return data

    def test_agent_only(self):
        tools = self.client.rpc('tools/list')['result']['tools']
        self.assertEqual([t['name'] for t in tools], ['browser_task'])
        self.assertTrue(self.client.call_tool('browser_open', {'url': self.url})['isError'])
        self.assertFalse(self.http.visits)

    def test_search(self):
        r = self.task(url=self.url, action='search', query='Laptop', expect='product_results', token_budget=500)
        self.assertTrue(r['verified'], r)
        self.assertEqual(r['results'], 2)
        self.assertEqual(self.http.visits, ['/', '/results?q=Laptop'])
        r = self.task(url=self.url, action='search', query='missing', expect='product_results', timeout_ms=70)
        self.assertEqual(r['error'], 'expectation_failed')
        self.assertTrue(r['dispatched'])
        self.assertEqual(self.http.visits.count('/results?q=missing'), 1)

    def test_semantic_form(self):
        r = self.task(url=self.url, action='type', target={'name': 'city'}, value='Lisbon')
        self.assertEqual(r['error'], 'ambiguous_target')
        self.assertEqual(r['matches'], 2)
        r = self.task(tab_id=r['tab_id'], steps=[
            dict(action='type', target={'name': 'City', 'within': 'Shipping'}, value='Lisbon'),
            dict(action='check', target={'name': 'Express'}, value=True),
            dict(action='select', target={'name': 'Size'}, value='l'),
            dict(action='assert', expect={'role': 'textbox', 'name': 'City', 'count': 2}),
        ])
        self.assertTrue(r['verified'], r)
        self.assertEqual(r['completed'], 4)

    def test_stale(self):
        first = self.task(url=self.url)
        control = first['untrusted_page']['controls'][0]
        tab = first['tab_id']
        r = self.task(tab_id=tab, action='check', target={'name': 'Express'}, value=True)
        self.assertTrue(r['changed'], r)
        target = {'ref': control['ref'], 'state': first['state']}
        r = self.task(tab_id=tab, action='type', target=target, value='x')
        self.assertEqual(r['error'], 'stale_state')
        target['key'] = control['key']
        r = self.task(tab_id=tab, action='type', target=target, value='x')
        self.assertTrue(r['verified'], r)
        self.assertEqual(r['rebound'], 1)

    def test_rebound_on_reordered_dom(self):
        client = McpClient(['--allow-localhost'])
        self.addCleanup(client.close)
        first = self.task(client, url=self.url + '/reorder')
        city = first['untrusted_page']['controls'][0]
        tab = first['tab_id']
        moved = self.task(client, tab_id=tab, action='type', target={'name': 'Move'}, value='x')
        self.assertTrue(moved['ok'], moved)
        self.assertEqual(moved['untrusted_page']['controls'][0]['field'], 'country')
        target = dict(ref=city['ref'], key=city['key'], state=first['state'])
        result = self.task(client, tab_id=tab, action='type', target=target, value='Lisbon')
        self.assertEqual(result.get('rebound'), 1, result)
        self.assertTrue(result['verified'], result)
        expr = """JSON.stringify([document.querySelector('[name=country]').value,
                                  document.querySelector('[name=city]').value])"""
        values = client.call_tool('browser_eval', {'tab_id': tab, 'expression': expr})
        self.assertEqual(json.loads(values['content'][0]['text']), ['', 'Lisbon'])

    def test_budget(self):
        r = self.task(url=self.url + '/many', token_budget=128)
        self.assertTrue(r['truncated'])
        first = r['untrusted_page']['controls']
        self.assertEqual(r['next_offset'], len(first))
        r = self.task(tab_id=r['tab_id'], token_budget=128, offset=len(first))
        self.assertNotEqual(r['untrusted_page']['controls'][0]['key'], first[0]['key'])
        r = self.task(tab_id=r['tab_id'], token_budget=160, action='extract', format='text')
        self.assertIn('സാധനം', r['untrusted_page']['content'])
        self.assertTrue(r['untrusted_page']['content'].endswith('[/untrusted_web_content]'))

    def test_extract_pagination(self):
        r = self.task(url=self.url + '/many', token_budget=300, action='extract', format='text')
        self.assertIn('സാധനം 0', r['untrusted_page']['content'])
        more = self.task(tab_id=r['tab_id'], token_budget=300, action='extract',
                         format='text', offset=r['next_offset'])
        self.assertIn(f"സാധനം {r['next_offset']}", more['untrusted_page']['content'])
        r = self.task(url=self.url + '/long', token_budget=128, action='extract', format='text')
        self.assertIn('മലയാളം', r['untrusted_page']['content'])
        self.assertTrue(r['untrusted_page']['content'].endswith('[/untrusted_web_content]'))

    def test_failed_recipe(self):
        r = self.task(url=self.url, remember='bad', steps=[
            dict(action='assert', expect={'text': 'absent'}),
            dict(action='search', param='term'),
        ], params={'term': 'Never dispatched'})
        self.assertFalse(r['verified'])
        self.assertEqual(r['step'], 1)
        self.assertEqual(self.task(url=self.url, replay='bad')['error'], 'workflow_missing')
        self.assertEqual(self.http.visits, ['/'])

    def test_missing_target_and_tab_limit(self):
        client = self.connect('--max-tabs', '1')
        r = self.task(client, url=self.url, action='type', target={'field': 'missing'},
                      value='x', timeout_ms=0)
        self.assertEqual(r['error'], 'target_missing')
        self.assertEqual(self.task(client, url=self.url)['error'], 'resource_limit')
        self.assertTrue(self.task(client, tab_id=r['tab_id'], action='close')['closed'])
        self.assertTrue(self.task(client, url=self.url)['ok'])

    def test_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            flags = ['--agent-memory', directory]
            r = self.cli(dict(url=self.url, remember='lookup', params={'term': 'Notebook'}, steps=[
                dict(action='search', param='term', expect='product_results'),
                dict(action='assert', expect={'text': 'Results for', 'url_contains': '/results'}),
                dict(action='extract', format='text'),
            ]), *flags)
            self.assertTrue(r['verified'], r)
            recipe = Path(directory, 'default.lookup.task.json')
            self.assertEqual(recipe.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('Notebook', recipe.read_text())
            replay = dict(url=self.url, replay='lookup', params={'term': 'Phone'})
            r = self.cli(replay, *flags)
            self.assertTrue(r['verified'], r)
            self.assertIn('Phone', r['untrusted_page']['content'])
            replay['url'] = self.url.replace('127.0.0.1', 'localhost')
            self.assertEqual(self.cli(replay, *flags)['error'], 'origin_mismatch')
            self.assertEqual(len(self.http.visits), 4)

    def test_preflight(self):
        for bad in [dict(steps=[{'action': 'observe'}, {'action': 'click'}]),
                    dict(remember='bad', action='search', query='secret'),
                    dict(remember='../bad'), dict(approve=True), dict(token_budget=99999)]:
            self.assertEqual(self.task(url=self.url, **bad)['error'], 'invalid_task')
        self.assertFalse(self.http.visits)
        r = self.task(url=self.url + '/error', action='assert', expect={'text': 'Success'})
        self.assertEqual(r['error'], 'page_unavailable')

    def test_approvals(self):
        payload = dict(url=self.url + '/post', action='search', query='book', expect={'text': 'Sent'})
        r = self.task(**payload)
        self.assertEqual(r['error'], 'approval_required')
        self.assertEqual(self.http.visits, ['/post'])
        grant = '{origin}|{action}|{key}'.format(**r['approval'])
        client = self.connect('--agent-grant', grant)
        approved = self.task(client, **payload)
        self.assertTrue(approved['verified'], approved)
        self.assertEqual(self.task(client, **payload)['error'], 'approval_required')
        ro = self.connect('--agent-grant', grant, '--read-only')
        self.assertEqual(self.task(ro, **payload)['error'], 'read_only')
        self.assertEqual(self.http.visits.count('q=book'), 1)
        r = self.task(url=self.url, action='type', target={'name': 'Password'}, value='private')
        self.assertEqual(r['error'], 'approval_required')
        self.assertNotIn('private', str(r))

    def test_grant_expires_before_replay(self):
        payload = dict(url=self.url + '/post', action='search', param='term', params={'term': 'book'},
                       expect={'text': 'Sent'}, remember='post')
        denial = self.task(**payload)
        grant = '{origin}|{action}|{key}'.format(**denial['approval'])
        client = self.connect('--agent-grant', grant)
        self.assertTrue(self.task(client, **payload)['verified'])
        replay = self.task(client, url=payload['url'], replay='post', params={'term': 'phone'})
        self.assertEqual(replay['error'], 'approval_required')
        self.assertNotIn('q=phone', self.http.visits)

    def test_wait_and_assert(self):
        r = self.task(url=self.url, steps=[
            dict(action='wait', expect={'role': 'searchbox', 'count': 1}),
            dict(action='assert', expect={'changed': False}),
            dict(action='wait', expect={'text': 'missing'}),
        ], timeout_ms=35)
        self.assertEqual(r['error'], 'expectation_failed')
        self.assertEqual(r['completed'], 2)
        self.assertEqual(r['step'], 3)
        self.assertEqual(self.http.visits, ['/'])

    def test_dynamic_form(self):
        r = self.task(url=self.url + '/dynamic', action='search', query='book', timeout_ms=0)
        self.assertEqual(r.get('error'), 'form_changed', r)
        self.assertEqual(self.http.visits, ['/dynamic'])

    def test_click_noop(self):
        payload = dict(url=self.url, action='click', target={'name': 'Nothing'}, expect='changed', timeout_ms=0)
        r = self.task(**payload)
        grant = '{origin}|{action}|{key}'.format(**r['approval'])
        self.assertEqual(self.task(self.connect('--agent-grant', grant), **payload)['error'], 'expectation_failed')

    def test_isolation(self):
        r = self.task(url=self.url, session_id='one', remember='basic')
        self.assertTrue(r['ok'], r)
        tab = r['tab_id']
        self.assertEqual(self.task(tab_id=tab)['error'], 'tab_not_found')
        self.assertEqual(self.task(url=self.url, replay='basic')['error'], 'workflow_missing')
        self.assertTrue(self.task(tab_id=tab, session_id='one', replay='basic')['ok'])
        self.assertTrue(self.task(tab_id=tab, session_id='one', action='close')['closed'])
        self.assertEqual(self.task(tab_id=tab, session_id='one')['error'], 'tab_not_found')


if __name__ == '__main__':
    unittest.main()
