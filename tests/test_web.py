"""Local web UI: bootstrap auth, zero mail creds, routing, integration, and security."""

import contextlib
import http.client
import io
import re
import threading
import urllib.parse
from unittest import mock

from fuck_data_brokers import cli, person, replies, storage, tracker, web

from .support import FdbCase


class WebUiTests(FdbCase):
    def start_server(self, idle_timeout=60.0):
        server = web.create_server(port=0, idle_timeout=idle_timeout)

        def run():
            while not server.stopped:
                server.handle_request()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()

        def stop():
            server.stopped = True
            thread.join(timeout=3)
            server.server_close()

        self.addCleanup(stop)
        return server, thread

    def request(self, port, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read().decode('utf-8', errors='replace')
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def auth_cookie(self, server):
        token = server.bootstrap_token
        status, headers, _ = self.request(server.port, 'GET', '/?auth=' + token)
        self.assertEqual(status, 303)
        self.assertEqual(headers.get('Location'), '/')
        cookie_hdr = headers.get('Set-Cookie', '')
        self.assertIn('HttpOnly', cookie_hdr)
        self.assertIn('SameSite=Strict', cookie_hdr)
        self.assertIn('Path=/', cookie_hdr)
        # Replaying the single-use bootstrap token must fail.
        replay_status, _, _ = self.request(server.port, 'GET', '/?auth=' + token)
        self.assertEqual(replay_status, 403)
        return cookie_hdr.split(';', 1)[0]

    def authed_get(self, server, cookie, path):
        return self.request(server.port, 'GET', path, headers={'Cookie': cookie})

    def post_form(self, server, cookie, path, fields, headers=None, follow=False):
        data = dict(fields)
        data.setdefault('csrf', server.csrf_token)
        encoded = urllib.parse.urlencode(data).encode('utf-8')
        req_headers = {'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': cookie}
        if headers:
            req_headers.update(headers)
        status, resp_headers, body = self.request(server.port, 'POST', path, body=encoded, headers=req_headers)
        if follow and status == 303 and resp_headers.get('Location'):
            return self.authed_get(server, cookie, resp_headers['Location'])
        return status, resp_headers, body

    def assert_strict_headers(self, headers):
        csp = headers.get('Content-Security-Policy', '')
        self.assertIn("default-src 'none'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn('unsafe-inline', csp)
        self.assertEqual(headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(headers.get('X-Frame-Options'), 'DENY')
        self.assertEqual(headers.get('Referrer-Policy'), 'no-referrer')
        self.assertEqual(headers.get('Cross-Origin-Resource-Policy'), 'same-origin')
        self.assertEqual(headers.get('Cross-Origin-Opener-Policy'), 'same-origin')

    def assert_no_inline_code(self, html_body):
        self.assertIsNone(re.search(r'\sstyle=', html_body, re.IGNORECASE))
        self.assertIsNone(re.search(r'\son[a-z]+=', html_body, re.IGNORECASE))
        for tag in re.findall(r'<script\b[^>]*>', html_body, re.IGNORECASE):
            self.assertIn('src="/app.js', tag)

    def test_unauthenticated_requests_are_rejected_and_bootstrap_is_single_use(self):
        self.person()
        storage.save(self.state)
        server, _ = self.start_server()

        for path in ('/', '/letters', '/style.css', '/app.js', '/?auth=wrong'):
            status, headers, _ = self.request(server.port, 'GET', path)
            self.assertEqual(status, 403, path)
            self.assert_strict_headers(headers)

        encoded = urllib.parse.urlencode({'csrf': server.csrf_token, 'limit': '1', 'accept_warning': '1'}).encode('utf-8')
        status, _, _ = self.request(server.port, 'POST', '/letters/prepare', body=encoded, headers={'Content-Type': 'application/x-www-form-urlencoded'})
        self.assertEqual(status, 403)

        cookie = self.auth_cookie(server)
        status, headers, body = self.authed_get(server, cookie, '/')
        self.assertEqual(status, 200)
        self.assertIn('Next actions', body)
        self.assert_strict_headers(headers)

    def test_ephemeral_ports_differ_by_default(self):
        first = web.create_server(port=0)
        self.addCleanup(first.server_close)
        second = web.create_server(port=0)
        self.addCleanup(second.server_close)
        self.assertEqual(first.server_address[0], '127.0.0.1')
        self.assertEqual(second.server_address[0], '127.0.0.1')
        self.assertNotEqual(first.port, second.port)

    def test_fresh_state_redirects_to_setup_and_serves_assets(self):
        server, _ = self.start_server()
        cookie = self.auth_cookie(server)

        status, headers, _ = self.authed_get(server, cookie, '/')
        self.assertEqual(status, 303)
        self.assertEqual(headers.get('Location'), '/setup')

        status, headers, body = self.authed_get(server, cookie, '/setup')
        self.assertEqual(status, 200)
        self.assertIn('Your details', body)
        self.assert_strict_headers(headers)
        self.assert_no_inline_code(body)

        status, headers, css = self.authed_get(server, cookie, '/style.css')
        self.assertEqual(status, 200)
        self.assertIn('text/css', headers.get('Content-Type', ''))
        self.assertIn(':root[data-theme="dark"]', css)
        self.assertIn('[data-contrast="high"]', css)

        status, headers, js = self.authed_get(server, cookie, '/app.js')
        self.assertEqual(status, 200)
        self.assertIn('javascript', headers.get('Content-Type', ''))
        self.assertIn('fdb-theme', js)
        self.assertIn('fdb-contrast', js)
        self.assertIn('keydown', js)

    def test_all_workflow_views_and_removed_credential_routes(self):
        self.person()
        tracker.accept_letters_warning(self.state)
        self.state['brokers']['me-form'] = {'name': 'Form Broker', 'email': '', 'website': 'https://form.example.com'}
        tracker.prepare(self.state, 1)
        tracker.prepare_forms(self.state, 1)
        storage.save(self.state)

        server, _ = self.start_server()
        cookie = self.auth_cookie(server)
        for path, expected in (
            ('/', 'Next actions'),
            ('/letters', 'Letters to send'),
            ('/forms', 'Forms to fill in'),
            ('/replies', 'Paste what a broker wrote back'),
            ('/ledger', 'A sent letter is not a deletion.'),
            ('/setup', 'Who gets letters'),
        ):
            status, headers, body = self.authed_get(server, cookie, path)
            self.assertEqual(status, 200, path)
            self.assertIn(expected, body, path)
            self.assertIn('href="/style.css?v=', body, path)
            self.assertIn('src="/app.js?v=', body, path)
            self.assertIn('id="theme-toggle" class="theme-toggle"', body, path)
            self.assertIn('id="contrast-toggle" class="theme-toggle"', body, path)
            self.assertIn('title="', body, path)
            self.assert_strict_headers(headers)
            self.assert_no_inline_code(body)
            ids = re.findall(r'\bid="([^"]+)"', body)
            self.assertEqual(len(ids), len(set(ids)), 'duplicate ids on ' + path)

        self.assertEqual(self.authed_get(server, cookie, '/does-not-exist')[0], 404)
        self.assertEqual(self.post_form(server, cookie, '/letters/send', {})[0], 404)
        self.assertEqual(self.post_form(server, cookie, '/replies/inbox', {})[0], 404)
        self.assertIn('progress-strip', self.authed_get(server, cookie, '/')[2])
        self.assertIn('What leaves your computer', self.authed_get(server, cookie, '/setup')[2])
        self.assertIn('History:', self.authed_get(server, cookie, '/letters')[2])
        self.assertIn('History:', self.authed_get(server, cookie, '/forms')[2])

    def test_setup_preserves_domains_and_redrafts_unsent_letters(self):
        person.set_profile(self.state, 'Avery Exampleton', 'avery@example.com', 'Sampleville', 'CA', 'USA', 'california', 'avery.old@example.com', True, 'optout.example.com', '')
        self.state['brokers']['ca-1'] = {'name': 'Broker One', 'email': 'privacy@broker1.example.com', 'website': 'https://broker1.example.com', 'source': 'California registry'}
        tracker.accept_letters_warning(self.state)
        draft = tracker.prepare(self.state, 1)[0]
        storage.save(self.state)

        server, _ = self.start_server()
        cookie = self.auth_cookie(server)
        status, _, body = self.post_form(server, cookie, '/setup', {
            'name': 'Jordan Exampleton',
            'email': 'jordan@example.com',
            'email2': 'jordan.old@example.com',
            'reply_only': '1',
            'place': 'colorado',
            'city': 'Sampleton',
            'alias_domain': 'evil.example.net',
            'own_domain': 'evil.example.net',
        }, follow=True)
        self.assertEqual(status, 200)
        self.assertIn('1 unsent letter rewritten.', body)
        loaded = storage.load()
        self.assertEqual(loaded['profile']['name'], 'Jordan Exampleton')
        self.assertEqual(loaded['profile']['alias_domain'], 'optout.example.com')
        self.assertNotIn('own_domain', loaded['profile'])
        self.assertIn('Jordan Exampleton', loaded['requests'][draft['ref']]['body'])

    def test_letters_forms_replies_and_ledger_integration(self):
        self.person()
        self.state['brokers']['me-form-a'] = {'name': 'Alpha Form', 'email': '', 'website': 'https://alpha.example.com'}
        self.state['brokers']['me-form-b'] = {'name': 'Beta Form', 'email': '', 'website': 'https://beta.example.com'}
        storage.save(self.state)

        server, _ = self.start_server()
        cookie = self.auth_cookie(server)

        # First-letter warning enforced.
        _, _, body = self.post_form(server, cookie, '/letters/prepare', {'limit': '2'}, follow=True)
        self.assertIn('Nothing was written.', body)
        _, _, body = self.post_form(server, cookie, '/letters/prepare', {'limit': '2', 'accept_warning': '1'}, follow=True)
        self.assertIn('Wrote 2 letters.', body)
        refs = sorted(storage.load()['requests'].keys())
        self.post_form(server, cookie, '/letters/sent', {'refs': refs[0]})
        self.assertEqual(storage.load()['requests'][refs[0]]['state'], 'sent')
        _, _, body = self.post_form(server, cookie, '/letters/skip', {'text': refs[1]}, follow=True)
        self.assertIn('Undo skip', body)
        skipped_name = storage.load()['brokers'][storage.load()['skip'][0]]['name']
        self.assertNotIn(refs[1], storage.load()['requests'])
        _, _, undo_body = self.post_form(server, cookie, '/brokers/skip', {'text': skipped_name, 'undo': '1', 'back': '/letters'}, follow=True)
        self.assertIn('Stopped skipping', undo_body)
        self.assertEqual(storage.load()['skip'], [])

        # Ledger stage filter returns only matching requests.
        _, _, wait_body = self.authed_get(server, cookie, '/ledger?stage=waiting')
        self.assertIn(refs[0], wait_body)
        _, _, closed_body = self.authed_get(server, cookie, '/ledger?stage=closed')
        self.assertIn('No matching requests.', closed_body)

        # Forms: prepare, ID wall, broken -> retry.
        _, _, body = self.post_form(server, cookie, '/forms/prepare', {'limit': '10'}, follow=True)
        self.assertIn('2 forms waiting for you.', body)
        loaded = storage.load()
        by_name = {loaded['brokers'][r['broker']]['name']: ref for ref, r in loaded['requests'].items()}
        self.post_form(server, cookie, '/forms/noid', {'ref': by_name['Alpha Form']})
        self.assertEqual(storage.load()['requests'][by_name['Alpha Form']]['state'], 'id_wall')
        self.post_form(server, cookie, '/forms/problem', {'ref': by_name['Beta Form'], 'reason': 'broken'})
        self.assertEqual(storage.load()['requests'][by_name['Beta Form']]['state'], 'form_blocked')
        self.post_form(server, cookie, '/forms/problem', {'ref': by_name['Beta Form'], 'reason': 'retry'})
        self.assertEqual(storage.load()['requests'][by_name['Beta Form']]['state'], 'draft')

        # Replies: candidate prompt, classification, teach, and broker ticket number.
        broker = storage.load()['brokers'][storage.load()['requests'][refs[0]]['broker']]
        status, _, body = self.post_form(server, cookie, '/replies/read', {'text': 'From: privacy@' + broker['email'].split('@')[1] + '\n\nPlease send your photo ID.'})
        self.assertEqual(status, 400)
        self.assertIn('Use ' + refs[0], body)
        status, _, body = self.post_form(server, cookie, '/replies/read', {'ref': refs[0], 'text': 'Please send a copy of your photo ID.'})
        self.assertEqual(status, 200)
        self.assertIn('wants_id', body)
        self.post_form(server, cookie, '/replies/teach', {'kind': 'done', 'phrase': 'all wiped clean now'})
        self.assertTrue(replies.share(storage.load()))
        self.post_form(server, cookie, '/ledger/theirs', {'ref': refs[0], 'number': 'CASE-9912'})
        self.assertEqual(storage.load()['requests'][refs[0]]['their_ref'], 'CASE-9912')

    def test_security_host_csrf_origin_content_type_and_size_checks(self):
        self.person()
        storage.save(self.state)
        server, _ = self.start_server()
        cookie = self.auth_cookie(server)

        self.assertEqual(self.request(server.port, 'GET', '/', headers={'Host': 'evil.example.com:' + str(server.port), 'Cookie': cookie})[0], 403)
        self.assertEqual(self.request(server.port, 'GET', '/', headers={'Host': '127.0.0.1:1', 'Cookie': cookie})[0], 403)
        self.assertEqual(self.post_form(server, cookie, '/letters/prepare', {'csrf': 'wrong', 'limit': '1'})[0], 403)
        self.assertEqual(self.post_form(server, cookie, '/letters/prepare', {'limit': '1'}, headers={'Origin': 'https://evil.example.com'})[0], 403)
        self.assertEqual(self.post_form(server, cookie, '/letters/prepare', {'limit': '1'}, headers={'Sec-Fetch-Site': 'cross-site'})[0], 403)
        self.assertEqual(self.post_form(server, cookie, '/letters/prepare', {'limit': '1'}, headers={'Content-Type': 'application/json'})[0], 415)
        self.assertEqual(self.post_form(server, cookie, '/letters/prepare', {'limit': '1'}, headers={'Transfer-Encoding': 'chunked'})[0], 400)
        self.assertEqual(self.request(server.port, 'POST', '/replies/read', body=b'x' * 10, headers={'Cookie': cookie, 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': str(web.MAX_BODY_BYTES + 1)})[0], 413)
        self.assertEqual(len(storage.load()['requests']), 0)

    def test_xss_escaping_and_safe_url_sanitization(self):
        self.assertEqual(web.safe_url('https://example.com/optout'), 'https://example.com/optout')
        self.assertEqual(web.safe_url('mailto:privacy@example.com?subject=hi'), 'mailto:privacy@example.com?subject=hi')
        for bad in ('javascript:alert(1)', 'data:text/html,<script>', 'file:///etc/passwd', '//evil.example.com', 'https://example.com\nX: y', 'https://a\\b'):
            self.assertEqual(web.safe_url(bad), '', bad)

        person.set_profile(self.state, 'Avery <script>alert(1)</script>', 'avery@example.com', '', '', '', 'california')
        self.state['brokers']['me-evil'] = {'name': '<script>alert("xss")</script>', 'email': 'privacy@broker.example.com', 'website': 'javascript:alert(1)'}
        self.state['brokers']['me-badform'] = {'name': 'Bad Form <img src=x onerror=alert(1)>', 'email': '', 'website': 'javascript:alert(2)'}
        tracker.accept_letters_warning(self.state)
        req = tracker.prepare(self.state, 1, match='xss')[0]
        self.state['requests'][req['ref']]['body'] = '"><img src=x onerror=alert(1)>'
        self.state['requests']['req-deadbeef'] = {'ref': 'req-deadbeef', 'broker': 'me-badform', 'law': 'ccpa', 'state': 'draft', 'via': 'form', 'subject': 's', 'body': '<svg onload=alert(1)>', 'sent_at': 0, 'due_at': 0, 'answers': []}
        storage.save(self.state)

        server, _ = self.start_server()
        cookie = self.auth_cookie(server)
        for path in ('/', '/letters', '/forms', '/ledger'):
            status, _, body = self.authed_get(server, cookie, path)
            self.assertEqual(status, 200, path)
            self.assertNotIn('<script>alert', body, path)
            self.assertNotIn('<img src=x onerror=', body, path)
            self.assertNotIn('<svg onload=', body, path)
            self.assertNotIn('href="javascript:', body.lower(), path)

    def test_quit_stops_server_cleanly(self):
        self.person()
        storage.save(self.state)
        server, thread = self.start_server()
        cookie = self.auth_cookie(server)
        status, _, body = self.post_form(server, cookie, '/quit', {})
        self.assertEqual(status, 200)
        self.assertIn('Stopped', body)
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())

    def test_cli_ui_subcommand_and_help(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.main(['ui', '--help'])
        self.assertEqual(stop.exception.code, 0)
        self.assertIn('--port', out.getvalue())
        self.assertIn('--no-browser', out.getvalue())

        with mock.patch.object(web, 'serve', return_value=0) as serve_mock, mock.patch.object(storage, 'one_at_a_time') as lock_mock:
            self.assertEqual(cli.main(['ui', '--port', '9001', '--no-browser']), 0)
        serve_mock.assert_called_once_with(port=9001, open_browser=False)
        lock_mock.assert_not_called()
