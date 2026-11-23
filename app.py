"""EmailShield web UI and JSON API (local by default; configurable for hosting)."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from emailshield import analyze_email
from emailshield.model import model_info
from emailshield.parsing import MAX_EMAIL_BYTES

ROOT = Path(__file__).resolve().parent
PUBLIC = {
    '/': (ROOT / 'index.html', 'text/html; charset=utf-8'),
    '/static/app.js': (ROOT / 'static' / 'app.js', 'text/javascript; charset=utf-8'),
    '/static/style.css': (ROOT / 'static' / 'style.css', 'text/css; charset=utf-8'),
}
SAMPLE_NAMES = ('legitimate', 'spam', 'phishing')
MAX_REQUEST_BYTES = MAX_EMAIL_BYTES * 2  # JSON has additional escaping/formatting bytes.

class Handler(BaseHTTPRequestHandler):
    server_version = 'EmailShield/2.0'

    def _write(self, status: int, payload: bytes, mime: str):
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy',
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(payload)

    def _json(self, status: int, value):
        self._write(status, json.dumps(value, ensure_ascii=False).encode('utf-8'),
                    'application/json; charset=utf-8')

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == '/api/health':
            return self._json(200, {'status': 'ok', 'version': '2.0', 'mode': 'offline',
                                    'model': model_info(), 'sample_count': len(SAMPLE_NAMES)})
        if path.startswith('/api/sample/'):
            name = path.rsplit('/', 1)[-1]
            if name not in SAMPLE_NAMES:
                return self._json(404, {'error': 'Sample not found.'})
            return self._json(200, {'name': name,
                                    'email': (ROOT / 'samples' / (name + '.eml')).read_text(encoding='utf-8')})
        if path in PUBLIC:
            file, mime = PUBLIC[path]
            return self._write(200, file.read_bytes(), mime)
        return self._json(404, {'error': 'Not found.'})

    def do_POST(self):
        path = urlsplit(self.path).path
        if path != '/api/analyze':
            return self._json(404, {'error': 'Not found.'})
        # Allow only same-origin browser requests, including the public Render hostname.
        # This keeps cross-origin webpages from calling the analysis endpoint.
        origin = self.headers.get('Origin', '')
        if origin:
            parsed = urlsplit(origin)
            request_host = self.headers.get('Host', '')
            if parsed.scheme not in ('http', 'https') or parsed.netloc.lower() != request_host.lower():
                return self._json(403, {'error': 'Requests must originate from the EmailShield website.'})
        if not self.headers.get('Content-Type', '').lower().startswith('application/json'):
            return self._json(415, {'error': 'Send a JSON request containing an email string.'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
        except (TypeError, ValueError):
            return self._json(400, {'error': 'Invalid Content-Length header.'})
        if size <= 0 or size > MAX_REQUEST_BYTES:
            return self._json(413, {'error': 'Request is empty or too large (limit 256 KB email). '})
        try:
            data = json.loads(self.rfile.read(size))
        except (json.JSONDecodeError, UnicodeError):
            return self._json(400, {'error': 'Invalid JSON supplied.'})
        if not isinstance(data, dict) or not isinstance(data.get('email'), str):
            return self._json(400, {'error': 'The JSON request needs an email string.'})
        try:
            result = analyze_email(data['email'])
        except (ValueError, UnicodeError) as exc:
            return self._json(400, {'error': str(exc)})
        return self._json(200, result)


def main():
    import argparse
    parser = argparse.ArgumentParser(description='EmailShield web application')
    parser.add_argument('--host', default='127.0.0.1', help='Server bind address (default: localhost)')
    parser.add_argument('--port', type=int, default=int(os.environ.get('PORT', '8765')))
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error('Port must be between 1024 and 65535.')
    try:
        server = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as exc:
        raise SystemExit(f'Cannot start server on port {args.port}: {exc}') from exc
    local_host = '127.0.0.1' if args.host == '0.0.0.0' else args.host
    print(f'EmailShield is listening at http://{local_host}:{args.port}/', flush=True)
    print('Emails are analyzed in memory and not saved by the app.', flush=True)
    print('Press Ctrl+C to stop.', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nStopping EmailShield…', flush=True)
    finally:
        server.server_close()

if __name__ == '__main__':
    main()
