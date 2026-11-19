import logging
import http.client as httplib
import os
import urllib.parse
from gevent.pywsgi import WSGIServer

LOGGER = logging.getLogger(__name__)
HANDLERS = {}
server_greenlet = None
LISTEN_IP = None
LISTEN_PORT = None


class _Field(object):
    """Minimal stand-in for ``cgi.FieldStorage`` (removed in Python 3.14).

    fqsocks only reads ``environ['REQUEST_ARGUMENTS'][name].value`` or
    iterates the keys, so this wraps ``urllib.parse.parse_qs`` to keep that
    contract.
    """

    def __init__(self, fp, environ, keep_blank_values=True):
        self._values = {}
        query_string = environ.get('QUERY_STRING', '')
        if query_string:
            self._parse(query_string, keep_blank_values)
        content_length = int(environ.get('CONTENT_LENGTH') or 0)
        if content_length > 0:
            body = fp.read(content_length)
            if isinstance(body, bytes):
                body = body.decode('latin-1', 'replace')
            self._parse(body, keep_blank_values)

    def _parse(self, data, keep_blank_values):
        parsed = urllib.parse.parse_qs(
            data, keep_blank_values=keep_blank_values, errors='replace')
        for key, values in parsed.items():
            if values:
                self._values[key] = values[0]

    def __getitem__(self, key):
        return _Value(self._values.get(key, ''))

    def keys(self):
        return self._values.keys()


class _Value(object):
    def __init__(self, value):
        self.value = value


def handle_request(environ, start_response):
    method = environ.get('REQUEST_METHOD')
    path = environ.get('PATH_INFO', '').strip('/')
    environ['REQUEST_ARGUMENTS'] = _Field(
        fp=environ['wsgi.input'],
        environ=environ,
        keep_blank_values=True)
    accept_language = environ.get('HTTP_ACCEPT_LANGUAGE', None)
    if accept_language and 'zh' in accept_language:
        environ['select_text'] = select_zh_text
    else:
        environ['select_text'] = select_en_text
    handler = HANDLERS.get((method, path))
    if handler:
        try:
            lines = handler(environ, lambda status, headers: start_response(get_http_response(status), headers))
        except:
            LOGGER.exception('failed to handle request: %s %s' % (method, path))
            raise
    else:
        start_response(get_http_response(httplib.NOT_FOUND), [('Content-Type', 'text/plain')])
        lines = []
    # handlers normally return a list of chunks, but a few return the whole
    # body as one str/bytes. Iterating that directly would yield ints (bytes
    # iteration) and gevent then fails with "object of type 'int' has no len()".
    if isinstance(lines, (bytes, str)):
        lines = [lines]
    for line in lines:
        if isinstance(line, str):
            line = line.encode('utf-8')
        yield line


def select_en_text(en_txt, zh_txt):
    return en_txt


def select_zh_text(en_txt, zh_txt):
    return zh_txt


def get_http_response(code):
    return '%s %s' % (code, httplib.responses[code])


def http_handler(method, url):
    def decorator(func):
        HANDLERS[(method, url)] = func
        return func

    return decorator


def serve_forever():
    try:
        server = WSGIServer((LISTEN_IP, LISTEN_PORT), handle_request)
        LOGGER.info('serving HTTP on port %s:%s...' % (LISTEN_IP, LISTEN_PORT))
    except:
        LOGGER.exception('failed to start HTTP server on port %s:%s' % (LISTEN_IP, LISTEN_PORT))
        os._exit(1)
    server.serve_forever()