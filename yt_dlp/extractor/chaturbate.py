import base64
import contextlib
import hmac
import http.server
import posixpath
import re
import secrets
import threading
import urllib.parse

from .common import InfoExtractor
from ..networking import Request
from ..networking.exceptions import HTTPError, RequestError
from ..utils import (
    ExtractorError,
    lowercase_escape,
    url_or_none,
    urlencode_postdata,
)


class _HLSRelay:
    """
    Loopback HTTP server that fetches HLS resources using yt-dlp's own networking stack

    Chaturbate's CDN rejects TLS handshakes that lack the ALPN extension, which ffmpeg
    does not send. Because the streams are live, ffmpeg has to keep re-fetching the media
    playlist and the new segments, so a one-off pre-downloaded playlist would go stale.
    Instead, ffmpeg is pointed at this relay: every playlist or segment it requests is
    fetched here with yt-dlp's (ALPN-capable) request handlers, and playlists are rewritten
    so that all of their URIs lead back through the relay.
    """

    def __init__(self, ydl):
        self._ydl = ydl
        self._token = secrets.token_urlsafe(16)
        # The CDN also rejects non-browser TLS fingerprints (403), so impersonate if possible
        self._impersonate_target = ydl._parse_impersonate_targets(True)[0]
        relay = self

        class Handler(http.server.BaseHTTPRequestHandler):
            # HTTP/1.0: connection is closed after each response, so streamed
            # bodies without Content-Length are properly delimited
            def do_GET(self):
                # Ignore ffmpeg closing the connection early
                with contextlib.suppress(BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    relay._handle(self)

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass

        self._server = Server(('127.0.0.1', 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True, name='ChaturbateHLSRelay').start()

    def url_for(self, url):
        encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
        # Keep the original file name; ffmpeg's HLS demuxer checks segment extensions
        name = posixpath.basename(urllib.parse.urlparse(url).path) or 'index'
        return f'http://127.0.0.1:{self._server.server_address[1]}/{self._token}/{encoded}/{name}'

    def _rewrite_playlist(self, playlist, base_url):
        def rewrite_uri(uri):
            return self.url_for(urllib.parse.urljoin(base_url, uri))

        lines = []
        for line in playlist.splitlines():
            if line.startswith('#'):
                line = re.sub(r'URI="([^"]+)"', lambda m: f'URI="{rewrite_uri(m.group(1))}"', line)
            elif line.strip():
                line = rewrite_uri(line.strip())
            lines.append(line)
        return '\n'.join(lines) + '\n'

    def _handle(self, handler):
        parts = handler.path.partition('?')[0].split('/')
        if len(parts) < 4 or not hmac.compare_digest(parts[1], self._token):
            return handler.send_error(403)
        try:
            url = base64.urlsafe_b64decode(parts[2] + '=' * (-len(parts[2]) % 4)).decode()
        except ValueError:
            return handler.send_error(400)
        if not re.match(r'https?://', url):
            return handler.send_error(400)

        headers = {}
        if handler.headers.get('Range'):
            headers['Range'] = handler.headers['Range']
        try:
            try:
                extensions = {'impersonate': self._impersonate_target} if self._impersonate_target else {}
                response = self._ydl.urlopen(Request(url, headers=headers, extensions=extensions))
            except HTTPError as e:
                response = e.response  # pass upstream errors (e.g. 404 for expired segments) through
        except RequestError as e:
            return handler.send_error(502, explain=str(e))

        try:
            content_type = response.headers.get('Content-Type') or ''
            if '.m3u' in parts[3].lower() or 'mpegurl' in content_type.lower():
                body = response.read()
                if body.lstrip().startswith(b'#EXTM3U'):
                    body = self._rewrite_playlist(body.decode(errors='replace'), response.url).encode()
                handler.send_response(response.status)
                handler.send_header('Content-Type', content_type or 'application/vnd.apple.mpegurl')
                handler.send_header('Content-Length', str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)
                return

            handler.send_response(response.status)
            for name in ('Content-Type', 'Content-Range', 'Accept-Ranges'):
                if value := response.headers.get(name):
                    handler.send_header(name, value)
            # Content-Length would be wrong if the body was transparently decompressed
            if not response.headers.get('Content-Encoding') and response.headers.get('Content-Length'):
                handler.send_header('Content-Length', response.headers['Content-Length'])
            handler.end_headers()
            while chunk := response.read(1 << 16):
                handler.wfile.write(chunk)
        finally:
            response.close()


class ChaturbateIE(InfoExtractor):
    _VALID_URL = r'https?://(?:[^/]+\.)?chaturbate\.(?P<tld>com|eu|global)/(?:fullvideo/?\?.*?\bb=)?(?P<id>[^/?&#]+)'
    _TESTS = [{
        'url': 'https://www.chaturbate.com/siswet19/',
        'info_dict': {
            'id': 'siswet19',
            'ext': 'mp4',
            'title': 're:^siswet19 [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}$',
            'age_limit': 18,
            'is_live': True,
        },
        'params': {
            'skip_download': True,
        },
        'skip': 'Room is offline',
    }, {
        'url': 'https://chaturbate.com/fullvideo/?b=caylin',
        'only_matching': True,
    }, {
        'url': 'https://en.chaturbate.com/siswet19/',
        'only_matching': True,
    }, {
        'url': 'https://chaturbate.eu/siswet19/',
        'only_matching': True,
    }, {
        'url': 'https://chaturbate.eu/fullvideo/?b=caylin',
        'only_matching': True,
    }, {
        'url': 'https://chaturbate.global/siswet19/',
        'only_matching': True,
    }]

    _ERROR_MAP = {
        'offline': 'Room is currently offline',
        'private': 'Room is currently in a private show',
        'away': 'Performer is currently away',
        'password protected': 'Room is password protected',
        'hidden': 'Hidden session in progress',
    }

    def _extract_hls_formats(self, m3u8_url, video_id, **kwargs):
        # _extract_m3u8_formats has no impersonate option, so fetch the playlist ourselves
        fatal = kwargs.pop('fatal', True)
        note = 'Downloading m3u8 information'
        res = self._download_webpage_handle(
            m3u8_url, video_id, note=note, errnote=f'Failed to {note.lower()}',
            fatal=fatal, impersonate=True, headers=self.geo_verification_headers(), expected_status=403)
        if res is False:
            return []
        content, urlh = res
        if urlh.status == 403:
            self.write_debug(
                f'CDN host {urllib.parse.urlparse(m3u8_url).netloc} returned 403; response headers: '
                f'{ {k: v for k, v in urlh.headers.items() if k.lower() != "set-cookie"} }; body: {content[:300]!r}')
            msg = ('The CDN refused access to the stream playlist (HTTP 403). The room may be restricted '
                   '(private/hidden/geo-blocked), or the CDN is blocking this client')
            if fatal:
                raise ExtractorError(msg, video_id=video_id, expected=True)
            self.report_warning(msg, video_id=video_id)
            return []
        if not content.startswith('#EXTM3U'):
            msg = 'Response data has no m3u header'
            if fatal:
                raise ExtractorError(msg, video_id=video_id)
            self.report_warning(msg, video_id=video_id)
            return []
        return self._relay_formats(self._parse_m3u8_formats_and_subtitles(
            content, urlh.url, video_id=video_id, fatal=fatal, **kwargs)[0])

    def _relay_formats(self, formats):
        """
        Optionally route HLS formats through a local relay, for use with an ffmpeg that lacks ALPN support
        (opt in with --extractor-args chaturbate:relay). The relay only lives as long as this yt-dlp process,
        so it only suits yt-dlp's own downloads, not external players that merely call yt-dlp for URLs (e.g. mpv).
        """
        if self._configuration_arg('relay', None) is None or not any(f.get('url') for f in formats):
            return formats
        try:
            if not getattr(self, '_hls_relay', None):
                self._hls_relay = _HLSRelay(self._downloader)
        except OSError as e:
            self.report_warning(f'Unable to start local HLS relay ({e}); ffmpeg may fail to connect', only_once=True)
            return formats
        for fmt in formats:
            if fmt.get('url') and (fmt.get('protocol') or '').startswith('m3u8') and re.match(r'https?://', fmt['url']):
                fmt['url'] = self._hls_relay.url_for(fmt['url'])
        return formats

    def _extract_from_api(self, video_id, tld):
        response = self._download_json(
            f'https://chaturbate.{tld}/get_edge_hls_url_ajax/', video_id,
            data=urlencode_postdata({'room_slug': video_id}),
            headers={
            **self.geo_verification_headers(),
                        'X-Requested-With': 'XMLHttpRequest',
                        'Accept': 'application/json',
                    }, fatal=False, impersonate=True) or {}

                self.write_debug(f'API response: {str({k: v for k, v in response.items() if k != "url"})[:500]}')
                m3u8_url = response.get('url')
                if not m3u8_url:
                    status = response.get('room_status')
                    if error := self._ERROR_MAP.get(status):
                        raise ExtractorError(error, expected=True)
                    if status == 'public':
                        self.raise_geo_restricted()
                    self.report_warning(f'Got status "{status}" from API; falling back to webpage extraction')
                    return None

                return {
                    'id': video_id,
                    'title': video_id,
                    'thumbnail': f'https://roomimg.stream.highwebmedia.com/ri/{video_id}.jpg',
                    'is_live': True,
                    'age_limit': 18,
                    'formats': self._extract_hls_formats(m3u8_url, video_id, ext='mp4', live=True),
                }

            def _extract_from_html(self, video_id, tld):
                webpage = self._download_webpage(
                    f'https://chaturbate.{tld}/{video_id}/', video_id,
                    headers=self.geo_verification_headers(), impersonate=True)

                found_m3u8_urls = []

                data = self._parse_json(
                    self._search_regex(
                        r'initialRoomDossier\s*=\s*(["\'])(?P<value>(?:(?!\1).)+)\1',
                        webpage, 'data', default='{}', group='value'),
                    video_id, transform_source=lowercase_escape, fatal=False)
                if data:
                    m3u8_url = url_or_none(data.get('hls_source'))
                    if m3u8_url:
                        found_m3u8_urls.append(m3u8_url)

                if not found_m3u8_urls:
                    for m in re.finditer(
                            r'(\\u002[27])(?P<url>http.+?\.m3u8.*?)\1', webpage):
                        found_m3u8_urls.append(lowercase_escape(m.group('url')))

                if not found_m3u8_urls:
                    for m in re.finditer(
                            r'(["\'])(?P<url>http.+?\.m3u8.*?)\1', webpage):
                        found_m3u8_urls.append(m.group('url'))

                m3u8_urls = []
                for found_m3u8_url in found_m3u8_urls:
                    m3u8_fast_url, m3u8_no_fast_url = found_m3u8_url, found_m3u8_url.replace('_fast', '')
                    for m3u8_url in (m3u8_fast_url, m3u8_no_fast_url):
                        if m3u8_url not in m3u8_urls:
                            m3u8_urls.append(m3u8_url)

                if not m3u8_urls:
                    error = self._search_regex(
                        [r'<span[^>]+class=(["\'])desc_span\1[^>]*>(?P<error>[^<]+)</span>',
                         r'<div[^>]+id=(["\'])defchat\1[^>]*>\s*<p><strong>(?P<error>[^<]+)<'],
                        webpage, 'error', group='error', default=None)
                    if not error:
                        if any(p in webpage for p in (
                                self._ERROR_MAP['offline'], 'offline_tipping', 'tip_offline')):
                            error = self._ERROR_MAP['offline']
                    if error:
                        raise ExtractorError(error, expected=True)
                    raise ExtractorError('Unable to find stream URL')

                formats = []
                for m3u8_url in m3u8_urls:
                    for known_id in ('fast', 'slow'):
                        if f'_{known_id}' in m3u8_url:
                            m3u8_id = known_id
                            break
                    else:
                        m3u8_id = None
                    formats.extend(self._extract_hls_formats(
                        m3u8_url, video_id, ext='mp4',
                        # ffmpeg skips segments for fast m3u8
                        preference=-10 if m3u8_id == 'fast' else None,
                        m3u8_id=m3u8_id, fatal=False, live=True))

                return {
                    'id': video_id,
                    'title': video_id,
                    'thumbnail': f'https://roomimg.stream.highwebmedia.com/ri/{video_id}.jpg',
                    'age_limit': self._rta_search(webpage),
                    'is_live': True,
                    'formats': formats,
                }

            def _real_extract(self, url):
                video_id, tld = self._match_valid_url(url).group('id', 'tld')
                return self._extract_from_api(video_id, tld) or self._extract_from_html(video_id, tld)
