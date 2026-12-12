"""Worker standby Venice untuk GitHub Actions.

Worker dinyalakan lebih dulu, berlangganan topik perintah MQTT, lalu
menganggur sampai perintah `ask` datang. Satu worker = satu IP publik =
jatah `CAP` (default 8) chat Venice.

Env:
  TOPIC  topik MQTT untuk perintah (wajib saat menjalankan main())
  POOL   topik MQTT untuk laporan (default TOPIC + "-p")
  IDLE   detik menganggur sebelum keluar (default 600)
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
import queue
import re
import sys
import threading
import time
import uuid
import zlib

from curl_cffi import CurlError, _wrapper as _cffi_wrap, requests as cr
from curl_cffi.const import CurlECode
from curl_cffi.requests.exceptions import RequestException, code2error
from curl_cffi.requests.models import STREAM_END
from curl_cffi.requests.utils import NOT_SET, set_curl_options

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mqtt

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
ATTEST_ENV = {
    "nativeIntegrityOk": True,
    "reactStateHash": "b0447632072f076aa8a159db137c2e7e787cfc3212f58bb72ce26611cef138b8b",
    "sentryVersion": "10.50.0",
    "unexpectedGlobalsCount": 670,
    "webdriver": False,
}
VER = os.environ.get("VENICE_VER", "interface@20261111.090351+046c490")
MIDDLEFACE = os.environ.get("VENICE_MIDDLEFACE", "0.1.1234")
MODEL = "deepseek-v4-1-flash-uncensored"
MODELS = {
    "deepseek-v4-1-flash-uncensored": {
        "context_length": 524288,
        "reasoning": True,
        "reason_toggle": True,
        "vision": True,
        "max_images": 10,
    },
    "qwen3-coder-480b-a35b-instruct-turbo": {
        "context_length": 256000,
        "reasoning": False,
        "reason_toggle": False,
        "vision": False,
        "max_images": 0,
    },
    "nvidia-nemotron-3-ultra-550b-a55b": {
        "context_length": 256000,
        "reasoning": True,
        "reason_toggle": True,
        "vision": False,
        "max_images": 0,
    },
    "olafangensan-glm-4.7-flash-heretic": {
        "context_length": 200000,
        "reasoning": True,
        "reason_toggle": True,
        "vision": False,
        "max_images": 0,
    },
    "venice-uncensored-1-2": {
        "context_length": 128000,
        "reasoning": False,
        "reason_toggle": False,
        "vision": False,
        "max_images": 0,
    },
    "nvidia-nemotron-3-5-lightning-30b-a3b": {
        "context_length": 262144,
        "reasoning": True,
        "reason_toggle": True,
        "vision": False,
        "max_images": 0,
    },
    "nvidia-nemotron-3-nano-30b-a3b": {
        "context_length": 128000,
        "reasoning": False,
        "reason_toggle": False,
        "vision": False,
        "max_images": 0,
    },
}

def _env_int(nama, default):
    v = os.environ.get(nama)
    if v is None or not v.strip():
        return int(default)
    return int(v.strip())


TOPIC = (os.environ.get("TOPIC") or "").strip()
POOL = (os.environ.get("POOL") or "").strip() or ((TOPIC + "-p") if TOPIC else "")
IDLE = _env_int("IDLE", 600)
CAP = _env_int("CAP", 8)
MQTT_HOST = (os.environ.get("MQTT_HOST") or "").strip() or "broker.hivemq.com"
MQTT_PORT = _env_int("MQTT_PORT", 8883)
_MQTT_TLS_RAW = (os.environ.get("MQTT_TLS") or "").strip().lower()
MQTT_TLS = (_MQTT_TLS_RAW or "1") not in ("0", "false", "no", "off")
MQTT_USER = (os.environ.get("MQTT_USER") or "").strip() or None
MQTT_PASS = (os.environ.get("MQTT_PASS") or "").strip() or None
BUS_KEY = os.environ.get("BUS_KEY") or os.environ.get("VENICE_BUS_KEY") or ""
WID = uuid.uuid4().hex[:8]
VER_WORKER = "31"

_BUS = [None]
_BUS_READY = threading.Event()
_KIRIM = []
_KIRIM_LOCK = threading.Lock()
_KIRIM_COND = threading.Condition(_KIRIM_LOCK)
_KIRIM_MAX_DELTA = 200
# Ambang flush delta streaming.
#
# Latensi token ke klien ditentukan oleh JENDELA WAKTU, bukan ukuran buffer:
# upstream Venice mengirim ~20 char tiap ~41 ms, jadi jendela 12 ms membuat
# setiap chunk langsung diteruskan (0 ms tambahan). Dulu jendelanya 25 ms
# dengan ambang 96 char, sehingga saat chunk hanya ~20 char proxy menahan
# sampai 4 chunk (~160 ms) sebelum mengirim apa pun.
#
# `_FLUSH_MIN_CHARS` kini hanya jaring pengaman agar buffer tidak menumpuk
# saat throughput sangat tinggi; jangan dipakai sebagai pemicu utama karena
# itu akan memecah burst kecil menjadi banyak frame.
_FLUSH_MIN_CHARS = 4096
_FLUSH_MAX_DETIK = 0.012
_KIRIM_MAX_TOTAL = 500
_DROP_LOG_LOCK = threading.Lock()
_DROP_LOG_AT = [0.0]

H = {"content-type": "application/json",
     "origin": "https://venice.ai",
     "referer": "https://venice.ai/chat/classic",
     "user-agent": UA}

_CFFI_FFI = _cffi_wrap.ffi
_CFFI_LIB = _cffi_wrap.lib
_CURLMSG_DONE = 1


class _AbortableSession(cr.Session):
    """Session `curl_cffi==0.17.0` memakai `curl_multi_poll` + `curl_multi_wakeup`
    sehingga request `stream=True`/`False` bisa dibatalkan dalam <50ms TANPA
    memblokir di `stream_task.result()` 120s, sekaligus mempertahankan keep-alive."""

    def __init__(self, **kwargs):
        kwargs.setdefault("use_thread_local_curl", False)
        super().__init__(**kwargs)
        self._curlm = _CFFI_LIB.curl_multi_init()
        self._curlm_lock = threading.Lock()
        self._run_lock = threading.Lock()
        self._multi_idle = threading.Event()
        self._multi_idle.set()
        self._closed_ev = threading.Event()
        self._cancel_ev = None

    @property
    def executor(self):
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=1)
        return self._executor

    def set_cancel_event(self, ev):
        with self._curlm_lock:
            self._cancel_ev = ev
            cm = self._curlm
        if ev is not None and ev.is_set() and cm is not None:
            _CFFI_LIB.curl_multi_wakeup(cm)

    def wakeup(self):
        with self._curlm_lock:
            cm = self._curlm
        if cm is not None:
            _CFFI_LIB.curl_multi_wakeup(cm)

    def _run_multi(self, c, cancel_ev, quit_now=None):
        c._ensure_cacert()
        with self._run_lock:
            with self._curlm_lock:
                cm = self._curlm
            if cm is None or self._closed_ev.is_set():
                raise CurlError("curl_multi closed", CurlECode.ABORTED_BY_CALLBACK)
            self._multi_idle.clear()
            added = False
            aborted = False
            done_code = None
            try:
                err = _CFFI_LIB.curl_multi_add_handle(cm, c._curl)
                if err != 0:
                    raise CurlError("curl_multi_add_handle failed: %s" % err, err)
                added = True
                running = _CFFI_FFI.new("int *")
                numfds = _CFFI_FFI.new("int *")
                msgs_in_q = _CFFI_FFI.new("int *")
                while True:
                    if (self._closed_ev.is_set()
                            or (cancel_ev is not None and cancel_ev.is_set())
                            or (quit_now is not None and quit_now.is_set())):
                        aborted = True
                        break
                    merr = _CFFI_LIB.curl_multi_perform(cm, running)
                    if merr != 0:
                        raise CurlError("curl_multi_perform failed: %s" % merr, merr)
                    while True:
                        msg = _CFFI_LIB.curl_multi_info_read(cm, msgs_in_q)
                        if msg == _CFFI_FFI.NULL:
                            break
                        if msg.msg == _CURLMSG_DONE and msg.easy_handle == c._curl:
                            done_code = int(msg.data.result)
                    if done_code is not None or running[0] == 0:
                        break
                    if (self._closed_ev.is_set()
                            or (cancel_ev is not None and cancel_ev.is_set())
                            or (quit_now is not None and quit_now.is_set())):
                        aborted = True
                        break
                    _CFFI_LIB.curl_multi_poll(cm, _CFFI_FFI.NULL, 0, 50, numfds)
            finally:
                if added and c._curl is not None:
                    _CFFI_LIB.curl_multi_remove_handle(cm, c._curl)
                c.clean_handles_and_buffers(True, True)
                self._multi_idle.set()
            if aborted:
                raise CurlError("aborted by cancel event", CurlECode.ABORTED_BY_CALLBACK)
            cb_exc = c._get_callback_exception()
            if cb_exc is not None:
                raise cb_exc
            if done_code is not None and done_code != 0:
                c._check_error(done_code, "perform")

    def _request_once(self, method, url, *args, **kwargs):
        stream = kwargs.get("stream")
        with self._curlm_lock:
            cancel_ev = self._cancel_ev
        if self._closed_ev.is_set() or (cancel_ev is not None and cancel_ev.is_set()):
            raise RequestException("aborted before request", CurlECode.ABORTED_BY_CALLBACK)
        if stream:
            c = self.curl.duphandle()
            self.curl.reset()
        else:
            c = self.curl
        default_encoding = kwargs.get("default_encoding", "utf-8")
        discard_cookies = kwargs.get("discard_cookies", False)
        stream_response = None

        def parse_stream_response():
            nonlocal stream_response
            stream_response = self._parse_response(
                c, buffer, header_buffer, default_encoding, discard_cookies
            )

        req, buffer, header_buffer, q, header_recved, quit_now = set_curl_options(
            c,
            method=method,
            url=url,
            params_list=[self.params, kwargs.get("params")],
            base_url=self.base_url,
            data=kwargs.get("data"),
            content=kwargs.get("content"),
            json=kwargs.get("json"),
            headers_list=[self.headers, kwargs.get("headers")],
            cookies_list=[self._cookies, kwargs.get("cookies")],
            files=kwargs.get("files"),
            auth=kwargs.get("auth") or self.auth,
            timeout=self.timeout if kwargs.get("timeout", NOT_SET) is NOT_SET else kwargs.get("timeout"),
            allow_redirects=self.allow_redirects if kwargs.get("allow_redirects") is None else kwargs.get("allow_redirects"),
            max_redirects=self.max_redirects if kwargs.get("max_redirects") is None else kwargs.get("max_redirects"),
            proxies_list=[self.proxies, kwargs.get("proxies")],
            proxy=kwargs.get("proxy"),
            proxy_auth=kwargs.get("proxy_auth") or self.proxy_auth,
            trust_env=self.trust_env,
            verify_list=[self.verify, kwargs.get("verify")],
            referer=kwargs.get("referer"),
            accept_encoding=kwargs.get("accept_encoding", "gzip, deflate, br"),
            content_callback=kwargs.get("content_callback"),
            impersonate=kwargs.get("impersonate") or self.impersonate,
            ja3=kwargs.get("ja3") or self.ja3,
            akamai=kwargs.get("akamai") or self.akamai,
            perk=kwargs.get("perk") or self.perk,
            extra_fp=kwargs.get("extra_fp") or self.extra_fp,
            default_headers=self.default_headers if kwargs.get("default_headers") is None else kwargs.get("default_headers"),
            quote=kwargs.get("quote", ""),
            http_version=kwargs.get("http_version") or self.http_version,
            interface=kwargs.get("interface") or self.interface,
            dns=kwargs.get("dns") or self.dns,
            doh_url=kwargs.get("doh_url") or self.doh_url,
            stream=stream,
            stream_response_callback=parse_stream_response if stream else None,
            max_recv_speed=kwargs.get("max_recv_speed", 0),
            multipart=kwargs.get("multipart"),
            cert=kwargs.get("cert") or self.cert,
            curl_options=self.curl_options,
            queue_class=queue.Queue,
            event_class=threading.Event,
        )
        if stream:
            def perform():
                try:
                    self._run_multi(c, cancel_ev, quit_now=quit_now)
                except CurlError as e:
                    rsp_e = self._parse_response(
                        c, buffer, header_buffer, default_encoding, discard_cookies
                    )
                    rsp_e.request = req
                    error = code2error(e.code, str(e))
                    q.put_nowait(error(str(e), e.code, rsp_e))
                finally:
                    try:
                        if stream_response is None:
                            parse_stream_response()
                    finally:
                        header_recved.set()
                        q.put(STREAM_END)

            stream_task = self.executor.submit(perform)
            header_recved.wait()
            if stream_response is None:
                try:
                    stream_task.result()
                finally:
                    c.close()
            rsp = stream_response
            first = None
            with q.mutex:
                if q.queue:
                    first = q.queue[0]
            if isinstance(first, RequestException):
                if quit_now:
                    quit_now.set()
                self.wakeup()
                stream_task.result()
                c.close()
                raise first
            rsp.request = req
            rsp.stream_task = stream_task
            rsp.quit_now = quit_now
            rsp.queue = q

            def _abort():
                if quit_now is not None:
                    quit_now.set()
                self.wakeup()

            rsp._abort_fn = _abort
            if self.raise_for_status:
                rsp.raise_for_status()
            return rsp
        try:
            self._run_multi(c, cancel_ev)
        except CurlError as e:
            rsp_e = self._parse_response(
                c, buffer, header_buffer, default_encoding, discard_cookies
            )
            rsp_e.request = req
            error = code2error(e.code, str(e))
            raise error(str(e), e.code, rsp_e) from e
        else:
            rsp = self._parse_response(
                c, buffer, header_buffer, default_encoding, discard_cookies
            )
            rsp.request = req
            if self.raise_for_status:
                rsp.raise_for_status()
            return rsp
        finally:
            c.reset()

    def close(self):
        self._closed_ev.set()
        self.wakeup()
        self._multi_idle.wait(1.0)
        with self._curlm_lock:
            cm = self._curlm
            self._curlm = None
        if cm is not None:
            _CFFI_LIB.curl_multi_cleanup(cm)
        ex = self._executor
        self._executor = None
        if ex is not None:
            try:
                ex.shutdown(wait=False)
            except Exception:
                pass
        super().close()


# Sesi HTTP per-thread + idle keep-alive pool agar giliran berurutan di worker
# sticky memakai ulang koneksi HTTP/2 + TLS ke edge Venice yang sama, sementara
# thread paralel tetap tidak pernah berbagi handle libcurl secara bersamaan.
_SESI = threading.local()
_SESI_IDLE = []
_SESI_LOCK = threading.Lock()
_SESI_IDLE_MAKS = 4
S = None


def sesi_untuk(interface=None):
    """Buat sesi HTTP baru yang dipatok ke `interface` (nama iface atau IP sumber).

    Dipakai backend lokal (`lokal.py`): source address tidak bisa berubah di
    tengah koneksi yang sudah jadi, jadi tiap address IPv6 butuh sesi sendiri
    agar keep-alive HTTP/2 tidak memakai ulang koneksi milik address lain.
    """
    s = _AbortableSession(impersonate="chrome", interface=interface)
    s.headers.update({"user-agent": UA})
    return s


def _session():
    if S is not None:
        return S
    s = getattr(_SESI, "s", None)
    if s is None:
        with _SESI_LOCK:
            s = _SESI_IDLE.pop() if _SESI_IDLE else None
        if s is None:
            s = sesi_untuk()
        _SESI.s = s
    return s


def _rilis_sesi(rusak=False):
    """Kembalikan sesi thread yang selesai ke pool idle keep-alive (atau tutup bila rusak/batal)."""
    if S is not None:
        return
    s = getattr(_SESI, "s", None)
    if s is None:
        return
    _SESI.s = None
    if hasattr(s, "set_cancel_event"):
        try:
            s.set_cancel_event(None)
        except Exception:
            pass
    buang = bool(rusak)
    if not buang:
        with _SESI_LOCK:
            if len(_SESI_IDLE) < _SESI_IDLE_MAKS:
                _SESI_IDLE.append(s)
            else:
                buang = True
    if buang:
        try:
            s.close()
        except Exception:
            pass


def _antre_kirim_locked(item, depan=False):
    """Masukkan pesan ke antrean `_KIRIM`; pesan `penting=True` tak pernah kalah oleh delta."""
    _, _, penting = item
    ditambah = False
    if penting:
        if len(_KIRIM) >= _KIRIM_MAX_TOTAL:
            # Buang pesan non-penting (delta/beat) paling tua agar pesan penting tetap masuk.
            for idx, (_, _, p_lama) in enumerate(_KIRIM):
                if not p_lama:
                    _KIRIM.pop(idx)
                    break
        if len(_KIRIM) < _KIRIM_MAX_TOTAL:
            if depan:
                _KIRIM.insert(0, item)
            else:
                _KIRIM.append(item)
            ditambah = True
    else:
        if len(_KIRIM) < _KIRIM_MAX_DELTA:
            _KIRIM.append(item)
            ditambah = True
    if ditambah:
        _KIRIM_COND.notify_all()


def publish(topic, payload, penting=False, bus_key=None):
    """Kirim laporan lewat MQTT tanpa memblokir thread pembaca dan menjaga urutan."""
    payload = {**payload, "ts": time.time()}
    key = BUS_KEY if bus_key is None else bus_key
    data = (
        mqtt.seal_frame(key, topic, payload, binary=True)
        if key else json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    )
    with _KIRIM_LOCK:
        ada_antre = bool(_KIRIM)
    c = _BUS[0]
    if not ada_antre and c and c.connected:
        try:
            c.publish(topic, data)
            return True
        except Exception as e:
            print("publish lewat bus gagal: %s" % str(e)[:80], flush=True)
    with _KIRIM_LOCK:
        _antre_kirim_locked((topic, data, penting))
    return False


def _pengirim(stop):
    """Kirim ulang pesan yang gagal lewat bus aktif atau koneksi sekali pakai secara terurut."""
    while not stop.is_set():
        with _KIRIM_LOCK:
            while not _KIRIM and not stop.is_set():
                _KIRIM_COND.wait(timeout=0.5)
            if stop.is_set():
                return
            butir = _KIRIM.pop(0)
            if not _KIRIM:
                _KIRIM_COND.notify_all()
        topic, data, penting = butir
        c = _BUS[0]
        if c and c.connected:
            try:
                c.publish(topic, data)
                continue
            except Exception:
                pass
        t = None
        try:
            t = mqtt.Client(host=MQTT_HOST, port=MQTT_PORT,
                            client_id="wx" + uuid.uuid4().hex[:8],
                            tls=MQTT_TLS, username=MQTT_USER,
                            password=MQTT_PASS)
            t.connect(timeout=5)
            t.publish(topic, data)
        except Exception as e:
            print("publish cadangan gagal: %s" % str(e)[:80], flush=True)
            if penting:
                with _KIRIM_LOCK:
                    _antre_kirim_locked((topic, data, penting), depan=True)
            stop.wait(0.5)
        finally:
            if t is not None:
                try:
                    t.close()
                except Exception:
                    pass


class Tokens:
    """Token attestation; mint ulang otomatis saat habis atau basi (TTL 240s)."""

    def __init__(self):
        self.tokens = []
        self.minted_at = 0.0
        self.lock = threading.Lock()

    def _isi_locked(self):
        self.tokens.clear()
        mint_start = time.monotonic()
        m = _session().post(
            "https://outerface.venice.ai/api/app/user/client_attestation/mint",
            headers=H, json={"count": 5, "env": ATTEST_ENV}, timeout=30)
        m.raise_for_status()
        d = m.json()
        if isinstance(d.get("token"), str):
            self.tokens = [d["token"]]
        elif isinstance(d.get("tokens"), list) and d["tokens"]:
            self.tokens = [t["token"] if isinstance(t, dict) else str(t)
                           for t in d["tokens"]]
        else:
            raise RuntimeError("mint: tidak ada token (%s)" % list(d.keys()))
        self.minted_at = mint_start

    def warm(self):
        """Panaskan cache token tanpa membuang 1 token."""
        with self.lock:
            if not self.tokens or (time.monotonic() - self.minted_at > 240):
                self._isi_locked()

    def get(self, paksa=False):
        with self.lock:
            if paksa or not self.tokens or (time.monotonic() - self.minted_at > 240):
                self._isi_locked()
            return self.tokens.pop(0)


TOK = Tokens()

# Jalur murni Classic `/api/inference/chat`: nol hidden prompt Venice, nol 20
# native server tool, dan tembus 1.000.000 char verbatim dengan `isFile: true`
# + `enableLargeContextChat: true` + `includeVeniceSystemPrompt: false`.
CHAT_URL = "https://outerface.venice.ai/api/inference/chat"


def _timeout_http():
    """Timeout `(connect, baca)` untuk request Classic.

    Connect 15 dtk terlalu lama untuk backend rotasi IPv6: satu address yang
    blackhole membuat satu request menggantung 15 dtk, dan `lokal.ask()` mencoba
    sampai 4 address -> pengguna melihat layar diam ~60 dtk sebelum fallback.
    Karena address yang sehat menjawab < 1 dtk (terukur 0.4-2.3 dtk), connect
    pendek membuat address mati cepat dilewati tanpa mengorbankan yang sehat.
    """
    try:
        con = float((os.environ.get("VENICE_HTTP_CONNECT_TIMEOUT") or "").strip() or 6.0)
    except ValueError:
        con = 6.0
    try:
        baca = float((os.environ.get("VENICE_HTTP_READ_TIMEOUT") or "").strip() or 120.0)
    except ValueError:
        baca = 120.0
    return (max(1.0, con), max(5.0, baca))

_LCC_LOCK = threading.Lock()
_LCC = [True]
_LCC_MIN_CHARS = 64000
_ISFILE_MIN_CHARS = 40000
_ISFILE_MIN_DYNAMIC = 8000
_SINGLE_TURN_SAFE_CHARS = 64000
_NON_FILE_BUDGET_CHARS = 64000
_TAIL_USER_MAX = 35000
_SYS_MAX_CHARS = 64000
_SYS_SPLIT_KEEP = 28000
_MAX_RESP_DEFAULT = _env_int("VENICE_MAX_RESP_TOKENS", 131072)
_SEP_PERCAKAPAN = "\n\n===== PERCAKAPAN =====\n\n"
_DEAD_ZONE_MIN = 68000
_DEAD_ZONE_MAX = 85500
_SAFE_PAD_TARGET = 87000
_PAD_BLOCK = "<!-- [proxy-padding-ignore] ........................................ -->\n"
_TUTUP_ISFILE = "Continue based on the context above and respond directly as Assistant."


def _pecah_system_prompt(sp, keep=_SYS_SPLIT_KEEP):
    """Pecah `systemPrompt` > `keep` tanpa memutus instruksi format tool atau tengah baris."""
    if not isinstance(sp, str) or len(sp) <= keep:
        return (sp or ""), ""
    idx_open = sp.find("<available_tools>")
    idx_close = sp.find("</available_tools>", idx_open) if idx_open >= 0 else -1
    if idx_open >= 0 and idx_close > idx_open:
        head = sp[:idx_open]
        body_t = sp[idx_open + len("<available_tools>"):idx_close]
        tail = sp[idx_close + len("</available_tools>"):]
        overhead = len(head) + len("<available_tools>\n\n</available_tools>") + len(tail)
        if overhead + 128 < keep:
            avail = keep - overhead
            lines = [ln for ln in body_t.splitlines() if ln]
            kept, overflow = [], []
            used = 0
            penuh = False
            for ln in lines:
                tambah = len(ln) + (1 if kept else 0)
                if not penuh and used + tambah <= avail:
                    kept.append(ln)
                    used += tambah
                else:
                    penuh = True
                    overflow.append(ln)
            if kept and overflow:
                sys_kept = (
                    head + "<available_tools>\n"
                    + "\n".join(kept) + "\n</available_tools>" + tail
                )
                sisa = (
                    "<available_tools_continued>\n"
                    + "\n".join(overflow)
                    + "\n</available_tools_continued>"
                )
                return sys_kept, sisa
    nl = sp.rfind("\n", 0, keep)
    cut = nl if nl >= keep // 2 else keep
    return sp[:cut], sp[cut:].strip()
_DATA_PREFIX_RE = re.compile(r"^\s*data:[^;]+;base64,", re.I)
_MAX_IMAGES = 10


def _bersih_b64_gambar(vals):
    """Normalisasi daftar lampiran gambar menjadi list base64 mentah tanpa prefix `data:...;base64,`."""
    if not isinstance(vals, list):
        return []
    out = []
    for v in vals:
        if not isinstance(v, str):
            continue
        s = _DATA_PREFIX_RE.sub("", v.strip())
        s = "".join(s.split())
        if s:
            out.append(s)
    return out


def _panjang_json_teks(body):
    """Ukuran UTF-8 JSON body tanpa base64 `imagePath` agar lampiran gambar tak memicu dead-zone."""
    p_raw = body.get("prompt") or []
    c_chars = len(body.get("systemPrompt") or "") + sum(
        len(m.get("content") or "") for m in p_raw if isinstance(m, dict)
    )
    if c_chars < 16000:
        return c_chars + 128
    if c_chars > 90000:
        return c_chars
    p_bersih = [
        {k: v for k, v in m.items() if k != "imagePath"} if isinstance(m, dict) else m
        for m in p_raw
    ]
    return len(json.dumps({**body, "prompt": p_bersih}, ensure_ascii=False).encode("utf-8"))


def _ambang_isfile(sys_len):
    """Ambang intrinsik `isFile: True` per pesan `user` untuk mencegah HTTP 413 `USER_PROMPT_TOO_LONG`.

    Venice membatasi gabungan `systemPrompt + prompt[-1]` non-file pada tier gratis (~25k token / ~80k char).
    Karena hanya bergantung pada panjang `systemPrompt` (yang statis sepanjang sesi), ambang ini tetap
    konstan lintas-turn sehingga bebas flip-flop KV-cache.
    """
    sisa = _SINGLE_TURN_SAFE_CHARS - int(sys_len or 0)
    return min(_ISFILE_MIN_CHARS, max(_ISFILE_MIN_DYNAMIC, sisa))


def _selaraskan_body_dead_zone(body):
    """Hindari WAF 413 Dead Zone [68k - 85.5k] pada payload body Classic tanpa memutasi `systemPrompt`."""
    raw_len = _panjang_json_teks(body)
    if not (_DEAD_ZONE_MIN <= raw_len <= _DEAD_ZONE_MAX):
        return body
    kurang = _SAFE_PAD_TARGET - raw_len + 64
    repeat = (kurang // len(_PAD_BLOCK)) + 1
    pad = "\n" + (_PAD_BLOCK * repeat)
    isfile_min = _ambang_isfile(len(body.get("systemPrompt") or ""))
    if body.get("prompt"):
        p_arr = body["prompt"]
        p0 = p_arr[0]
        if (isinstance(p0, dict) and p0.get("role", "user") == "user"
                and isinstance(p0.get("content"), str) and not p0.get("imagePath")):
            p0["content"] = pad + "\n" + p0["content"]
            if len(p0["content"]) >= isfile_min and not p0.get("isFile"):
                p0["isFile"] = True
        else:
            item = {"role": "user", "content": pad}
            if len(pad) >= isfile_min:
                item["isFile"] = True
            p_arr.insert(0, item)
        if isinstance(p_arr[-1], dict) and p_arr[-1].get("isFile"):
            p_arr.append({"role": "user", "content": _TUTUP_ISFILE})
    return body


def _jaga_anggaran_non_file(body):
    """Jaga `len(systemPrompt) + sum(non-isFile prompt)` <= `_NON_FILE_BUDGET_CHARS` (64k).

    Mencegah pemotongan diam-diam (silent truncation / amnesia) pada jendela gratis 25k token
    Venice sekaligus mencegah HTTP 413 `USER_PROMPT_TOO_LONG`:
    - Mempromosikan giliran tertua (baik `user` maupun `assistant`, kecuali item bergambar)
      secara monoton dari depan ke `isFile: True` hingga sisa non-`isFile` <= 64k.
    - Promosi monoton menjaga prefix historis 100% stabil untuk KV-cache lintas-turn.
    """
    p_arr = body.get("prompt")
    if not isinstance(p_arr, list) or not p_arr:
        return body
    sys_len = len(body.get("systemPrompt") or "")
    non_file = sys_len + sum(
        len(x.get("content") or "")
        for x in p_arr
        if isinstance(x, dict) and not x.get("isFile")
    )
    if non_file <= _NON_FILE_BUDGET_CHARS:
        return body

    baru = []
    last_i = len(p_arr) - 1
    for idx_x, x in enumerate(p_arr):
        if non_file <= _NON_FILE_BUDGET_CHARS:
            baru.extend(p_arr[idx_x:])
            break
        if not isinstance(x, dict) or x.get("isFile"):
            baru.append(x)
            continue
        isi = x.get("content")
        c_len = len(isi) if isinstance(isi, str) else 0
        if c_len == 0 or (idx_x == last_i and c_len <= 200) or (x.get("role") == "system" and c_len <= 1000):
            baru.append(x)
            continue
        if x.get("imagePath"):
            if c_len >= 500:
                baru.append({"role": "user", "content": isi, "isFile": True})
                baru.append({"role": "user", "content": "", "imagePath": list(x["imagePath"])})
                non_file -= c_len
            else:
                baru.append(x)
            continue
        salin = dict(x)
        salin["isFile"] = True
        baru.append(salin)
        non_file -= c_len

    if baru and isinstance(baru[-1], dict) and baru[-1].get("isFile") and baru[-1].get("role") == "user":
        baru.append({"role": "user", "content": _TUTUP_ISFILE})
    elif (len(baru) >= 2 and isinstance(baru[-1], dict) and baru[-1].get("role") == "system"
          and isinstance(baru[-2], dict) and baru[-2].get("isFile") and baru[-2].get("role") == "user"):
        baru.insert(len(baru) - 1, {"role": "user", "content": _TUTUP_ISFILE})
    body["prompt"] = baru
    return body


def _mitigasi_413(body, tahap, lcc_on=True):
    """Ubah bentuk payload Classic secara deterministik saat Venice membalas HTTP 413 (`USER_PROMPT_TOO_LONG`).

    Kembalikan True jika payload berubah dan layak dicoba ulang.
    """
    berubah = False
    if lcc_on and not body.get("enableLargeContextChat"):
        body["enableLargeContextChat"] = True
        berubah = True

    sp = body.get("systemPrompt") or ""
    p_arr = [dict(x) if isinstance(x, dict) else x for x in (body.get("prompt") or [])]

    def _promosi_turn(arr, batas_len):
        nonlocal berubah
        baru = []
        for item in arr:
            if (isinstance(item, dict) and item.get("role") in ("user", "assistant")
                    and not item.get("isFile")
                    and isinstance(item.get("content"), str)
                    and len(item["content"]) >= batas_len):
                if item.get("imagePath"):
                    baru.append({"role": "user", "content": item["content"], "isFile": True})
                    baru.append({"role": "user", "content": "", "imagePath": list(item["imagePath"])})
                else:
                    item["isFile"] = True
                    baru.append(item)
                berubah = True
            else:
                baru.append(item)
        return baru

    if tahap == 1:
        if len(sp) > _SYS_SPLIT_KEEP:
            kept_sp, sisa_sp = _pecah_system_prompt(sp, _SYS_SPLIT_KEEP)
            body["systemPrompt"] = kept_sp
            if sisa_sp:
                p_arr.insert(0, {"role": "user", "content": sisa_sp, "isFile": True})
            berubah = True
        p_arr = _promosi_turn(p_arr, 2000)
        if p_arr and isinstance(p_arr[-1], dict) and p_arr[-1].get("isFile") and p_arr[-1].get("role") == "user":
            p_arr.append({"role": "user", "content": _TUTUP_ISFILE})
            berubah = True
        elif (p_arr and isinstance(p_arr[-1], dict)
              and p_arr[-1].get("role") != "user"
              and isinstance(p_arr[-1].get("content"), str)
              and len(p_arr[-1]["content"]) >= 2000):
            p_arr.append({"role": "user", "content": "Lanjutkan sesuai instruksi sistem."})
            berubah = True
    else:
        if sp:
            body.pop("systemPrompt", None)
            p_arr.insert(0, {"role": "user", "content": sp, "isFile": True})
            berubah = True
        p_arr = _promosi_turn(p_arr, 500)
        if p_arr and isinstance(p_arr[-1], dict) and p_arr[-1].get("isFile") and p_arr[-1].get("role") == "user":
            p_arr.append({"role": "user", "content": _TUTUP_ISFILE})
            berubah = True

    if berubah:
        body["prompt"] = p_arr
    return berubah


def _opsi_model(opts=None):
    """Tentukan `modelId` sah dari `opts` (fallback aman ke `MODEL` default)."""
    if isinstance(opts, dict):
        m = opts.get("model")
        if isinstance(m, str):
            m = m.strip()
            if m in MODELS:
                return m
    return MODEL


def _opsi_reasoning(opts=None, model_id=MODEL):
    """Tentukan flag `reasoning` (hormati kapabilitas model > opts > env > default True)."""
    spec = MODELS.get(model_id) or MODELS[MODEL]
    if not spec.get("reasoning", True):
        return False
    if isinstance(opts, dict) and isinstance(opts.get("reasoning"), bool):
        return opts["reasoning"]
    v = os.environ.get("VENICE_REASONING", "1").strip().lower()
    if v in ("0", "false", "no", "off"):
        return False
    return True


def _terapkan_prefix_toggle(p_arr, reas):
    """Opsional: prepend `/think ` atau `/no_think ` pada pesan user terakhir sesuai klien web Venice."""
    if not isinstance(p_arr, list) or not p_arr:
        return
    for item in reversed(p_arr):
        if isinstance(item, dict) and item.get("role") == "user" and not item.get("isFile"):
            isi = item.get("content")
            if isinstance(isi, str):
                low = isi.lstrip().lower()
                if not (low.startswith("/think") or low.startswith("/no_think")):
                    item["content"] = ("%s %s" % ("/think" if reas else "/no_think", isi)).strip()
            return


def _format_referensi(refs):
    """Format daftar `references` dari Venice web search menjadi blok sumber singkat."""
    if not isinstance(refs, list) or not refs:
        return ""
    baris = []
    seen = set()
    for i, r in enumerate(refs[:12], 1):
        if not isinstance(r, dict):
            continue
        url = (r.get("url") or r.get("link") or r.get("href") or "").strip()
        title = (r.get("title") or r.get("source") or "").strip()
        if not url and not title:
            continue
        kunci = url or title
        if kunci in seen:
            continue
        seen.add(kunci)
        if title and url:
            baris.append("[%d] %s — %s" % (i, title, url))
        elif url:
            baris.append("[%d] %s" % (i, url))
        else:
            baris.append("[%d] %s" % (i, title))
    return ("\n\nSources:\n" + "\n".join(baris)) if baris else ""


def _opsi_mid_system(opts=None, model_id=MODEL, reas=True):
    """Tentukan apakah `role: 'system'` tengah/ekor dikirim natif (default True, teruji live 7/7 model).

    Khusus `nvidia-nemotron-3-5-lightning-30b-a3b` saat `reasoning=False`, template model
    melemah pada tail `system` sehingga fallback ke `user` kecuali diminta eksplisit.
    """
    if isinstance(opts, dict) and isinstance(opts.get("native_mid_system"), bool):
        return opts["native_mid_system"]
    v = os.environ.get("VENICE_MID_SYSTEM", "1").strip().lower()
    if v in ("0", "false", "no", "off"):
        return False
    if model_id == "nvidia-nemotron-3-5-lightning-30b-a3b" and not reas:
        return False
    return True


def _susun_turns_classic(turns, allow_vision=True, native_mid_system=True):
    """Ubah daftar `turns` OpenAI-like menjadi `(system_prompt, prompt_array)` natif Classic.

    - Memisahkan pesan `system` pembuka ke `systemPrompt`; penanda `system`
      di tengah/ekor (seperti ringkasan compaction / anchor / peta) tetap pada
      posisinya sebagai konteks `user` (atau `system` bila `native_mid_system=True`).
    - Menggabungkan pesan berurutan dengan role sama (identik dengan klien web Venice).
    - Menandai `isFile: True` secara selektif hanya pada pesan besar agar pesan
      `user`/`assistant` normal memakai chat template asli model.
    """
    sys_parts = []
    rest = []
    mulai_conv = False
    for m in turns or []:
        if not isinstance(m, dict):
            continue
        role = (m.get("role") or "user").strip().lower()
        content = m.get("content")
        content = content.replace("\x00", "") if isinstance(content, str) else ""
        imgs = (
            _bersih_b64_gambar(m.get("images") or m.get("imagePath"))
            if (allow_vision and role not in ("system", "assistant")) else []
        )
        if not content.strip() and not imgs:
            continue
        if role == "system" and not mulai_conv:
            sys_parts.append(content.strip())
            continue
        mulai_conv = True
        rest.append((role, content, imgs))

    sys_txt = "\n\n".join(sys_parts).strip()
    eff_sys_len = _SYS_SPLIT_KEEP if len(sys_txt) > _SYS_MAX_CHARS else len(sys_txt)
    isfile_min = _ambang_isfile(eff_sys_len)

    conv = []
    for orig_role, content, imgs in rest:
        if orig_role in ("user", "assistant"):
            role = orig_role
        elif orig_role == "system" and native_mid_system:
            role = "system"
        else:
            role = "user"
        if conv and conv[-1]["role"] == role:
            # Jangan lebur penanda `system` ekor (pengingat tool / padding) ke dalam
            # pesan `user` besar (`isFile`) atau pesan bergambar agar KV-cache utuh!
            if orig_role == "system" and role == "user" and (
                    len(conv[-1]["content"]) >= isfile_min or conv[-1].get("images")):
                conv.append({"role": "user", "content": content, "images": imgs})
            else:
                if content:
                    conv[-1]["content"] = (
                        (conv[-1]["content"] + "\n\n" + content)
                        if conv[-1]["content"] else content
                    )
                if imgs:
                    conv[-1]["images"] = (conv[-1].get("images") or []) + imgs
        else:
            conv.append({"role": role, "content": content, "images": imgs})

    if not any(x["role"] == "user" for x in conv):
        conv.append({"role": "user", "content": "Lanjutkan sesuai instruksi sistem.", "images": []})

    # Batasi total gambar maksimal `_MAX_IMAGES` (10) paling baru sesuai spek Venice.
    if sum(len(x.get("images") or ()) for x in conv) > _MAX_IMAGES:
        sisa_img = _MAX_IMAGES
        for x in reversed(conv):
            if x.get("images"):
                x["images"] = x["images"][-sisa_img:] if sisa_img > 0 else []
                sisa_img = max(0, sisa_img - len(x["images"]))

    # Aturan `isFile` 100% intrinsik per pesan (hanya bergantung `len(sys_txt)`
    # yang statis lintas-turn, bukan posisi `idx < last_idx`) supaya representasi
    # token pesan lama tidak pernah flip-flop!
    out = []
    for x in conv:
        imgs = x.get("images") or []
        if x["role"] == "user" and imgs and len(x["content"]) >= isfile_min:
            out.append({"role": "user", "content": x["content"], "isFile": True})
            out.append({
                "role": "user",
                "content": "Perhatikan gambar terlampir sesuai konteks di atas.",
                "imagePath": imgs,
            })
            continue
        item = {"role": x["role"], "content": x["content"]}
        if x["role"] == "user" and len(x["content"]) >= isfile_min:
            item["isFile"] = True
        if x["role"] == "user" and imgs:
            item["imagePath"] = imgs
        out.append(item)

    if out and out[-1].get("isFile"):
        out.append({"role": "user", "content": _TUTUP_ISFILE})
    elif (len(out) >= 2 and out[-1].get("role") == "system"
          and out[-2].get("isFile") and out[-2].get("role") == "user"):
        out.insert(len(out) - 1, {"role": "user", "content": _TUTUP_ISFILE})
    return sys_txt, out


def _classic_body(prompt, lcc_on=True, opts=None):
    """Bangun body Classic `/api/inference/chat` (native multi-turn + multi-model + anti-truncation)."""
    opts = opts if isinstance(opts, dict) else {}
    model_id = _opsi_model(opts)
    spec = MODELS.get(model_id) or MODELS[MODEL]
    reas = _opsi_reasoning(opts, model_id=model_id)
    web_on = bool(opts.get("web_search"))
    web_scrape = (
        bool(opts["web_scrape"])
        if isinstance(opts.get("web_scrape"), bool) else web_on
    )
    x_on = bool(opts.get("x_search"))
    body = {
        "modelId": model_id,
        "requestId": str(uuid.uuid4()),
        "includeVeniceSystemPrompt": False,
        "webEnabled": web_on,
        "webScrapeEnabled": web_scrape,
        "xSearchEnabled": x_on,
        "reasoning": reas,
    }
    if web_on:
        wmode = str(opts.get("web_search_mode") or "zdr").strip().lower()
        body["webSearchProviderMode"] = "anon" if wmode == "anon" else "zdr"
    if opts.get("strip_thinking") is True:
        body["stripThinkingResponse"] = True
    cid_v = opts.get("conversation_id")
    if isinstance(cid_v, str) and cid_v.strip():
        body["conversationId"] = cid_v.strip()
    ctype = opts.get("conversation_type")
    if ctype in ("text", "code"):
        body["conversationType"] = ctype

    mt = opts.get("max_tokens")
    if isinstance(mt, int) and not isinstance(mt, bool) and mt > 0:
        body["maxResponseTokens"] = min(mt, _MAX_RESP_DEFAULT)
    elif _MAX_RESP_DEFAULT > 0:
        body["maxResponseTokens"] = _MAX_RESP_DEFAULT

    temp = opts.get("temperature")
    if isinstance(temp, (int, float)) and not isinstance(temp, bool) and 0.0 <= float(temp) <= 2.0:
        body["temperature"] = float(temp)
    tp = opts.get("top_p")
    if isinstance(tp, (int, float)) and not isinstance(tp, bool) and 0.0 < float(tp) <= 1.0:
        body["topP"] = float(tp)

    use_prefix = bool(opts.get("reason_toggle_prefix")) and bool(spec.get("reason_toggle"))
    turns = opts.get("turns")
    if isinstance(turns, list) and turns:
        sys_txt, p_arr = _susun_turns_classic(
            turns,
            allow_vision=bool(spec.get("vision", False)),
            native_mid_system=_opsi_mid_system(opts, model_id=model_id, reas=reas),
        )
        if sys_txt:
            if len(sys_txt) <= _SYS_MAX_CHARS:
                body["systemPrompt"] = sys_txt
            else:
                kept_sp, sisa_sp = _pecah_system_prompt(sys_txt, _SYS_SPLIT_KEEP)
                body["systemPrompt"] = kept_sp
                if sisa_sp:
                    p_arr.insert(0, {"role": "user", "content": sisa_sp, "isFile": True})
        body["prompt"] = p_arr
        _selaraskan_body_dead_zone(body)
        _jaga_anggaran_non_file(body)
        if use_prefix:
            _terapkan_prefix_toggle(body["prompt"], reas)
        total_len = len(body.get("systemPrompt") or "") + sum(
            len(x.get("content") or "") for x in body["prompt"]
        )
        if lcc_on and total_len >= _LCC_MIN_CHARS:
            body["enableLargeContextChat"] = True
        return body

    isi = (prompt or "").replace("\x00", "")
    if _SEP_PERCAKAPAN in isi:
        kepala, ekor = isi.split(_SEP_PERCAKAPAN, 1)
        if kepala.strip() and ekor.strip():
            kepala_s = kepala.strip()
            if len(kepala_s) <= _SYS_MAX_CHARS:
                body["systemPrompt"] = kepala_s
                isi = ekor
            else:
                kept_k, sisa_k = _pecah_system_prompt(kepala_s, _SYS_SPLIT_KEEP)
                body["systemPrompt"] = kept_k
                isi = (sisa_k + "\n\n" + ekor) if sisa_k else ekor

    isfile_min = _ambang_isfile(len(body.get("systemPrompt") or ""))
    tail_max = min(_TAIL_USER_MAX, max(4000, isfile_min))
    if len(isi) >= isfile_min:
        idx_u = isi.rfind("\n\nUser: ")
        if idx_u >= 1000 and (len(isi) - idx_u) < tail_max:
            hist = isi[:idx_u]
            tail = isi[idx_u + 2:]
            body["prompt"] = [
                {"role": "user", "content": hist, "isFile": True},
                {"role": "user", "content": tail},
            ]
        else:
            body["prompt"] = [
                {"role": "user", "content": isi, "isFile": True},
                {"role": "user", "content": _TUTUP_ISFILE},
            ]
    else:
        body["prompt"] = [{"role": "user", "content": isi}]

    _selaraskan_body_dead_zone(body)
    _jaga_anggaran_non_file(body)
    if use_prefix:
        _terapkan_prefix_toggle(body["prompt"], reas)
    total_len = len(body.get("systemPrompt") or "") + sum(
        len(x.get("content") or "") for x in body["prompt"]
    )
    if lcc_on and max(len(prompt or ""), total_len) >= _LCC_MIN_CHARS:
        body["enableLargeContextChat"] = True
    return body


def _batal_resp(r):
    """Batalkan stream aktif secara non-blocking lewat `curl_multi_wakeup`."""
    if r is None:
        return
    fn = getattr(r, "_abort_fn", None)
    if callable(fn):
        try:
            fn()
            return
        except Exception:
            pass
    qn = getattr(r, "quit_now", None)
    if qn is not None:
        try:
            qn.set()
        except Exception:
            pass


def _tutup_resp(r):
    if r is None:
        return
    _batal_resp(r)
    fn = getattr(r, "_abort_fn", None)
    st = getattr(r, "stream_task", None)
    if not callable(fn) and st is not None and not st.done():
        # Fallback aman bila respons bukan dari `_AbortableSession`: jangan blokir thread utama!
        def _bg():
            try:
                r.close()
            except Exception:
                pass
        threading.Thread(target=_bg, daemon=True).start()
        return
    try:
        r.close()
    except Exception:
        pass


def _rapikan_pesan_error(teks, maks=300):
    """Ubah body error mentah (sering HTML Cloudflare) jadi pesan ringkas yang bisa dibaca.

    Tanpa ini, log & pesan error ke klien dipenuhi tag HTML sepanjang ratusan karakter
    sehingga penyebab sebenarnya (mis. HTTP 413 / rate limit) tidak terlihat.
    """
    s = (teks or "").strip()
    if not s:
        return ""
    low = s.lower()
    # Deteksi halaman HTML (Cloudflare/Venice error page).
    if low.startswith("<!doctype") or low.startswith("<html") or "<html" in low[:400]:
        judul = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", s, re.S | re.I)
        if m:
            judul = re.sub(r"\s+", " ", m.group(1)).strip()
        kode = ""
        m2 = re.search(r"(?:error code|error)\s*[:#]?\s*(\d{3,4})", s, re.I)
        if m2:
            kode = " [code %s]" % m2.group(1)
        inti = ""
        for pola in (r"cloudflare", r"rate limit", r"too many requests",
                     r"request entity too large", r"payload too large",
                     r"service unavailable", r"bad gateway", r"timeout"):
            if pola in low:
                inti = pola
                break
        return ("HTML error page%s%s%s"
                % ((": " + judul) if judul else "", kode,
                   (" (" + inti + ")") if inti else ""))[:maks]
    # Rapikan whitespace berlebih pada body non-HTML.
    return re.sub(r"\s+", " ", s)[:maks]


def _baca_body_err(resp, max_bytes=8192):
    """Baca & cache body error (termasuk respons `curl_cffi` `stream=True` yang `r.text == ""`)."""
    if resp is None:
        return ""
    cached = getattr(resp, "_venice_err_body", None)
    if cached is not None:
        return cached
    teks = ""
    buf = bytearray()
    try:
        raw = getattr(resp, "content", None)
        if isinstance(raw, (bytes, bytearray)) and raw:
            teks = bytes(raw[:max_bytes]).decode("utf-8", "replace")
        else:
            t = getattr(resp, "text", None)
            if isinstance(t, str) and t:
                teks = t[:max_bytes]
            elif callable(getattr(resp, "iter_content", None)):
                for ch in resp.iter_content():
                    if not ch:
                        continue
                    if isinstance(ch, str):
                        ch = ch.encode("utf-8", "replace")
                    sisa = max_bytes - len(buf)
                    if sisa <= 0:
                        break
                    buf.extend(ch[:sisa])
                    if len(buf) >= max_bytes:
                        break
                teks = bytes(buf).decode("utf-8", "replace")
    except Exception:
        teks = bytes(buf).decode("utf-8", "replace") if buf else ""
    try:
        setattr(resp, "_venice_err_body", teks)
    except Exception:
        pass
    return teks


def _encode_body(body):
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def ask(prompt, on_delta=None, on_maju=None, stop_check=None, opts=None, sesi=None):
    """Satu chat murni lewat Classic `/api/inference/chat`. Kembalikan (jawaban, status, sisa_kuota, err).

    `sesi` opsional: sesi HTTP yang sudah dipatok ke satu source IP (backend
    lokal). Bila diisi, sesi itu TIDAK dikembalikan ke pool keep-alive global
    dan tidak ditutup di sini — pemiliknya yang mengelola siklus hidupnya.
    """
    sesi_milik_pemanggil = sesi is not None
    sesi = sesi if sesi_milik_pemanggil else _session()

    hdr = {**H, "accept": "text/event-stream",
           "x-venice-client-attestation": TOK.get(),
           "x-venice-locale": "en-US",
           "x-venice-middleface-version": MIDDLEFACE,
           "x-venice-request-timestamp-ms": str(int(time.time() * 1000)),
           "x-venice-version": VER}
    with _LCC_LOCK:
        lcc_on = _LCC[0]
    body = _classic_body(prompt, lcc_on=lcc_on, opts=opts)
    body_bytes = _encode_body(body)

    def _siap_ulang(paksa_tok=False):
        nonlocal body_bytes
        body["requestId"] = str(uuid.uuid4())
        hdr["x-venice-request-timestamp-ms"] = str(int(time.time() * 1000))
        try:
            tok_baru = TOK.get(paksa=paksa_tok)
            if tok_baru:
                hdr["x-venice-client-attestation"] = tok_baru
        except Exception:
            pass
        body_bytes = _encode_body(body)

    def _err_l(resp):
        return _baca_body_err(resp).lower()

    cancel_ev = threading.Event()
    if stop_check and stop_check():
        return "", 499, 0, "dibatalkan pengelola"
    if hasattr(sesi, "set_cancel_event"):
        sesi.set_cancel_event(cancel_ev)

    r_box = [None]
    selesai_ask = threading.Event()
    if stop_check:
        def _pantau_batal():
            while not selesai_ask.wait(0.05):
                try:
                    if stop_check():
                        cancel_ev.set()
                        if hasattr(sesi, "wakeup"):
                            sesi.wakeup()
                        _batal_resp(r_box[0])
                        return
                except Exception:
                    return
        threading.Thread(target=_pantau_batal, daemon=True).start()

    sesi_rusak = False
    r = None
    try:
        r = sesi.post(CHAT_URL, headers=hdr, data=body_bytes, timeout=_timeout_http(), stream=True)
        r_box[0] = r
        # Pemulihan otomatis HTTP 413 (`USER_PROMPT_TOO_LONG` pada tier gratis ~25k tok/single-turn):
        # pecah systemPrompt > 28k & naikkan pesan user besar ke `isFile: True` + penutup pendek.
        for tahap_413 in (1, 2):
            if r.status_code != 413 or cancel_ev.is_set():
                break
            if not _mitigasi_413(body, tahap_413, lcc_on=lcc_on):
                continue
            _tutup_resp(r)
            _siap_ulang()
            r = sesi.post(CHAT_URL, headers=hdr, data=body_bytes, timeout=_timeout_http(), stream=True)
            r_box[0] = r

        # Urutan fallback HTTP 400 aman: systemPrompt > 32k DULU sebelum LCC,
        # lalu sampling bila disebut error, lalu LCC (hanya matikan _LCC jika
        # melepasnya benar-benar menyembuhkan 400!), lalu sampling umum.
        if r.status_code == 400 and not cancel_ev.is_set() and len(body.get("systemPrompt") or "") > 32000:
            _tutup_resp(r)
            sp = body.get("systemPrompt") or ""
            # Pertahankan 28k karakter pertama (serta instruksi format tool) tetap di `systemPrompt`;
            # limpahkan kelebihannya ke `prompt[0]` (`isFile: True`) secara line/tag-aware.
            kept_sp, sisa_sp = _pecah_system_prompt(sp, _SYS_SPLIT_KEEP)
            body["systemPrompt"] = kept_sp
            if sisa_sp:
                body["prompt"] = [{"role": "user", "content": sisa_sp, "isFile": True}] + list(body.get("prompt") or [])
            _siap_ulang()
            r = sesi.post(CHAT_URL, headers=hdr, data=body_bytes, timeout=_timeout_http(), stream=True)
            r_box[0] = r

        if (r.status_code == 400 and not cancel_ev.is_set()
                and any(k in body for k in ("maxResponseTokens", "temperature", "topP", "stripThinkingResponse", "conversationType"))
                and any(w in _err_l(r) for w in ("maxresponsetokens", "temperature", "topp", "sampling", "reasoning", "stripthinking", "conversationtype"))):
            _tutup_resp(r)
            for k in ("maxResponseTokens", "temperature", "topP", "stripThinkingResponse", "conversationType"):
                body.pop(k, None)
            _siap_ulang()
            r = sesi.post(CHAT_URL, headers=hdr, data=body_bytes, timeout=_timeout_http(), stream=True)
            r_box[0] = r

        if r.status_code == 400 and not cancel_ev.is_set() and body.get("enableLargeContextChat"):
            _tutup_resp(r)
            body.pop("enableLargeContextChat", None)
            _siap_ulang()
            r = sesi.post(CHAT_URL, headers=hdr, data=body_bytes, timeout=_timeout_http(), stream=True)
            r_box[0] = r
            if r.status_code == 200:
                with _LCC_LOCK:
                    _LCC[0] = False
            else:
                # Melepas LCC tidak menyembuhkan 400 (atau terkena 401/429/5xx) ->
                # JANGAN racuni `_LCC` secara permanen!
                body["enableLargeContextChat"] = True
                body_bytes = _encode_body(body)

        if r.status_code == 400 and not cancel_ev.is_set() and any(k in body for k in ("maxResponseTokens", "temperature", "topP", "stripThinkingResponse", "conversationType")):
            _tutup_resp(r)
            for k in ("maxResponseTokens", "temperature", "topP", "stripThinkingResponse", "conversationType"):
                body.pop(k, None)
            _siap_ulang()
            r = sesi.post(CHAT_URL, headers=hdr, data=body_bytes, timeout=_timeout_http(), stream=True)
            r_box[0] = r

        if r.status_code in (401, 403) and not cancel_ev.is_set():
            orig_status = r.status_code
            orig_rem = r.headers.get("x-ratelimit-remaining")
            orig_err = _rapikan_pesan_error(_baca_body_err(r))
            _tutup_resp(r)
            r = None
            r_box[0] = None
            try:
                tok_baru = TOK.get(paksa=True)
            except Exception:
                tok_baru = None
            if tok_baru:
                body["requestId"] = str(uuid.uuid4())
                hdr["x-venice-request-timestamp-ms"] = str(int(time.time() * 1000))
                hdr["x-venice-client-attestation"] = tok_baru
                body_bytes = _encode_body(body)
                r = sesi.post(CHAT_URL, headers=hdr, data=body_bytes, timeout=_timeout_http(),
                              stream=True)
                r_box[0] = r
            else:
                return "", orig_status, orig_rem, (orig_err or "token attestation gagal diperbarui")
        if cancel_ev.is_set() or (stop_check and stop_check()):
            sesi_rusak = True
            return "", 499, 0, "dibatalkan pengelola"
        if r.status_code != 200:
            err = _rapikan_pesan_error(_baca_body_err(r))
            return "", r.status_code, r.headers.get("x-ratelimit-remaining"), \
                err or ("HTTP %s tanpa body" % r.status_code)

        ans_parts = []
        ans_len = [0]
        cadangan = ""
        jenis = {}
        dalam_think = [False]
        saw_think_open = [False]
        reas_aktif = bool(body.get("reasoning"))
        serving_model = [None]
        refs = []

        def emit(potong):
            if not potong:
                return
            off = ans_len[0]
            ans_parts.append(potong)
            ans_len[0] = off + len(potong)
            if on_delta:
                on_delta(off, potong)

        def proses(ln):
            """Urai satu baris NDJSON Classic (`content`/`meta`/`status`/`fallback`). Kembalikan True kalau ada kemajuan nyata."""
            nonlocal cadangan
            try:
                o = json.loads(ln)
            except Exception:
                return False
            if not isinstance(o, dict):
                return False
            k = o.get("kind") or "(tanpa kind)"
            jenis[k] = jenis.get(k, 0) + 1
            if k == "meta":
                sm = o.get("servingModelId")
                if isinstance(sm, str) and sm and serving_model[0] != sm:
                    serving_model[0] = sm
                    if sm != body.get("modelId"):
                        print("[worker] FALLBACK model: diminta=%s dilayani=%s"
                              % (body.get("modelId"), sm),
                              file=sys.stderr, flush=True)
                rf = o.get("references")
                if isinstance(rf, list) and rf:
                    refs[:] = rf
                return False
            if k == "status":
                # Event progres web-search ("Searching the web..."): JANGAN bocorkan ke cadangan/output.
                return False
            if k == "fallback":
                print("[worker] FALLBACK event: %s" % str(o)[:200],
                      file=sys.stderr, flush=True)
                return False
            if k in ("reasoning", "thinking"):
                potong = ""
                for fk in ("content", "reasoning_content", "reasoning", "thinking"):
                    fv = o.get(fk)
                    if isinstance(fv, str) and fv:
                        potong = fv
                        break
                if potong:
                    if not dalam_think[0]:
                        dalam_think[0] = True
                        saw_think_open[0] = True
                        emit("<think>")
                    emit(potong)
                    return True
                return False
            if k == "content":
                # Venice Classic mengirim penalaran pada field `reasoning_content` di dalam `kind="content"`.
                rc = o.get("reasoning_content")
                potong = o.get("content")
                if not isinstance(potong, str):
                    potong = ""
                maju = False
                if isinstance(rc, str) and rc:
                    if not dalam_think[0]:
                        dalam_think[0] = True
                        saw_think_open[0] = True
                        emit("<think>")
                    emit(rc)
                    maju = True
                if potong:
                    if dalam_think[0]:
                        dalam_think[0] = False
                        emit("</think>")
                        emit(potong)
                    else:
                        low_p = potong.lower()
                        if "<think>" in low_p or "<thought>" in low_p or "<reasoning>" in low_p:
                            saw_think_open[0] = True
                            emit(potong)
                        elif reas_aktif and not saw_think_open[0] and ans_len[0] == 0:
                            idx_ct = low_p.find("</think>")
                            if idx_ct >= 0:
                                saw_think_open[0] = True
                                before = potong[:idx_ct]
                                after = potong[idx_ct + 8:]
                                if before:
                                    emit("<think>" + before + "</think>")
                                if after:
                                    emit(after)
                            else:
                                emit(potong)
                        else:
                            emit(potong)
                    maju = True
                return maju
            potong = ""
            for f in ("content", "text", "reasoning_content", "reasoning", "thinking", "delta"):
                v = o.get(f)
                if isinstance(v, str) and v:
                    potong += v
            if potong:
                cadangan += potong
            return False

        try:
            for ln in r.iter_lines():
                if cancel_ev.is_set() or (stop_check and stop_check()):
                    sesi_rusak = True
                    return "", 499, 0, "dibatalkan pengelola"
                if isinstance(ln, bytes):
                    ln = ln.decode("utf-8", "replace")
                if not ln:
                    continue
                teks_datang = proses(ln)
                if teks_datang and on_maju:
                    on_maju(len(ln))
        except Exception:
            sesi_rusak = True
            if cancel_ev.is_set() or (stop_check and stop_check()):
                return "", 499, 0, "dibatalkan pengelola"
            raise

        if cancel_ev.is_set() or (stop_check and stop_check()):
            sesi_rusak = True
            return "", 499, 0, "dibatalkan pengelola"

        if dalam_think[0]:
            dalam_think[0] = False
            emit("</think>")

        ans = "".join(ans_parts)
        if (body.get("webEnabled") and refs
                and (not isinstance(opts, dict) or opts.get("web_citations", True) is not False)
                and ans.strip()):
            blok_ref = _format_referensi(refs)
            if blok_ref:
                emit(blok_ref)
                ans = "".join(ans_parts)

        if not ans.strip() and cadangan.strip():
            ans = cadangan

        if not ans.strip():
            err = ("kosong; jenis=%s contoh=%s"
                   % ({k: v for k, v in list(jenis.items())[:6]},
                      cadangan[:120]))[:300]
        else:
            err = ""
        return ans.strip(), r.status_code, \
            r.headers.get("x-ratelimit-remaining"), err
    except Exception:
        sesi_rusak = True
        if cancel_ev.is_set() or (stop_check and stop_check()):
            return "", 499, 0, "dibatalkan pengelola"
        raise
    finally:
        selesai_ask.set()
        _tutup_resp(r)
        if hasattr(sesi, "set_cancel_event"):
            try:
                sesi.set_cancel_event(None)
            except Exception:
                pass
        if sesi_milik_pemanggil:
            # Sesi milik backend lokal: pemanggil yang menutup / memakai ulang.
            if sesi_rusak:
                try:
                    sesi.close()
                except Exception:
                    pass
        elif sesi_rusak:
            _rilis_sesi(rusak=True)


def listen(stop, on_msg, topic=None, wid=None):
    """Dengarkan topik perintah broadcast & unicast lewat MQTT, sambung ulang kalau putus."""
    topik = topic or TOPIC
    w_id = wid or WID
    unicast_topik = (topik + "-" + w_id) if topik and w_id else ""
    while not stop.is_set():
        c = None
        try:
            c = mqtt.Client(host=MQTT_HOST, port=MQTT_PORT,
                            client_id="vw" + WID, tls=MQTT_TLS,
                            username=MQTT_USER, password=MQTT_PASS)

            def cb(t, payload):
                if stop.is_set():
                    return
                try:
                    on_msg({"topic": t, "message": payload})
                except Exception:
                    pass

            c.on_message = cb
            c.connect()
            c.subscribe(topik)
            if unicast_topik:
                c.subscribe(unicast_topik)
            c.start()
            _BUS[0] = c
            _BUS_READY.set()
            print("listen mqtt %s:%d topik=%s" % (MQTT_HOST, MQTT_PORT, topik),
                  flush=True)
            while c.connected and not stop.is_set():
                c._stop.wait(0.5)
            _BUS[0] = None
            _BUS_READY.clear()
            c.close()
            print("mqtt putus, sambung ulang", flush=True)
        except Exception as e:
            _BUS[0] = None
            _BUS_READY.clear()
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass
            print("mqtt error: %s" % str(e)[:120], flush=True)
        if not stop.is_set():
            stop.wait(1.0)


def _baca_prompt(task):
    """Ekstrak prompt dari payload tugas MQTT (mendukung `_raw_z` biner maupun `prompt_z` zlib+base64)."""
    if task.get("_z_kind") == "prompt" and isinstance(task.get("_raw_z"), (bytes, bytearray, memoryview)):
        return mqtt._safe_zlib_decompress(task["_raw_z"]).decode("utf-8")
    pz = task.get("prompt_z")
    if isinstance(pz, str) and pz:
        return zlib.decompress(base64.b64decode(pz.encode("ascii"))).decode("utf-8")
    return task.get("prompt", "")


def _reattach_turn_imgs(data, task):
    t_imgs = task.get("_turn_imgs")
    if isinstance(t_imgs, list) and isinstance(data, list):
        for entry in t_imgs:
            if isinstance(entry, (list, tuple)) and len(entry) == 3:
                idx, k, val = entry
                if (isinstance(idx, int) and 0 <= idx < len(data)
                        and isinstance(data[idx], dict)
                        and k in ("images", "imagePath")
                        and isinstance(val, list)):
                    data[idx][k] = val
    return data


def _baca_turns(task):
    """Ekstrak daftar `turns` natif dari payload tugas MQTT (`_raw_z`, `turns_z`, atau `turns`)."""
    if task.get("_z_kind") == "turns" and isinstance(task.get("_raw_z"), (bytes, bytearray, memoryview)):
        try:
            data = json.loads(mqtt._safe_zlib_decompress(task["_raw_z"]).decode("utf-8"))
            if isinstance(data, list):
                return _reattach_turn_imgs(data, task)
        except Exception:
            return None
    tz = task.get("turns_z")
    if isinstance(tz, str) and tz:
        try:
            data = json.loads(zlib.decompress(base64.b64decode(tz.encode("ascii"))).decode("utf-8"))
            if isinstance(data, list):
                return _reattach_turn_imgs(data, task)
        except Exception:
            return None
    t = task.get("turns")
    return _reattach_turn_imgs(t, task) if isinstance(t, list) else None


class WorkerRuntime:
    """State dan dispatcher pesan untuk satu instance worker."""

    def __init__(self, wid=None, pool_topic=None, cap=None, idle=None,
                 pub_fn=None, ask_fn=None, bus_key=None, run_topic=None):
        self.wid = wid or WID
        self.pool_topic = pool_topic if pool_topic is not None else POOL
        self.run_topic = run_topic if run_topic is not None else TOPIC
        self.unicast_topic = (self.run_topic + "-" + self.wid) if self.run_topic else ""
        self.bus_key = BUS_KEY if bus_key is None else bus_key
        self._replay = mqtt.ReplayGuard()
        self.cap = CAP if cap is None else int(cap)
        self.idle = IDLE if idle is None else int(idle)
        if pub_fn is not None:
            self._pub = pub_fn
        else:
            self._pub = lambda t, pl, penting=False: publish(
                t, pl, penting=penting, bus_key=self.bus_key)
        self._ask = ask_fn or ask

        self.stop = threading.Event()
        self.draining = threading.Event()
        now = time.monotonic()
        self.last_task = now     # HANYA diperbarui oleh tugas nyata, BUKAN ping!
        self.yatim_at = now      # Diperbarui oleh sapaan `ping` dari pengelola.
        self.used = 0
        self.doing = 0
        self.seen = {}           # tid -> payload hasil (dedupe kirim ulang)
        self.batal_set = set()   # tid yang dibatalkan pengelola
        self.kunci = threading.Lock()
        self._state_cond = threading.Condition(self.kunci)

    def _is_cancelled(self, tid):
        with self.kunci:
            return tid in self.batal_set

    def _should_exit_locked(self, now=None):
        now = time.monotonic() if now is None else now
        if self.used >= self.cap and self.doing == 0:
            return True
        if self.stop.is_set() and self.doing == 0:
            return True
        if self.draining.is_set() and self.doing == 0:
            return True
        if self.doing == 0 and (now - self.last_task > self.idle):
            return True
        return False

    def should_exit(self, now=None):
        now = time.monotonic() if now is None else now
        with self.kunci:
            return self._should_exit_locked(now=now)

    def on_msg(self, o):
        raw = o.get("message", "")
        msg_topic = o.get("topic")
        if self.bus_key:
            allowed = (self.run_topic, self.unicast_topic) if self.unicast_topic else (self.run_topic,)
            if msg_topic is not None:
                if msg_topic not in allowed:
                    return
                topics_try = (msg_topic,)
            else:
                topics_try = allowed
            task = None
            last_err = None
            for tp in topics_try:
                try:
                    task = mqtt.open_frame_obj(self.bus_key, tp, raw,
                                               replay_guard=self._replay)
                    break
                except Exception as e:
                    last_err = e
            if task is None:
                now_drop = time.monotonic()
                tampilkan = False
                with _DROP_LOG_LOCK:
                    if now_drop - _DROP_LOG_AT[0] >= 30.0:
                        _DROP_LOG_AT[0] = now_drop
                        tampilkan = True
                if tampilkan:
                    print("[worker] frame MQTT non-VE3/rusak dibuang: %s" % str(last_err)[:120],
                          file=sys.stderr, flush=True)
                return
        else:
            if isinstance(raw, (bytes, bytearray, memoryview)):
                raw = bytes(raw).decode("utf-8", "replace")
            try:
                task = json.loads(raw)
            except Exception:
                return
        if not isinstance(task, dict):
            return

        jenis = task.get("t")
        if jenis == "ping":
            # Sapaan pengelola: perbarui `yatim_at` SAJA, JANGAN sentuh `last_task`
            # supaya timer IDLE tetap berjalan saat tidak ada tugas nyata.
            with self.kunci:
                self.yatim_at = time.monotonic()
            return

        if jenis == "retire":
            if task.get("to") in (self.wid, "any"):
                with self.kunci:
                    d = self.doing
                    self.draining.set()
                    self._state_cond.notify_all()
                print("diperintahkan pensiun (tunggu %d chat selesai)" % d,
                      flush=True)
            return

        if jenis == "cancel":
            cid = task.get("id")
            if task.get("to") in (self.wid, "any") and cid:
                with self.kunci:
                    self.batal_set.add(cid)
            return

        if jenis != "ask":
            return
        if task.get("to") not in (self.wid, "any"):
            return

        tid = task.get("id", "")
        if self.draining.is_set():
            self._pub(self.pool_topic, {"t": "busy", "id": self.wid, "tid": tid,
                                        "why": "pensiun"}, penting=True)
            return

        tolak_penuh = False
        with self.kunci:
            ulang = tid in self.seen
            lama = self.seen.get(tid)
            if not ulang:
                if self.used + self.doing >= self.cap:
                    tolak_penuh = True
                else:
                    self.seen[tid] = None
                    self.doing += 1
                    self.last_task = time.monotonic()

        if tolak_penuh:
            self._pub(self.pool_topic, {"t": "busy", "id": self.wid, "tid": tid,
                                        "why": "jatah penuh"}, penting=True)
            return

        self._pub(self.pool_topic, {"t": "ack", "id": self.wid, "tid": tid},
                  penting=True)

        if ulang:
            if lama:
                self._pub(self.pool_topic, lama, penting=True)
            return

        threading.Thread(target=self._kerja, args=(tid, task), daemon=True).start()

    def _kerja(self, tid, task):
        t1 = time.monotonic()
        mau_stream = bool(task.get("stream"))
        nadi_stop = threading.Event()
        maju = [0]

        def nadi():
            terakhir = maju[0]
            while not nadi_stop.wait(10):
                if maju[0] != terakhir:
                    terakhir = maju[0]
                    self._pub(self.pool_topic, {"t": "n", "id": self.wid, "tid": tid})

        threading.Thread(target=nadi, daemon=True).start()

        buf = []
        buf_len = [0]
        off_awal = [0]
        last_flush = [time.monotonic()]
        delta_utuh = [True]
        stream_len = [0]
        stream_crc = [0]
        trim_started = [False]
        trim_ws = []
        trim_len = [0]
        trim_crc = [0]
        kunci_delta = threading.Lock()

        def flush(paksa=False):
            with kunci_delta:
                if not buf:
                    return
                now = time.monotonic()
                # Ambang flush dipertahankan kecil: tiap delay di sini langsung
                # menambah latensi token ke klien (bukan hanya mengurangi jumlah
                # paket MQTT), jadi jangan menahan delta lebih lama dari ~1 chunk.
                # `off_awal[0] == 0` berarti ini flush pertama: kirim seketika.
                if (not paksa and off_awal[0] > 0
                        and buf_len[0] < _FLUSH_MIN_CHARS
                        and (now - last_flush[0]) < _FLUSH_MAX_DETIK):
                    return
                teks = "".join(buf)
                buf.clear()
                buf_len[0] = 0
                last_flush[0] = now
                offset_kirim = off_awal[0]
                off_awal[0] += len(teks)
            if self._pub(self.pool_topic, {"t": "d", "id": self.wid, "tid": tid,
                                           "o": offset_kirim, "c": teks}) is False:
                delta_utuh[0] = False

        def on_delta(off, teks):
            if not mau_stream:
                return
            if off < 0:
                with kunci_delta:
                    buf.clear()
                    buf_len[0] = 0
                    off_awal[0] = 0
                    delta_utuh[0] = True
                    stream_len[0] = 0
                    stream_crc[0] = 0
                    trim_started[0] = False
                    trim_ws.clear()
                    trim_len[0] = 0
                    trim_crc[0] = 0
                if self._pub(self.pool_topic, {"t": "d", "id": self.wid, "tid": tid,
                                               "o": -1, "c": ""}) is False:
                    delta_utuh[0] = False
                return
            with kunci_delta:
                buf.append(teks)
                buf_len[0] += len(teks)
                stream_len[0] += len(teks)
                stream_crc[0] = zlib.crc32(teks.encode("utf-8"), stream_crc[0])
                s_tr = teks if trim_started[0] else teks.lstrip()
                if s_tr:
                    trim_started[0] = True
                    s_rt = s_tr.rstrip()
                    if not s_rt:
                        trim_ws.append(s_tr)
                    else:
                        if trim_ws:
                            ws_str = "".join(trim_ws)
                            trim_len[0] += len(ws_str)
                            trim_crc[0] = zlib.crc32(ws_str.encode("utf-8"), trim_crc[0])
                            trim_ws.clear()
                        trim_len[0] += len(s_rt)
                        trim_crc[0] = zlib.crc32(s_rt.encode("utf-8"), trim_crc[0])
                        if len(s_rt) < len(s_tr):
                            trim_ws.append(s_tr[len(s_rt):])
            flush()

        def catat_maju(n):
            maju[0] += n

        try:
            prompt_teks = _baca_prompt(task)
            task_opts = dict(task["opts"]) if isinstance(task.get("opts"), dict) else {}
            turns = _baca_turns(task)
            if turns:
                task_opts["turns"] = turns
            ans, status, rem, err = self._ask(
                prompt_teks,
                on_delta=on_delta,
                on_maju=catat_maju,
                stop_check=lambda: self._is_cancelled(tid),
                opts=task_opts or None)
        except Exception as e:
            nadi_stop.set()
            _rilis_sesi()
            with self.kunci:
                self.doing = max(0, self.doing - 1)
                self.last_task = time.monotonic()
                res = {"t": "res", "id": self.wid, "tid": tid,
                       "err": str(e)[:150], "used": self.used}
                self.seen[tid] = res
                self._state_cond.notify_all()
            self._pub(self.pool_topic, res, penting=True)
            return

        _rilis_sesi()
        if self._is_cancelled(tid):
            nadi_stop.set()
            with self.kunci:
                if status == 200 and ans:
                    self.used += 1
                self.doing = max(0, self.doing - 1)
                self.last_task = time.monotonic()
                self.batal_set.discard(tid)
                self.seen.pop(tid, None)
                self._state_cond.notify_all()
            print("[kerja] tugas %s dibatalkan pengelola, keluar" % tid, flush=True)
            return

        nadi_stop.set()
        if mau_stream:
            flush(paksa=True)
        ms = int((time.monotonic() - t1) * 1000)
        ans_bytes = ans.encode("utf-8") if ans else b""
        ans_crc = zlib.crc32(ans_bytes) if ans_bytes else 0
        with kunci_delta:
            s_len = stream_len[0]
            s_crc = stream_crc[0]
            t_len = trim_len[0]
            t_crc = trim_crc[0]
        bisa_streamed = bool(
            mau_stream and delta_utuh[0] and status == 200 and not err and ans
            and s_len > 0 and t_len == len(ans) and t_crc == ans_crc
        )
        pakai_ans_z = bool(
            not bisa_streamed and not self.bus_key and task.get("z_res")
            and status == 200 and not err and ans and len(ans) >= 4096
        )
        ans_z = (
            base64.b64encode(zlib.compress(ans_bytes, level=3)).decode("ascii")
            if pakai_ans_z else ""
        )
        with self.kunci:
            if status == 200 and ans:
                self.used += 1
            n = self.used
            self.doing = max(0, self.doing - 1)
            self.last_task = time.monotonic()
            res = {"t": "res", "id": self.wid, "tid": tid,
                   "ms": ms, "status": status, "rem": rem,
                   "err": err, "used": n}
            if bisa_streamed:
                res["streamed"] = True
                res["ans_len"] = s_len
                res["ans_crc"] = s_crc
            elif pakai_ans_z and len(ans_z) < len(ans):
                res["streamed"] = False
                res["ans_z"] = ans_z
            else:
                res["streamed"] = False
                res["ans"] = ans
            seen_res = {**res, "ans": ans, "streamed": False}
            seen_res.pop("ans_z", None)
            seen_res.pop("ans_len", None)
            seen_res.pop("ans_crc", None)
            self.seen[tid] = seen_res
            if len(self.seen) > 200:
                self.seen.pop(next(iter(self.seen)))
            self._state_cond.notify_all()
        self._pub(self.pool_topic, res, penting=True)
        print("  %s -> %dms status=%s rem=%s err=%s len=%d" % (
            tid, ms, status, rem, err[:60], len(ans or "")), flush=True)


def main():
    topik = TOPIC or os.environ.get("TOPIC", "")
    if not topik:
        sys.exit("env TOPIC wajib diisi")
    pool_topik = POOL or os.environ.get("POOL") or (topik + "-p")

    t0 = time.monotonic()
    rt = WorkerRuntime(wid=WID, pool_topic=pool_topik, cap=CAP, idle=IDLE,
                       run_topic=topik)

    ip_box = ["?"]

    def _cari_ip():
        try:
            ip_box[0] = _session().get("https://api.ipify.org", timeout=4).text.strip() or "?"
        except Exception:
            pass
        finally:
            _rilis_sesi()

    def _panaskan_tok():
        try:
            TOK.warm()
        except Exception as e:
            print("gagal panaskan token: %s" % str(e)[:120], flush=True)
        finally:
            _rilis_sesi()

    ip_th = threading.Thread(target=_cari_ip, daemon=True)
    warm_th = threading.Thread(target=_panaskan_tok, daemon=True)
    ip_th.start()
    warm_th.start()

    threading.Thread(target=listen, args=(rt.stop, rt.on_msg, topik), daemon=True).start()
    threading.Thread(target=_pengirim, args=(rt.stop,), daemon=True).start()
    if _BUS[0] is None and not rt.stop.is_set():
        _BUS_READY.wait(timeout=20.0)

    if _BUS[0] is None:
        print("mqtt tidak tersambung dalam 20s, keluar", flush=True)
        rt.stop.set()
        with _KIRIM_LOCK:
            _KIRIM_COND.notify_all()
        return

    warm_th.join(timeout=10.0)
    ip_th.join(timeout=0.1)
    ip = ip_box[0]

    publish(pool_topik, {"t": "up", "id": WID, "ip": ip, "v": VER_WORKER,
                         "uc": True,
                         "warm": int((time.monotonic() - t0) * 1000)},
            bus_key=rt.bus_key)
    print("worker %s siap ip=%s warm=%dms" % (
        WID, ip, (time.monotonic() - t0) * 1000), flush=True)

    def beat():
        while not rt.stop.is_set() and not rt.draining.is_set():
            if rt.stop.wait(15) or rt.draining.is_set():
                return
            with rt.kunci:
                used_now = rt.used
            publish(pool_topik, {"t": "up", "id": WID, "ip": ip, "beat": True,
                                 "v": VER_WORKER, "uc": True, "used": used_now},
                    bus_key=rt.bus_key)
            with rt.kunci:
                yatim_age = time.monotonic() - rt.yatim_at
                if yatim_age > 90:
                    print("tidak disapa pengelola 90s, keluar (yatim)", flush=True)
                    # Pakai draining agar main() sempat mengirim `down` sebelum bus dimatikan!
                    rt.draining.set()
                    rt._state_cond.notify_all()
                    return

    threading.Thread(target=beat, daemon=True).start()

    with rt.kunci:
        while not rt._should_exit_locked():
            sisa_idle = max(0.05, (rt.last_task + rt.idle) - time.monotonic()) if rt.doing == 0 else 5.0
            rt._state_cond.wait(timeout=min(5.0, sisa_idle))

    with rt.kunci:
        used_final = rt.used
    # Kirim laporan `down` SEBELUM menyetel `stop`, lalu tunggu antrean penting terkuras.
    publish(pool_topik, {"t": "down", "id": WID, "used": used_final},
            penting=True, bus_key=rt.bus_key)
    flush_dl = time.monotonic() + 2.0
    with _KIRIM_LOCK:
        while any(p for _, _, p in _KIRIM):
            sisa_fl = flush_dl - time.monotonic()
            if sisa_fl <= 0:
                break
            _KIRIM_COND.wait(timeout=sisa_fl)
    rt.stop.wait(0.05)
    rt.stop.set()
    with _KIRIM_LOCK:
        _KIRIM_COND.notify_all()
    print("worker %s keluar, dipakai %d kali" % (WID, used_final), flush=True)


if __name__ == "__main__":
    main()
