"""Klien MQTT 3.1.1 minimal — tanpa dependensi, hardened untuk koneksi jangka panjang.

Dipakai oleh `worker.py` (di runner GitHub) dan `pool.py` (di mesin lokal).
Mendukung CONNECT/CONNACK, PUBLISH (QoS 0/1 PUBACK), SUBSCRIBE/SUBACK,
PINGREQ/PINGRESP, deteksi koneksi half-open TCP, batas ukuran paket maksimum,
`selectors` tanpa batas 1024 FD, enkripsi AEAD Encrypt-then-MAC (`seal_frame` /
`open_frame` + `ReplayGuard`), serta penutupan socket yang thread-safe.
"""
import base64
import hashlib
import hmac
import json
import math
import secrets
import selectors
import socket
import ssl
import struct
import threading
import time
import uuid
import zlib

CONNECT, CONNACK, PUBLISH, PUBACK, SUBSCRIBE = 1, 2, 3, 4, 8
SUBACK, PINGREQ, PINGRESP, DISCONNECT = 9, 12, 13, 14

# Batas atas payload satu paket MQTT (16 MiB) untuk mencegah OOM dari frame korup.
MAX_PACKET_SIZE = 16 * 1024 * 1024


# ------------------------------------------------ autentikasi & enkripsi frame
_XOR_CHUNK = 262144  # 256 KiB per chunk (cepat & hemat RAM untuk big-int XOR)


def _xor_bytes(data, ks):
    """XOR dua bytes-like sama panjang secara cepat (stdlib murni, chunked)."""
    n = len(data)
    if n == 0:
        return b""
    if n <= _XOR_CHUNK:
        return (int.from_bytes(data, "little") ^ int.from_bytes(ks, "little")).to_bytes(n, "little")
    mv_d = memoryview(data)
    mv_k = memoryview(ks)
    out = bytearray(n)
    mv_o = memoryview(out)
    for i in range(0, n, _XOR_CHUNK):
        end = i + _XOR_CHUNK
        if end > n:
            end = n
        ln = end - i
        mv_o[i:end] = (
            int.from_bytes(mv_d[i:end], "little") ^ int.from_bytes(mv_k[i:end], "little")
        ).to_bytes(ln, "little")
    return bytes(out)


def _stream_xor_v2(key_b, nonce, data):
    """Stream cipher VE3 berbasis HMAC-SHA256 + SHAKE-256 XOF (1 panggilan C OpenSSL, stdlib murni)."""
    if not data:
        return b""
    enc_key = hmac.new(key_b, b"venice-enc-v2:" + nonce, hashlib.sha256).digest()
    ks = hashlib.shake_256(enc_key).digest(len(data))
    return _xor_bytes(data, ks)


_VE3_MAGIC = b"VE3"
_VE3_HDR = struct.Struct("!3sBQ16s32s")  # 60 byte header biner (0% bloat Base64/JSON)
_VE3_FLAG_ZLIB = 0x01
_VE3_FLAG_HYBRID = 0x02
_VE3_FLAG_TURNS = 0x04


def _hitung_mac_v3(key_b, flags, nonce, topic, ts_ms, ct):
    mac_key = hmac.new(key_b, b"venice-mac-v3:" + nonce, hashlib.sha256).digest()
    h = hmac.new(mac_key, struct.pack("!BQ", int(flags), int(ts_ms)), hashlib.sha256)
    h.update((topic or "").encode("utf-8"))
    h.update(b"\x00")
    h.update(nonce)
    h.update(ct)
    return h.digest()


def _safe_zlib_decompress(data):
    """Dekompresi zlib berbatas MAX_PACKET_SIZE (anti zip-bomb)."""
    try:
        dobj = zlib.decompressobj()
        out = dobj.decompress(data, MAX_PACKET_SIZE + 1)
        if dobj.unconsumed_tail or len(out) > MAX_PACKET_SIZE:
            raise ValueError("dekompresi frame melebihi batas")
        tail = dobj.flush()
        if tail:
            if len(out) + len(tail) > MAX_PACKET_SIZE:
                raise ValueError("dekompresi frame melebihi batas")
            out += tail
        return out
    except ValueError:
        raise
    except Exception:
        raise ValueError("kompresi zlib frame rusak")


class ReplayGuard:
    """Pelindung replay nonce berbatas TTL & ukuran memori (thread-safe)."""

    def __init__(self, ttl=240.0, max_size=8192):
        self.ttl = float(ttl)
        self.max_size = int(max_size)
        self._seen = {}
        self._lock = threading.Lock()

    def check_and_add(self, nonce_bytes):
        """True jika nonce baru (sah); False jika replay/duplikat."""
        now = time.monotonic()
        with self._lock:
            if len(self._seen) >= self.max_size:
                for k in [k for k, exp in list(self._seen.items()) if exp <= now]:
                    self._seen.pop(k, None)
                kelebihan = len(self._seen) - self.max_size + 1
                if kelebihan > 0:
                    for k in sorted(list(self._seen),
                                    key=lambda x: self._seen.get(x, 0))[:kelebihan]:
                        self._seen.pop(k, None)
            exp = self._seen.get(nonce_bytes)
            if exp is not None and exp > now:
                return False
            self._seen[nonce_bytes] = now + self.ttl
            return True


def seal_frame(key, topic, payload, binary=True):
    """Bungkus payload ke frame biner AEAD Encrypt-then-MAC `VE3` (protokol v29, 0% Base64)."""
    key_b = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    nonce = secrets.token_bytes(16)
    ts_ms = int(time.time() * 1000)

    flags = 0
    pt = None
    if isinstance(payload, dict) and isinstance(payload.get("_raw_z"), (bytes, bytearray, memoryview)):
        raw_z = bytes(payload["_raw_z"])
        if raw_z:
            is_turns = payload.get("_z_kind") == "turns"
            meta = {k: v for k, v in payload.items() if k not in ("_raw_z", "_z_kind")}
            meta_b = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            pt = struct.pack("!I", len(meta_b)) + meta_b + raw_z
            flags = _VE3_FLAG_HYBRID | (_VE3_FLAG_TURNS if is_turns else 0)
    elif isinstance(payload, dict) and ("turns_z" in payload or "prompt_z" in payload):
        is_turns = "turns_z" in payload
        z_field = "turns_z" if is_turns else "prompt_z"
        z_b64 = payload.get(z_field)
        if isinstance(z_b64, str) and z_b64:
            raw_z = base64.b64decode(z_b64.encode("ascii"))
            meta = {k: v for k, v in payload.items() if k != z_field}
            meta_b = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            pt = struct.pack("!I", len(meta_b)) + meta_b + raw_z
            flags = _VE3_FLAG_HYBRID | (_VE3_FLAG_TURNS if is_turns else 0)
    if pt is None:
        if isinstance(payload, bytes):
            pt = payload
        elif isinstance(payload, str):
            pt = payload.encode("utf-8")
        else:
            pt = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(pt) >= 512:
            pt_z = zlib.compress(pt, level=3)
            if len(pt_z) + 8 < len(pt):
                pt = pt_z
                flags = _VE3_FLAG_ZLIB
    ct = _stream_xor_v2(key_b, nonce, pt)
    tag = _hitung_mac_v3(key_b, flags, nonce, topic, ts_ms, ct)
    return _VE3_HDR.pack(_VE3_MAGIC, flags, ts_ms, nonce, tag) + ct


def _open_ve3(key_b, topic, raw_bytes, replay_guard=None, max_skew_s=120.0):
    mv = memoryview(raw_bytes)
    if len(mv) < _VE3_HDR.size:
        raise ValueError("frame VE3 terlalu pendek")
    magic, flags, ts_ms, nonce, tag = _VE3_HDR.unpack_from(mv, 0)
    if magic != _VE3_MAGIC:
        raise ValueError("magic frame VE3 tidak cocok")
    if abs(time.time() * 1000.0 - float(ts_ms)) > float(max_skew_s) * 1000.0:
        raise ValueError("timestamp frame di luar jendela toleransi")
    ct = bytes(mv[_VE3_HDR.size:])
    expected = _hitung_mac_v3(key_b, flags, nonce, topic, ts_ms, ct)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("tanda tangan HMAC frame tidak cocok")
    if replay_guard is not None and not replay_guard.check_and_add(nonce):
        raise ValueError("frame MQTT replay terdeteksi")
    pt = _stream_xor_v2(key_b, nonce, ct)
    return flags, pt


def open_frame(key, topic, raw_msg, replay_guard=None, max_skew_s=120.0):
    """Verifikasi HMAC + kesegaran timestamp + anti-replay, lalu dekripsi frame biner `VE3` (v29)."""
    key_b = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if not isinstance(raw_msg, (bytes, bytearray, memoryview)) or len(raw_msg) < 3 or bytes(raw_msg[:3]) != _VE3_MAGIC:
        raise ValueError("frame MQTT wajib biner VE3 (v29)")
    flags, pt = _open_ve3(key_b, topic, raw_msg, replay_guard=replay_guard, max_skew_s=max_skew_s)
    if flags & _VE3_FLAG_HYBRID:
        if len(pt) < 4:
            raise ValueError("hybrid frame VE3 rusak")
        meta_len = struct.unpack_from("!I", pt, 0)[0]
        if meta_len > len(pt) - 4:
            raise ValueError("panjang meta VE3 tidak valid")
        meta = json.loads(bytes(pt[4:4 + meta_len]).decode("utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("meta VE3 bukan objek")
        z_field = "turns_z" if (flags & _VE3_FLAG_TURNS) else "prompt_z"
        meta[z_field] = base64.b64encode(pt[4 + meta_len:]).decode("ascii")
        return json.dumps(meta, ensure_ascii=False, separators=(",", ":"))
    if flags & _VE3_FLAG_ZLIB:
        pt = _safe_zlib_decompress(pt)
    return pt.decode("utf-8")


def open_frame_obj(key, topic, raw_msg, replay_guard=None, max_skew_s=120.0):
    """Dekripsi & langsung urai objek JSON dari frame biner `VE3` (nol Base64 untuk payload terkompresi)."""
    key_b = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if not isinstance(raw_msg, (bytes, bytearray, memoryview)) or len(raw_msg) < 3 or bytes(raw_msg[:3]) != _VE3_MAGIC:
        raise ValueError("frame MQTT wajib biner VE3 (v29)")
    flags, pt = _open_ve3(key_b, topic, raw_msg, replay_guard=replay_guard, max_skew_s=max_skew_s)
    if flags & _VE3_FLAG_HYBRID:
        if len(pt) < 4:
            raise ValueError("hybrid frame VE3 rusak")
        meta_len = struct.unpack_from("!I", pt, 0)[0]
        if meta_len > len(pt) - 4:
            raise ValueError("panjang meta VE3 tidak valid")
        meta = json.loads(bytes(pt[4:4 + meta_len]).decode("utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("meta VE3 bukan objek")
        meta["_raw_z"] = pt[4 + meta_len:]
        meta["_z_kind"] = "turns" if (flags & _VE3_FLAG_TURNS) else "prompt"
        return meta
    if flags & _VE3_FLAG_ZLIB:
        pt = _safe_zlib_decompress(pt)
    return json.loads(pt.decode("utf-8"))


def _str(s):
    b = s.encode("utf-8")
    return struct.pack("!H", len(b)) + b


def _varint(n):
    out = bytearray()
    while True:
        d = n % 128
        n //= 128
        if n:
            d |= 0x80
        out.append(d)
        if not n:
            return bytes(out)


def _packet(ptype, flags, body):
    return bytes([(ptype << 4) | flags]) + _varint(len(body)) + body


class Client:
    """Satu koneksi MQTT. `on_message(topic, payload_bytes)` dipanggil di thread pembaca."""

    def __init__(self, host="broker.hivemq.com", port=8883,
                 client_id=None, keepalive=60, tls=True,
                 username=None, password=None, ping_timeout=None):
        self.host = host
        self.port = port
        self.client_id = client_id or ("vq" + uuid.uuid4().hex[:10])
        self.keepalive = keepalive
        self.tls = tls
        if password and not username:
            raise ValueError("MQTT 3.1.1 melarang password tanpa username")
        self.username = username
        self.password = password
        self.sock = None
        self.on_message = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._sel_lock = threading.Lock()
        self._sel = None
        self._sel_sock = None
        self.connected = False
        self._buf_ba = bytearray()
        self._buf_off = 0
        self._pkt_id = 0
        self._loop_started = False
        self._subacks = {}       # pkt_id -> Event
        self._suback_rc = {}     # pkt_id -> return code byte
        self._ping_timeout = (float(ping_timeout) if ping_timeout is not None
                              else min(15.0, max(5.0, float(keepalive) * 0.4)))

    def _buf_len(self):
        return len(self._buf_ba) - self._buf_off

    def _buf_compact(self):
        if self._buf_off >= len(self._buf_ba):
            self._buf_ba.clear()
            self._buf_off = 0
        elif self._buf_off >= 65536 and self._buf_off * 2 >= len(self._buf_ba):
            del self._buf_ba[:self._buf_off]
            self._buf_off = 0

    def _close_selector(self):
        with self._sel_lock:
            sel = self._sel
            reg = self._sel_sock
            self._sel = None
            self._sel_sock = None
        if sel is not None:
            if reg is not None:
                try:
                    sel.unregister(reg)
                except Exception:
                    pass
            try:
                sel.close()
            except Exception:
                pass

    def _get_selector(self, s):
        with self._sel_lock:
            if self._stop.is_set():
                raise ConnectionError("MQTT dihentikan")
            if self._sel is None:
                self._sel = selectors.DefaultSelector()
                self._sel_sock = None
            if self._sel_sock is not s:
                if self._sel_sock is not None:
                    try:
                        self._sel.unregister(self._sel_sock)
                    except Exception:
                        pass
                    self._sel_sock = None
                self._sel.register(s, selectors.EVENT_READ)
                self._sel_sock = s
            return self._sel

    def __del__(self):
        try:
            self._close_selector()
        except Exception:
            pass

    # ------------------------------------------------------------- koneksi
    def connect(self, timeout=15):
        s = socket.create_connection((self.host, self.port), timeout=timeout)
        try:
            for lvl, opt in ((socket.SOL_SOCKET, socket.SO_KEEPALIVE),
                             (socket.IPPROTO_TCP, socket.TCP_NODELAY)):
                try:
                    s.setsockopt(lvl, opt, 1)
                except OSError:
                    pass
            s.settimeout(timeout)
            if self.tls:
                # Default port 8883 memakai TLS; jangan fallback ke plaintext.
                s = ssl.create_default_context().wrap_socket(
                    s, server_hostname=self.host)
                s.settimeout(timeout)
            self._close_selector()
            self.sock = s
            self._buf_ba.clear()
            self._buf_off = 0
            self._stop.clear()
            with self._lock:
                self._loop_started = False
                self._subacks.clear()
                self._suback_rc.clear()
            flags = 0x02  # clean session
            payload = _str(self.client_id)
            if self.username:
                flags |= 0x80
                payload += _str(self.username)
            if self.password:
                flags |= 0x40
                payload += _str(self.password)
            body = (_str("MQTT") + bytes([4, flags])
                    + struct.pack("!H", max(1, int(self.keepalive))) + payload)
            s.sendall(_packet(CONNECT, 0, body))
            # CONNACK: 20 02 00 00
            hdr = self._recv_exact(4, timeout=timeout)
            if hdr[0] >> 4 != CONNACK or hdr[3] != 0:
                raise RuntimeError("CONNACK gagal: %r" % (hdr,))
            self.connected = True
            return self
        except Exception:
            self.connected = False
            self.sock = None
            self._close_selector()
            try:
                s.close()
            except Exception:
                pass
            raise

    def _recv_exact(self, n, timeout=None):
        """Ambil tepat `n` byte; sisa yang berlebih disimpan di penyangga."""
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        while self._buf_len() < n:
            if deadline is not None:
                sisa = deadline - time.monotonic()
                if sisa <= 0:
                    raise socket.timeout("timeout membaca %d byte MQTT" % n)
                try:
                    self.sock.settimeout(sisa)
                except OSError:
                    pass
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("koneksi MQTT ditutup")
            self._buf_ba.extend(chunk)
            if self._buf_len() > MAX_PACKET_SIZE + 16:
                raise ConnectionError("penyangga MQTT melebihi batas")
        start = self._buf_off
        out = bytes(self._buf_ba[start:start + n])
        self._buf_off = start + n
        self._buf_compact()
        return out

    def _parse(self):
        """Urai satu paket dari penyangga TANPA memotongnya kalau belum utuh."""
        b = self._buf_ba
        off = self._buf_off
        end_buf = len(b)
        if end_buf - off < 2:
            return None
        mult, val, i = 1, 0, off + 1
        while True:
            if i >= end_buf:
                return None
            d = b[i]
            i += 1
            val += (d & 0x7F) * mult
            if not d & 0x80:
                break
            mult *= 128
            if mult > 128 ** 3:
                raise ConnectionError("panjang paket MQTT tidak masuk akal")
        if val > MAX_PACKET_SIZE:
            raise ConnectionError("paket MQTT terlalu besar: %d byte" % val)
        total = i + val
        if end_buf < total:
            return None
        b1 = b[off]
        body = bytes(b[i:total])
        self._buf_off = total
        self._buf_compact()
        return b1 >> 4, b1 & 0x0F, body

    def _read_packet(self, timeout=2.0):
        """Tunggu sampai satu paket utuh tanpa memblokir `publish()` pada SSLSocket.

        Memakai satu `selectors.DefaultSelector()` persisten per siklus hidup socket
        di luar `_lock` (nol FD churn epoll, bebas limit 1024 FD `select.select()`),
        serta buffer `bytearray` + kursor offset O(N).
        """
        p = self._parse()
        if p is not None:
            return p
        deadline = time.monotonic() + max(0.05, float(timeout))
        while p is None:
            if self._stop.is_set():
                raise ConnectionError("MQTT dihentikan")
            with self._lock:
                s = self.sock
                if s is None or not self.connected:
                    raise ConnectionError("koneksi MQTT ditutup")
                has_pending = getattr(s, "pending", lambda: 0)() > 0
            if not has_pending:
                sisa = deadline - time.monotonic()
                if sisa <= 0:
                    raise socket.timeout("belum ada paket MQTT")
                try:
                    sel = self._get_selector(s)
                    ready = sel.select(min(0.05, sisa))
                except (OSError, ValueError):
                    raise ConnectionError("socket MQTT ditutup")
                if not ready:
                    continue
            with self._lock:
                s = self.sock
                if s is None or not self.connected:
                    raise ConnectionError("koneksi MQTT ditutup")
                try:
                    s.settimeout(0.25)
                    chunk = s.recv(65536)
                except (socket.timeout, ssl.SSLWantReadError,
                        ssl.SSLWantWriteError, BlockingIOError):
                    continue
            if not chunk:
                raise ConnectionError("koneksi MQTT ditutup")
            self._buf_ba.extend(chunk)
            if self._buf_len() > MAX_PACKET_SIZE + 16:
                raise ConnectionError("penyangga MQTT melebihi batas")
            p = self._parse()
        return p

    def _dispatch_publish(self, flags, body):
        if len(body) < 2:
            raise ConnectionError("paket PUBLISH MQTT terlalu pendek")
        tlen = struct.unpack("!H", body[:2])[0]
        qos = (flags >> 1) & 3
        off = 2 + tlen + (2 if qos else 0)
        if off > len(body):
            raise ConnectionError("panjang topic PUBLISH MQTT rusak")
        if qos == 1:
            pkt_id = struct.unpack("!H", body[2 + tlen:2 + tlen + 2])[0]
            try:
                with self._lock:
                    self._sendall_locked(_packet(PUBACK, 0, struct.pack("!H", pkt_id)))
            except Exception:
                pass
        topic = body[2:2 + tlen].decode("utf-8", errors="replace")
        if self.on_message:
            try:
                self.on_message(topic, body[off:])
            except Exception:
                pass

    def _sendall_locked(self, data):
        if not self.sock or not self.connected:
            raise ConnectionError("MQTT tidak tersambung")
        try:
            # Timeout tulis longgar untuk payload besar terkompresi (hingga beberapa MB).
            self.sock.settimeout(30.0)
            self.sock.sendall(data)
        except Exception:
            self.connected = False
            raise

    # ------------------------------------------------------------- kirim
    def publish(self, topic, payload):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        pkt = _packet(PUBLISH, 0, _str(topic) + payload)
        with self._lock:
            self._sendall_locked(pkt)

    def subscribe(self, topic, qos=0, timeout=10.0):
        with self._lock:
            self._pkt_id = (self._pkt_id % 65535) + 1
            pid = self._pkt_id
            loop_aktif = self._loop_started
            ev = threading.Event() if loop_aktif else None
            if ev is not None:
                self._subacks[pid] = ev
            body = struct.pack("!H", pid) + _str(topic) + bytes([qos])
            try:
                self._sendall_locked(_packet(SUBSCRIBE, 0x02, body))
            except Exception:
                if ev is not None:
                    self._subacks.pop(pid, None)
                raise

        if loop_aktif:
            if not ev.wait(timeout):
                with self._lock:
                    self._subacks.pop(pid, None)
                    self._suback_rc.pop(pid, None)
                raise TimeoutError("SUBACK timeout untuk topik %s" % topic)
            with self._lock:
                self._subacks.pop(pid, None)
                rc = self._suback_rc.pop(pid, 0x80)
            if rc == 0x80:
                raise RuntimeError("SUBACK ditolak broker untuk topik %s" % topic)
            return

        # Sebelum loop() dijalankan, baca sinkron sampai SUBACK cocok tiba.
        deadline = time.monotonic() + timeout
        while True:
            sisa = deadline - time.monotonic()
            if sisa <= 0:
                self.connected = False
                raise TimeoutError("SUBACK timeout untuk topik %s" % topic)
            try:
                ptype, flags, body = self._read_packet(timeout=min(2.0, sisa))
            except socket.timeout:
                continue
            if ptype == SUBACK and len(body) >= 3:
                rpid = struct.unpack("!H", body[:2])[0]
                if rpid == pid:
                    if body[2] == 0x80:
                        raise RuntimeError("SUBACK ditolak broker untuk topik %s" % topic)
                    return
            elif ptype == PUBLISH:
                self._dispatch_publish(flags, body)

    def ping(self):
        pkt = _packet(PINGREQ, 0, b"")
        with self._lock:
            self._sendall_locked(pkt)

    def close(self):
        self._stop.set()
        with self._lock:
            s = self.sock
            self.sock = None
            self.connected = False
            evs = list(self._subacks.values())
            self._subacks.clear()
            self._suback_rc.clear()
            if s is not None:
                try:
                    s.settimeout(0.5)
                    s.sendall(_packet(DISCONNECT, 0, b""))
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass
        self._close_selector()
        for ev in evs:
            ev.set()

    # ------------------------------------------------------------- terima
    def loop(self):
        """Baca paket sampai koneksi putus. Dipanggil di thread sendiri."""
        with self._lock:
            self._loop_started = True
        last_ping = time.monotonic()
        awaiting_pingresp = False
        ping_sent_at = 0.0
        read_to = min(2.0, max(0.1, self._ping_timeout / 3.0))

        try:
            while not self._stop.is_set():
                s = self.sock
                if s is None or not self.connected:
                    return
                try:
                    ptype, flags, body = self._read_packet(timeout=read_to)
                except socket.timeout:
                    ptype = None
                except Exception:
                    self.close()
                    return

                if ptype == PUBLISH:
                    try:
                        self._dispatch_publish(flags, body)
                    except ConnectionError:
                        self.close()
                        return
                elif ptype == PINGRESP:
                    awaiting_pingresp = False
                elif ptype == SUBACK and len(body) >= 3:
                    rpid = struct.unpack("!H", body[:2])[0]
                    rc = body[2]
                    with self._lock:
                        self._suback_rc[rpid] = rc
                        ev = self._subacks.get(rpid)
                    if ev:
                        ev.set()

                now = time.monotonic()
                if awaiting_pingresp and (now - ping_sent_at >= self._ping_timeout):
                    # Koneksi TCP half-open: broker tidak membalas PINGREQ.
                    self.close()
                    return

                if not awaiting_pingresp and (now - last_ping >= self.keepalive * 0.6):
                    try:
                        self.ping()
                    except Exception:
                        self.close()
                        return
                    awaiting_pingresp = True
                    ping_sent_at = now
                    last_ping = now
        finally:
            self._stop.set()

    def start(self):
        with self._lock:
            self._loop_started = True
        t = threading.Thread(target=self.loop, daemon=True)
        t.start()
        return t
