#!/usr/bin/env python3
"""smbwalk - fast recursive SMB share lister (read-only).

Same job as `nxc -M spider_plus`, but SMB2/3 requests are pipelined: many
folders are in flight at once on one connection, instead of paying ~6 network
round trips per folder. Results are written as they arrive.

  smbwalk.py HOST                              guest (user ' ', blank password)
  smbwalk.py HOST -u bob -p 'Pass' -d CORP     password (asks for it without -p)
  smbwalk.py HOST -u bob -H NTHASH             pass-the-hash
  smbwalk.py HOST -k --no-pass -n dc.corp.com  Kerberos, ticket from $KRB5CCNAME
  smbwalk.py HOST -k -u bob -d CORP            Kerberos with a password (asked)
  smbwalk.py HOST -k --aes KEY -u bob -d CORP  Kerberos with an AES key
  smbwalk.py HOST -s transfer -s Users         only these shares
  smbwalk.py HOST --get '\\.(kdbx|config)$'     also download matching files
  smbwalk.py HOST --grep                        read text files, flag secrets
  smbwalk.py HOST --grep passw                  read text files, find a word
"""
import argparse, datetime, getpass, html, json, os, re, shutil, socket, struct, sys, time, urllib.parse
from collections import Counter, deque

from impacket.smb3 import AES, SessionError as Smb3Error
from impacket.smb3structs import (
    FILE_DIRECTORY_FILE, FILE_FULL_DIRECTORY_INFORMATION, FILE_OPEN,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_SYNCHRONOUS_IO_NONALERT, SMB2_CLOSE, SMB2_CREATE,
    SMB2_FLAGS_DFS_OPERATIONS, SMB2_IL_IMPERSONATION, SMB2_QUERY_DIRECTORY,
    SMB2_TRANSFORM_HEADER, SMB2Close, SMB2Create, SMB2Create_Response,
    SMB2Packet, SMB2QueryDirectory, SMB2QueryDirectory_Response)
from impacket.smbconnection import SMBConnection, SessionError
from impacket.krb5.kerberosv5 import KerberosError

OK, PENDING, NO_MORE_FILES, NO_SUCH_FILE = 0x0, 0x103, 0x80000006, 0xC000000F
# The session or tree is gone, so reconnect rather than record a folder error.
SESSION_LOST = {0xC0000203, 0xC000035C, 0xC00000C9, 0xC000020C}
# Login errors about a busy server. Any other one is about the account: never retry it.
LOGIN_BUSY = SESSION_LOST | {0xC00000D0, 0xC0000205, 0xC000009A, 0xC000005E, 0xC0000192}
MAX_STRIKES = 2     # skip a folder that kills the connection this often while alone on it
MAX_LOSSES = 10     # give up after this many lost connections without finishing a folder
STATUS = {0xC0000022: "ACCESS_DENIED", 0xC0000034: "NOT_FOUND", 0xC000003A: "PATH_NOT_FOUND",
          0xC0000043: "SHARING_VIOLATION", 0xC00000CC: "BAD_NETWORK_NAME",
          0x8000002D: "STOPPED_ON_SYMLINK"}
DIRECTORY, REPARSE = 0x10, 0x400

INTERESTING = [(label, re.compile(rx, re.I)) for label, rx in [
    ("password store", r"\.(kdbx?|keyx|psafe3|1pif|opvault)$"),
    ("key / cert", r"(\.(pem|ppk|pfx|p12|key|gpg|pgp|ovpn)|\\id_(rsa|dsa|ecdsa|ed25519))$"),
    ("windows creds", r"\\(sam|system|security|ntds\.dit|unattend\.xml|autounattend\.xml|sysprep\.(xml|inf)|groups\.xml|consolehost_history\.txt)$"),
    ("app config", r"\\(web[^\\]*\.config|app\.config|appsettings.*\.json|wp-config\.php|\.env|\.git-credentials|\.htpasswd|config\.php|connectionstrings\.config|[^\\]*\.config\.(bak|old|orig|save|\d+))$"),
    ("database", r"\.(mdf|sqlite3?|db|sql|accdb|mdb)$"),
    ("backup / disk", r"\.(bak|old|vhdx?|vmdk|wim|zip|7z|rar|tar|gz)$"),
    ("script", r"\.(ps1|bat|cmd|vbs|sh)$"),
    ("name hints", r"\\[^\\]*(passw|cred|secret|backup)[^\\]*\.(txt|docx?|xlsx?|csv|pdf|xml|ini|json|ya?ml)$"),
    ("mail / rdp", r"\.(eml|msg|pst|rdp)$"),
]]

# --grep: only text-ish files, and only small ones (contents are read, not just names).
GREPPABLE = re.compile(r"(\.(config|xml|ini|conf|cnf|json|ya?ml|txt|log|ps1|psm1|bat|cmd|vbs|sh|sql|cs|php|aspx?|asax|env|properties|reg|rdp|inf|csv|eml"
                       r"|pem|key|ppk|ovpn|gpg|pgp|git-credentials|htpasswd)|\\id_(rsa|dsa|ecdsa|ed25519))$", re.I)
# web.config.bak is read, and searched, as the web.config it is a copy of.
BACKUP_SUFFIX = re.compile(r"(\.(bak|old|orig|save|\d+)|~)+$", re.I)
GREP_MAX = 2_000_000
# Text that is not UTF-8 or UTF-16 is read in this Windows code page (cp1253 for Greek, cp1251 for Cyrillic).
ANSI = "cp1252"
# Built-in patterns used when --grep is given no word of its own. First match names the line.
SECRETS = [(name, re.compile(rx, re.I)) for name, rx in [
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----|^PuTTY-User-Key-File-\d"),
    ("GPP cpassword", r"cpassword\s*="),
    ("password", r"(password|passwd|pwd)(\s*[=:>]|[\"']\s*[=:]|[\"']\s+value\s*=)"),
    ("connection string", r"(connectionstring|data source=|server=.*(uid|user id)=)"),
    ("api key / token", r"(api[_-]?key|secret|access[_-]?token|bearer)\s*[=:\"']"),
]]
# What sits between a name and its value: name=  "name": '  'name' =>  <name>  key="name" value=
ASSIGN = r"(?:[\"']?\s*[=:]{1,2}>?\s*|\s*>\s*(?:<value>\s*)?|[\"']\s+value\s*=\s*)"
SECRET_KEY = re.compile(r"(?<!</)(?<!\w)(\w*(?:password|passwd|pwd|api[_-]?key|secret|access[_-]?token|bearer|validationkey|decryptionkey))" + ASSIGN, re.I)
USER_KEY = re.compile(r"(?<!</)(?<!\w)(?:uid|\w*(?:user[ _]?id|user[ _]?name|user|login))" + ASSIGN, re.I)
# Secrets with no name in front: https://user:pass@host (.git-credentials), and user:$hash (.htpasswd).
URL_LOGIN = re.compile(r"\w://([^\s:/@\"'<>]*):([^\s/\"'<>]+)@")
HASH_LINE = re.compile(r"^([^\s:#]+):(\$(?:apr1|1|2[abxy]?|5|6|y)\$[^\s:]+|\{SHA\}[^\s:]+)")
# Values that are not a secret: blank, masked, a placeholder, or a word from the docs.
NO_VALUE = re.compile(r"(true|false|null|none|nil|string|hashed|encrypted|clear(text)?|autogenerate(,\s*isolateapps)?|%s|[*x.\-_#?]+|\$?[{(\[].*)?", re.I)
VARIABLE = re.compile(r"[@$]\w+|%\w+%")
SCRIPT = re.compile(r"\.(sql|cs|php|aspx?|asax|ps1|psm1|vbs|sh|bat|cmd)$", re.I)      # may hold variables
CODE = re.compile(r"\.(sql|cs|php|aspx?|asax|ps1|psm1|vbs)$", re.I)     # unquoted means an expression
MARKUP = re.compile(r"\.(config|xml|aspx?)$", re.I)                     # & is written &amp;
OPEN_TAG = re.compile(r"<\w*password>\s*$", re.I)
# A real password database is a few KB at least; a 20-byte one is a plant.
FAKE_UNDER = {"password store": 200}
# The summary lists this many files per category, except for those always listed in full.
SHOW = 10
SHOW_ALL = {"password store", "key / cert", "windows creds", "app config"}


def clean(text):
    """File names come from the target: keep control characters off the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def when(filetime):
    try:
        t = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=filetime // 10)
        return t.strftime("%Y-%m-%d %H:%M:%S")
    except OverflowError:
        return "?"


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def paint(text, code, on):
    return f"\x1b[{code}m{text}\x1b[0m" if on else text


def looks_fake(label, size):
    return size < FAKE_UNDER.get(label, 0)


def decode_line(buf):
    try:
        return buf.decode("utf-8-sig")
    except UnicodeDecodeError:
        return buf.decode(ANSI, "replace")


def decode(buf):
    """Text files on Windows are UTF-8, UTF-16 or ANSI; guess, so no character of a password is lost."""
    if buf[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" in buf[:32]:
        return buf.decode("utf-16", "replace")
    try:
        return buf.decode("utf-8-sig")
    except UnicodeDecodeError:      # logs can mix encodings, so decide line by line
        return "".join(map(decode_line, buf.splitlines(keepends=True)))


def plain(path):
    """The path without a backup suffix: web.config.bak -> web.config"""
    return BACKUP_SUFFIX.sub("", path)


def parse_entries(buf):
    """FileFullDirectoryInformation -> (name, size, mtime, ctime, atime, attributes)"""
    pos = 0
    while pos + 68 <= len(buf):
        nxt, _, ct, at, mt, _, size, _, attrs, nlen, _ = struct.unpack_from("<IIqqqqqqIII", buf, pos)
        name = buf[pos + 68:pos + 68 + nlen].decode("utf-16le", "replace")
        if name not in (".", ".."):
            yield name, size, mt, ct, at, attrs
        if not nxt:
            break
        pos += nxt


class LoginRejected(Exception):
    pass


class LocalError(Exception):
    """Something failed on this machine, such as a full disk. Reconnecting will not help."""


def local(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception as e:
        raise LocalError(clean(str(e)) or type(e).__name__) from e


def dropped(e):
    """Did a file read fail because the connection or session is gone, not because of the file?"""
    if isinstance(e, SessionError):
        return e.getErrorCode() in SESSION_LOST
    return not isinstance(e, LocalError)


class Folder:
    def __init__(self, share, path):
        self.share, self.path, self.strikes = share, path, 0
        self.reset()

    def reset(self):
        self.fid, self.entries, self.waiting, self.done, self.error = None, [], 0, False, None


class Walker:
    def __init__(self, args, on_folder):
        self.a, self.on_folder = args, on_folder
        self.todo, self.active = [], set()
        # Folders that were open when a connection died; retried one at a time.
        self.suspects, self.alone = [], False
        self.reconnects = self.losses = 0

    def connect(self):
        a = self.a
        conn = SMBConnection(a.name, a.host, sess_port=a.port, timeout=a.timeout)
        try:
            if a.kerberos:
                # Ticket for cifs/<a.name>: from the ccache, or fetched with password/hash/AES key.
                conn.kerberosLogin(a.user, a.password, a.domain, "", a.hash, a.aes,
                                   a.dc_ip or None, useCache=a.use_cache)
            else:
                conn.login(a.user, a.password, a.domain, "", a.hash)
        except SessionError as e:
            if e.getErrorCode() in LOGIN_BUSY:
                raise
            raise LoginRejected(f"login rejected, not retrying: {e}") from None
        except KerberosError as e:
            # A bad ticket, realm, SPN or clock skew; reconnecting will not fix it.
            raise LoginRejected(f"Kerberos login failed, not retrying: {e}") from None
        if isinstance(conn.getDialect(), str):
            sys.exit("[-] Target only speaks SMBv1; this tool needs SMB2 or later.")
        self.conn, self.smb, self.trees = conn, conn.getSMBServer(), {}
        # Small back-to-back requests would otherwise be held up by Nagle.
        self.smb.get_socket().setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.credits, self.sendq, self.inflight = 1, deque(), {}

    def list_shares(self):
        for attempt in range(5):
            try:
                return [(s["shi1_netname"][:-1], s["shi1_remark"][:-1]) for s in self.conn.listShares()]
            except Exception as e:     # STATUS_PIPE_NOT_AVAILABLE is common and brief
                if attempt == 4 or "ACCESS_DENIED" in str(e):
                    raise
                time.sleep(0.5)
                self.connect()

    def tree(self, share):
        if share not in self.trees:
            self.trees[share] = self.smb.connectTree(share)
        return self.trees[share]

    # --- requests: built here, sent by pump() as the credit window allows
    def packet(self, folder, command, data):
        p = self.smb.SMB_PACKET()
        p["Command"], p["TreeID"], p["Data"] = command, self.trees[folder.share], data
        return p

    def q_create(self, f):
        name = f.path.lstrip("\\").encode("utf-16le")
        c = SMB2Create()
        c["ImpersonationLevel"] = SMB2_IL_IMPERSONATION
        c["DesiredAccess"] = FILE_READ_ATTRIBUTES | FILE_READ_DATA
        c["ShareAccess"] = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        c["CreateDisposition"] = FILE_OPEN
        c["CreateOptions"] = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
        c["NameLength"], c["Buffer"] = len(name), name or b"\x00"
        p = self.packet(f, SMB2_CREATE, c)
        if self.smb._Session["TreeConnectTable"][self.trees[f.share]]["IsDfsShare"]:
            p["Flags"] = SMB2_FLAGS_DFS_OPERATIONS
        self.sendq.append(("create", f, p))

    def q_query(self, f):
        q = SMB2QueryDirectory()
        q["FileInformationClass"], q["FileID"] = FILE_FULL_DIRECTORY_INFORMATION, f.fid
        q["OutputBufferLength"] = 65535
        q["Buffer"] = "*".encode("utf-16le")
        q["FileNameLength"] = 2
        f.waiting += 1
        self.sendq.appendleft(("query", f, self.packet(f, SMB2_QUERY_DIRECTORY, q)))

    def q_close(self, f):
        c = SMB2Close()
        c["FileID"] = f.fid
        self.sendq.appendleft(("close", f, self.packet(f, SMB2_CLOSE, c)))

    def pump(self):
        while self.suspects or self.todo:
            if self.active and (self.suspects or self.alone or len(self.active) >= self.a.window):
                break
            queue = self.suspects or self.todo
            f = queue[-1]
            if f.share not in self.trees and self.inflight:
                break       # connectTree() would swallow the replies still on their way
            queue.pop()
            self.alone = queue is self.suspects
            self.active.add(f)
            try:
                self.tree(f.share)
            except Smb3Error as e:
                if e.get_error_code() in SESSION_LOST:
                    raise ConnectionError(f"session lost ({e.get_error_code():#x})") from None
                f.error = STATUS.get(e.get_error_code(), hex(e.get_error_code()))
                self.finish(f)
                continue
            self.q_create(f)
        # Never exceed the credits the server granted; always allow one request.
        while self.sendq and (self.credits > 0 or not self.inflight):
            kind, f, p = self.sendq.popleft()
            self.inflight[self.smb.sendSMB(p)] = (kind, f)
            self.credits -= 1

    def finish(self, f):
        self.active.discard(f)
        for name, _, _, _, _, attrs in f.entries:
            # Junctions such as "Application Data" can loop, so do not follow them.
            if attrs & DIRECTORY and not attrs & REPARSE:
                self.todo.append(Folder(f.share, f.path + "\\" + name))
        local(self.on_folder, f)
        self.losses = 0

    def recv(self):
        """Next reply. recvSMB() would drop STATUS_PENDING ones, and the credits they grant."""
        data = self.smb._NetBIOSSession.recv_packet(self.smb._timeout).get_trailer()
        if data.startswith(b"\xfdSMB"):
            head = SMB2_TRANSFORM_HEADER(data)
            cipher = AES.new(self.smb._Session["DecryptionKey"], AES.MODE_CCM, head["Nonce"][:11])
            cipher.update(head.getData()[20:])
            data = cipher.decrypt(data[len(SMB2_TRANSFORM_HEADER()):])
        return SMB2Packet(data)

    def handle(self):
        ans = self.recv()
        self.credits += ans["CreditRequestResponse"]
        if ans["Status"] == PENDING:
            return          # the real reply comes later, with the same MessageID
        kind, f = self.inflight.pop(ans["MessageID"], (None, None))
        status = ans["Status"]
        if status in SESSION_LOST:
            raise ConnectionError(f"session lost ({status:#x})")
        if kind == "create":
            if status != OK:
                f.error = STATUS.get(status, hex(status))
                self.finish(f)
                return
            f.fid = SMB2Create_Response(ans["Data"])["FileID"].getData()
            # Two at once: the listing, and the "no more files" that ends it.
            self.q_query(f)
            self.q_query(f)
        elif kind == "query":
            f.waiting -= 1
            if status == OK:
                f.entries.extend(parse_entries(SMB2QueryDirectory_Response(ans["Data"])["Buffer"]))
                if not f.done:
                    self.q_query(f)
            else:
                f.done = True
                if status not in (NO_MORE_FILES, NO_SUCH_FILE):
                    f.error = STATUS.get(status, hex(status))
            if f.done and not f.waiting:
                self.q_close(f)
                self.finish(f)

    def walk(self, shares):
        self.todo = [Folder(s, "") for s in reversed(shares)]
        while self.todo or self.suspects or self.active or self.sendq or self.inflight:
            try:
                self.pump()
                if self.inflight:
                    self.handle()
            except LocalError:
                raise           # results are not being saved: stop, and say so
            except Exception as e:
                self.recover(e)

    def recover(self, e):
        """The connection died. Unfinished folders were never reported, so redo them."""
        self.losses += 1
        lost, self.active = self.active, set()
        self.sendq.clear()
        self.inflight.clear()
        for f in lost:
            f.reset()
            # With several folders open there is no telling which one did it.
            f.strikes += len(lost) == 1
            if f.strikes < MAX_STRIKES:
                self.suspects.append(f)
                continue
            print(f"\n[!] skipping {clean(f.share + f.path)}: it keeps killing the connection", file=sys.stderr)
            f.error = "CONNECTION_LOST"
            local(self.on_folder, f)
        if not (self.todo or self.suspects):
            return
        if self.losses >= MAX_LOSSES:
            raise ConnectionError(f"{self.losses} lost connections in a row, last: {clean(str(e)) or type(e).__name__}")
        self.reconnect(e)

    def reconnect(self, e):
        """Log in again after error e, with a few tries in case the server needs a moment."""
        for attempt in range(1, 6):
            print(f"\n[!] {clean(str(e)) or type(e).__name__}: reconnecting ({attempt}/5)", file=sys.stderr)
            try:
                self.connect()
                self.reconnects += 1
                return
            except LoginRejected:
                raise
            except Exception as again:
                e = again
                time.sleep(attempt)
        raise e


def download(walker, files, outdir, max_size):
    """Save files under outdir -> "" or the reason it stopped early. Raises only LoginRejected."""
    done = 0
    try:
        walker.connect()
        for share, path, size in files:
            if size > max_size:
                print(f"    skip  {clean(share + path)} ({human(size)} is over --max-size)")
                done += 1
                continue
            # Share and file names come from the target: none may lead out of outdir.
            parts = ["_" if p in (".", "..") else re.sub(r"[/:\x00]", "_", p)
                     for p in (share + path).split("\\") if p]
            dest = os.path.join(outdir, *parts)
            part = dest + ".part"
            try:
                local(os.makedirs, os.path.dirname(dest), exist_ok=True)
                fh = local(open, part, "wb")
                try:
                    walker.conn.getFile(share, path, lambda data: local(fh.write, data))
                finally:
                    local(fh.close)
                local(os.replace, part, dest)
                print(f"    saved {clean(dest)} ({human(size)})")
            except Exception as e:
                print(f"    FAIL  {clean(share + path)}: {clean(str(e))[:100]}")
                if dropped(e):
                    walker.reconnect(e)
            finally:
                if os.path.exists(part):
                    os.remove(part)
            done += 1
    except KeyboardInterrupt:
        return f"interrupted, {done} of {len(files)} files tried"
    except LoginRejected:
        raise
    except Exception as e:
        return f"{clean(str(e)) or type(e).__name__}, {done} of {len(files)} files tried"
    return ""


def assigned(line, m):
    """The value that follows match m -> (value, was it inside quotes or a tag)."""
    before, rest = line[:m.end()], line[m.end():]
    if rest[:1] in ("'", '"') and before.count(rest[0]) % 2 == 0:
        return rest[1:].split(rest[0], 1)[0], True
    for quote in "\"'":
        if before.count(quote) % 2:         # already in a string, such as a connection string
            return re.split(f"[;{quote}]", rest, maxsplit=1)[0].strip(), True
    if m[0].rstrip().endswith(">") and not m[0].rstrip().endswith("=>"):
        return rest.split("<", 1)[0].strip(), True
    return re.match(r"[^\s;]*", rest)[0].rstrip(","), False


def credentials(path, line):
    """Every secret on the line that has a real value -> (label, user, secret, span)."""
    for m in SECRET_KEY.finditer(line):
        value, quoted = assigned(line, m)
        if (NO_VALUE.fullmatch(value) or (CODE.search(path) and not quoted)
                or (SCRIPT.search(path) and VARIABLE.fullmatch(value))):
            continue
        key = m[1].lower()
        label = ("GPP cpassword" if key == "cpassword" else
                 "machine key" if key.endswith(("validationkey", "decryptionkey")) else
                 "password" if key.endswith(("password", "passwd", "pwd")) else "api key / token")
        near = USER_KEY.finditer(line, max(0, m.start() - 300), m.end() + 300)
        user = min(near, key=lambda u: abs(u.start() - m.start()), default=None)
        user = assigned(line, user)[0] if user and label != "machine key" else ""
        yield label, user, value, (m.start(), m.end() + len(value))
    for m in URL_LOGIN.finditer(line):
        if not (NO_VALUE.fullmatch(m[2]) or VARIABLE.fullmatch(m[2])):
            # Written percent-encoded in a URL: p%40ss is the password p@ss.
            yield "password in URL", urllib.parse.unquote(m[1]), urllib.parse.unquote(m[2]), m.span()
    if m := HASH_LINE.match(line):
        yield "password hash", m[1], m[2], m.span()


def matches(path, text, word):
    """Search one file -> (line number, label, user, secret, line, span). No secret = only a mention."""
    lines, path = text.splitlines(), plain(path)
    for n, line in enumerate(lines, 1):
        if word:
            if m := word.search(line):
                yield n, "", "", "", line, m.span()
            continue
        if OPEN_TAG.search(line) and n < len(lines):    # unattend.xml: <Value> is on the next line
            line = line.rstrip() + lines[n].strip()
        if MARKUP.search(path):
            line = html.unescape(line)
        found = list(credentials(path, line))
        for label, user, secret, span in found:
            yield n, label, user, secret, line, span
        if not found:
            for label, rx in SECRETS:
                if m := rx.search(line):
                    yield n, label, "", "", line, m.span()
                    break


def excerpt(line, span, width, live=False):
    """One tidy line of at most about `width` characters, cut around the match."""
    start, end = span
    end = min(end, start + width)
    left = max(0, min(start - (width - (end - start)) // 2, len(line) - width))
    right = max(end, left + width)
    tidy = lambda t: clean(re.sub(r"\s+", " ", t))
    return (("..." if line[:left].strip() else "") + tidy(line[left:start]).lstrip()
            + paint(tidy(line[start:end]), "1;31", live) + tidy(line[end:right]).rstrip()
            + ("..." if line[right:].strip() else ""))


def block(group, width, most, live=False):
    """A finding as text: the credential, the line it is on, and every place it was seen."""
    label, user, secret, line, span, places = group
    if secret:
        yield "    " + paint((f"{clean(user)} : " if user else "") + clean(secret), "1;32", live) + f"   [{label}]"
    yield ("      " if secret else "    ") + excerpt(line, span, width, live) + (f"   [{label}]" if label and not secret else "")
    for where, lines in list(places.items())[:most]:
        yield "      " + paint(f"{clean(where)}:{','.join(map(str, lines))}", "36", live)
    if most and len(places) > most:
        yield f"      ... and {len(places) - most} more file(s)"


def search(walker, targets, word, out, live):
    """Read each file over SMB into memory, search it, keep only the matches.

    The same line in ten copies of a file is one finding with ten places."""
    groups, unread, seen, done, stopped = {}, [], set(), 0, ""
    try:
        walker.connect()
        for share, path, _ in targets:
            where, buf = share + path, bytearray()
            try:
                walker.conn.getFile(share, path, buf.extend)
            except Exception as e:
                unread.append(f"{where}\t{str(e) or type(e).__name__}")
                if dropped(e):
                    walker.connect()      # a dropped read is not the account's fault
                continue
            done += 1
            for n, label, user, secret, line, span in matches(path, decode(buf), word):
                seen.add((where, n))
                # Every private key starts with the same line, so never merge those.
                key = (label, user, secret) if secret else (label, line.strip(), where if label == "private key" else "")
                places = groups.setdefault(key, (label, user, secret, line, span, {}))[5]
                if n not in places.setdefault(where, []):
                    places[where].append(n)
            if live:
                print(f"\r[*] read {done}/{len(targets)} files, {len(seen)} matching line(s) ", end="", flush=True)
    except KeyboardInterrupt:
        stopped = "interrupted"
    except Exception as e:
        stopped = clean(str(e)) or type(e).__name__
    if live:
        print()

    every = list(groups.values())
    main = [g for g in every if word or g[2] or g[0] == "private key"]
    rest = [g for g in every if not (word or g[2] or g[0] == "private key")]
    title = "distinct lines" if word else "credentials and keys"
    total = f"{len(seen)} matching line(s) in {len({w for w, _ in seen})} file(s)"

    with open(f"{out}/grep.txt", "w", encoding="utf-8") as fh:
        fh.write(f"smbwalk --grep{' ' + clean(repr(walker.a.grep)) if word else ''}   {walker.a.host}   {time.strftime('%Y-%m-%d %H:%M')}\n"
                 f"{done} of {len(targets)} text file(s) read, {total}\n")
        if stopped:
            fh.write(f"INCOMPLETE: {stopped}\n")
        for heading, part in ((title, main), ("other lines, no value next to the word", rest)):
            if part:
                heading = f"{heading}: {len(part)}"
                fh.write(f"\n\n{heading}\n{'=' * len(heading)}\n")
                for g in part:
                    fh.write("\n" + "\n".join(block(g, 300, None)) + "\n")
        if unread:
            heading = f"could not be read: {len(unread)}"
            fh.write(f"\n\n{heading}\n{'=' * len(heading)}\n\n" + "".join(
                "    " + "   ".join(clean(x) for x in u.split("\t")) + "\n" for u in unread))

    width = max(60, shutil.get_terminal_size((140, 24)).columns - 30)
    print(f"\n[{'+' if main else '-'}] {title}: {len(main) or 'none'}")
    for g in main[:30]:
        print("\n" + "\n".join(block(g, width, 5, live)))
    if len(main) > 30:
        print(f"\n    ... {len(main) - 30} more, see grep.txt")
    print()
    if rest:
        print(f"[*] other lines, no value next to the word: {len(rest)}, see grep.txt")
    if unread:
        print(f"[!] {len(unread)} file(s) could not be read, listed in grep.txt")
    if stopped:
        print(f"[!] grep stopped, {done} of {len(targets)} files read: {stopped}")
    print(f"[+] grep: {total} -> {out}/grep.txt")
    return not stopped


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("host")
    ap.add_argument("-u", "--user", default=" ")
    ap.add_argument("-p", "--password", help="asked for if -u is given without -p or -H; -p '' for a blank one")
    ap.add_argument("-H", "--hash", default="", help="NT hash (or LM:NT)")
    ap.add_argument("-d", "--domain", default="", help="domain / Kerberos realm")
    ap.add_argument("-k", "--kerberos", action="store_true",
                    help="authenticate with Kerberos (uses -p/-H/--aes, or --no-pass for the ccache)")
    ap.add_argument("--no-pass", action="store_true",
                    help="with -k, take the ticket from $KRB5CCNAME and do not prompt for a password")
    ap.add_argument("--aes", default="", metavar="KEY", help="Kerberos AES128/256 key, hex (implies -k)")
    ap.add_argument("--dc-ip", default="", metavar="IP", help="KDC address (default: resolve the realm)")
    ap.add_argument("-n", "--name", help="target's Kerberos name for the cifs/ SPN, when HOST is an IP")
    ap.add_argument("-s", "--share", action="append", help="share to walk; repeatable (default: all but IPC$/print$)")
    ap.add_argument("-o", "--out", help="output folder (default: smbwalk_HOST)")
    ap.add_argument("-w", "--window", type=int, default=64, help="folders in flight at once (default: 64)")
    ap.add_argument("--get", metavar="REGEX", help="download files whose \\share\\path matches")
    ap.add_argument("--grep", nargs="?", const="", metavar="TEXT",
                    help="read text files over SMB and search them; no TEXT = built-in secret patterns")
    ap.add_argument("--max-size", type=int, default=20_000_000, help="largest file to download, in bytes")
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--port", type=int, default=445)
    a = ap.parse_args()
    # A name the terminal's encoding cannot show is printed as \u escapes instead of stopping the run.
    sys.stdout.reconfigure(errors="backslashreplace")
    a.hash = a.hash.split(":")[-1]
    if a.window < 1:
        ap.error("--window must be at least 1")
    try:
        want = re.compile(a.get, re.I) if a.get else None
    except re.error as e:
        ap.error(f"--get: {e}")
    word = re.compile(re.escape(a.grep), re.I) if a.grep else None

    if a.aes:
        a.kerberos = True
    a.name = a.name or a.host                 # the cifs/ SPN is built from this
    a.use_cache = a.kerberos and a.no_pass
    if a.no_pass and not a.kerberos:
        ap.error("--no-pass only applies with -k")
    if a.kerberos:
        if a.aes and not re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{64}", a.aes):
            ap.error("--aes must be a 32- or 64-character hex key (AES128 or AES256)")
        if a.use_cache:
            if not os.getenv("KRB5CCNAME"):
                ap.error("--no-pass reads the ticket cache in $KRB5CCNAME, which is not set")
            if a.user == " ":
                a.user = ""                   # let the ticket name the user
        else:
            if not a.user.strip():
                ap.error("Kerberos without --no-pass needs -u USER")
            if not a.domain:
                ap.error("Kerberos needs -d REALM, e.g. -d RELIA.COM")
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", a.name):
            print(f"[!] Kerberos SPN is cifs/{a.name}; tickets are issued to host names, so give"
                  " -n the target's name (with --dc-ip) if the login fails", file=sys.stderr)

    if a.password is None:
        a.password = ""
        if a.user.strip() and not a.hash and not a.aes and not a.use_cache:
            if not sys.stdin.isatty():
                ap.error("-u needs -p, -H or --aes (use -p '' for a blank password)")
            try:
                a.password = getpass.getpass(f"Password for {a.user} (Enter for blank): ")
            except (KeyboardInterrupt, EOFError):
                sys.exit("\n[-] no password given")

    t0 = time.time()
    out = a.out or f"smbwalk_{a.host}"
    files, errors, folders, nfiles, hits, links = {}, [], Counter(), Counter(), [], 0
    live = sys.stdout.isatty()

    def on_folder(f):
        nonlocal links
        if f.error:
            errors.append((f.share, f.path or "\\", f.error))
            log_err.write(f"{f.error}\t{f.share}{f.path}\n")
            if not f.entries:
                return
        folders[f.share] += 1
        for name, size, mt, ct, at, attrs in f.entries:
            path = f"{f.path}\\{name}"
            if attrs & DIRECTORY:
                links += bool(attrs & REPARSE)
                continue
            nfiles[f.share] += 1
            files.setdefault(f.share, {})[path.lstrip("\\").replace("\\", "/")] = {
                "size": human(size), "mtime_epoch": when(mt), "ctime_epoch": when(ct), "atime_epoch": when(at)}
            listing.write(f"{size}\t{when(mt)}\t{clean(f.share + path)}\n")
            hits.append((f.share, path, size))
        listing.flush()
        if live:
            print(f"\r[*] {sum(folders.values())} folders, {sum(nfiles.values())} files, "
                  f"{len(w.todo) + len(w.suspects) + len(w.active)} queued ", end="", flush=True)

    w = Walker(a, on_folder)
    try:
        w.connect()
        shares = [(s, "") for s in a.share] if a.share else w.list_shares()
    except Exception as e:
        msg = clean(str(e)) or type(e).__name__
        sys.exit(f"[-] {msg[:300] + ' ...' if len(msg) > 300 else msg}")
    print(f"[+] {a.host} {clean(w.conn.getServerName())}: {', '.join(clean(s) for s, _ in shares)}")
    if w.conn.isGuestSession():
        print("[!] logged in as GUEST" + (f": the server did not accept {clean(a.user)!r}" if a.user.strip() else ""))
    names = [s for s, _ in shares if a.share or s.lower() not in ("ipc$", "print$")]

    os.makedirs(out, exist_ok=True)
    state, rejected = "complete", False
    try:        # around the files too: closing one on a full disk is an error as well
        with open(f"{out}/files.tsv", "w", encoding="utf-8") as listing, \
             open(f"{out}/errors.tsv", "w", encoding="utf-8") as log_err:
            w.walk(names)
    except KeyboardInterrupt:
        state = "INCOMPLETE (interrupted)"
    except Exception as e:
        rejected = isinstance(e, LoginRejected)
        state = f"INCOMPLETE ({clean(str(e)) or type(e).__name__})"
    skipped = sum(e == "CONNECTION_LOST" for _, _, e in errors)
    if skipped and state == "complete":
        state = f"INCOMPLETE ({skipped} folder(s) skipped, they kill the connection)"
    try:
        with open(f"{out}/{a.host}.json", "w") as fh:
            json.dump(files, fh, indent=4, sort_keys=True)
    except OSError as e:
        state = f"INCOMPLETE ({clean(str(e))})"
    if live:
        print()

    print(f"[{'+' if state == 'complete' else '!'}] {state} in {time.time() - t0:.1f}s"
          + (f", {w.reconnects} reconnect(s)" if w.reconnects else ""))
    denied_root = {s: e for s, p, e in errors if p == "\\"}
    for s in names:
        print(f"    {clean(s):<16} " + (denied_root[s] if s in denied_root else f"{folders[s]} folders, {nfiles[s]} files"))
    sub = Counter(e for _, p, e in errors if p != "\\")
    if sub:
        print("    unreadable subfolders: " + ", ".join(f"{n} {e}" for e, n in sub.items()) + " (see errors.tsv)")
    if links:
        print(f"    {links} junction(s)/symlink(s) not followed")

    for label, rx in INTERESTING:
        found = sorted(h for h in hits if rx.search(h[1]))
        if found:
            print(f"\n[*] {label}: {len(found)}")
            shown = found if label in SHOW_ALL else found[:SHOW]
            for s, p, size in shown:
                row = f"    {human(size):>9}  {clean(s + p)}"
                print(paint(row + "   <- too small to be real", "33", live) if looks_fake(label, size) else row)
            if len(found) > len(shown):
                print(f"    ... {len(found) - len(shown)} more, grep files.tsv")
    if want:
        chosen = [h for h in hits if want.search(f"\\{h[0]}{h[1]}")]
        print(f"\n[*] downloading {len(chosen)} file(s) matching {a.get!r}")
        if chosen and rejected:
            print("    skipped: the login was rejected, not trying it again")
        elif chosen:
            try:
                stopped = download(w, chosen, f"{out}/loot", a.max_size)
            except LoginRejected as e:
                stopped, rejected = clean(str(e)), True
            if stopped:
                state = "INCOMPLETE"
                print(f"[!] download stopped: {stopped}")
    if a.grep is not None:
        targets = [h for h in hits if GREPPABLE.search(plain(h[1])) and h[2] <= GREP_MAX]
        print(f"\n[*] grep for {repr(a.grep) if word else 'built-in secret patterns'} in {len(targets)} text file(s) up to {human(GREP_MAX)}"
              " (contents read over SMB, nothing saved to disk)")
        if targets and rejected:
            print("    skipped: the login was rejected, not trying it again")
        elif targets and not search(w, targets, word, out, live):
            state = "INCOMPLETE"
    print(f"\n[+] {out}/files.tsv (size, modified, path) and {out}/{a.host}.json")
    return 0 if state == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
