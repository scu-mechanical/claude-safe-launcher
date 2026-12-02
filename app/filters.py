"""Per-executable Windows Filtering Platform rules for the verified local proxy."""

import argparse
import contextlib
import ctypes as c
import hashlib
import sys
import uuid
from pathlib import Path


P = c.c_void_p
U16, U32, U64 = c.c_uint16, c.c_uint32, c.c_uint64
DLL = c.WinDLL("fwpuclnt.dll", winmode=0x800)
GROUP = uuid.UUID("10b691e5-25c1-4b26-a18e-87f9b030d342")
SESSION_GROUP = uuid.UUID("2263507f-3e80-4f34-aac0-c65fe920f15e")
STRICT_GROUP = uuid.UUID("6ff01f0a-d345-4841-9901-0b211ea96756")
INCIDENT_GROUP = uuid.UUID("2275de7a-2f2e-4ad5-924b-175c06cc7ad5")
LAYERS = [uuid.UUID(x) for x in ("c38d57d1-05a7-4c33-904f-7fbceee60e82",
                                  "4a72393b-319f-44bc-84c3-ba54dcb3b6b4")]
APP_ID = uuid.UUID("d78e1e87-8644-4ea5-9437-d809ecefc971")
FLAGS = uuid.UUID("632ce23b-5167-435c-86d7-e903684aa80c")
REMOTE_PORT = uuid.UUID("c35a604d-d22b-4e1a-91b4-68f674ee674b")
BLOCK = 0x1001
REMOTE_ADDRESS = uuid.UUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
PROTOCOL = uuid.UUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
FILTER_NOT_FOUND, SUBLAYER_NOT_FOUND = 0x80320003, 0x80320007


class Guid(c.Structure):
    _fields_ = [("a", U32), ("b", U16), ("d", U16), ("tail", c.c_ubyte * 8)]

    @classmethod
    def of(cls, uid):
        return cls.from_buffer_copy(uid.bytes_le)


class Display(c.Structure):
    _fields_ = [("name", c.c_wchar_p), ("description", c.c_wchar_p)]


class Blob(c.Structure):
    _fields_ = [("size", U32), ("data", P)]


class Value(c.Structure):
    _fields_ = [("type", U32), ("value", P)]


class Condition(c.Structure):
    _fields_ = [("field", Guid), ("match", U32), ("value", Value)]


class Action(c.Structure):
    _fields_ = [("type", U32), ("key", Guid)]


class Context(c.Union):
    _fields_ = [("raw", U64), ("key", Guid)]


class Filter(c.Structure):
    _fields_ = [("key", Guid), ("display", Display), ("flags", U32), ("provider", P),
                ("data", Blob), ("layer", Guid), ("sublayer", Guid), ("weight", Value),
                ("count", U32), ("conditions", c.POINTER(Condition)), ("action", Action),
                ("context", Context), ("reserved", P), ("id", U64), ("effective_weight", Value)]


class SubLayer(c.Structure):
    _fields_ = [("key", Guid), ("display", Display), ("flags", U32), ("provider", P),
                ("data", Blob), ("weight", U16)]


def api(name, *types):
    fn = getattr(DLL, "Fwpm" + name + "0")
    fn.argtypes, fn.restype = types, U32
    return fn


open_engine = api("EngineOpen", c.c_wchar_p, U32, P, P, c.POINTER(P))
close_engine = api("EngineClose", P)
begin = api("TransactionBegin", P, U32)
commit = api("TransactionCommit", P)
abort = api("TransactionAbort", P)
add_layer = api("SubLayerAdd", P, c.POINTER(SubLayer), P)
get_layer = api("SubLayerGetByKey", P, c.POINTER(Guid), c.POINTER(P))
delete_layer = api("SubLayerDeleteByKey", P, c.POINTER(Guid))
get_app = api("GetAppIdFromFileName", c.c_wchar_p, c.POINTER(P))
add_filter = api("FilterAdd", P, c.POINTER(Filter), P, c.POINTER(U64))
delete_filter = api("FilterDeleteByKey", P, c.POINTER(Guid))
get_filter = api("FilterGetByKey", P, c.POINTER(Guid), c.POINTER(P))
enum_create = api("FilterCreateEnumHandle", P, P, c.POINTER(P))
enum_page = api("FilterEnum", P, P, U32, c.POINTER(P), c.POINTER(U32))
enum_close = api("FilterDestroyEnumHandle", P, P)
free = DLL.FwpmFreeMemory0
free.argtypes, free.restype = [c.POINTER(P)], None


def check(code):
    if code:
        raise OSError(f"WFP 0x{code:08x}: {c.FormatError(code).strip()}")


class Trustee(c.Structure):
    _fields_ = [("multiple", P), ("operation", U32), ("form", U32), ("type", U32), ("sid", P)]


class ExplicitAccess(c.Structure):
    _fields_ = [("access", U32), ("mode", U32), ("inherit", U32), ("trustee", Trustee)]


def grant_read(handle, user_sid):
    """Merge a single FWPM_ACTRL_READ ACE into each of our private filter ACLs."""
    adv = c.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    adv.ConvertStringSidToSidW.argtypes = [c.c_wchar_p, c.POINTER(P)]
    adv.SetEntriesInAclW.argtypes = [U32, c.POINTER(ExplicitAccess), P, c.POINTER(P)]
    adv.SetEntriesInAclW.restype = U32
    local_free = c.WinDLL("kernel32.dll", winmode=0x800).LocalFree
    local_free.argtypes, local_free.restype = [P], P
    get_acl = api("FilterGetSecurityInfoByKey", P, c.POINTER(Guid), U32, P, P, c.POINTER(P), P, c.POINTER(P))
    set_acl = api("FilterSetSecurityInfoByKey", P, c.POINTER(Guid), U32, P, P, P, P)
    sid = P()
    if not adv.ConvertStringSidToSidW(user_sid, c.byref(sid)):
        raise c.WinError(c.get_last_error())
    try:
        ace = ExplicitAccess(0x80, 1, 0, Trustee(None, 0, 0, 1, sid))
        for key in own_filter_keys(handle):
            old, new, descriptor = P(), P(), P()
            check(get_acl(handle, c.byref(key), 4, None, None, c.byref(old), None, c.byref(descriptor)))
            try:
                check(adv.SetEntriesInAclW(1, c.byref(ace), old, c.byref(new)))
                check(set_acl(handle, c.byref(key), 4, None, None, new, None))
            finally:
                if new:
                    local_free(new)
                free(c.byref(descriptor))
    finally:
        local_free(sid)


@contextlib.contextmanager
def engine():
    handle = P()
    check(open_engine(None, 10, None, None, c.byref(handle)))
    try:
        yield handle
    finally:
        close_engine(handle)


@contextlib.contextmanager
def transaction(handle):
    check(begin(handle, 0))
    try:
        yield
        check(commit(handle))
    except BaseException:
        abort(handle)
        raise


def ensure_layer(handle):
    layer = SubLayer()
    layer.key = Guid.of(GROUP)
    found = P()
    code = get_layer(handle, c.byref(layer.key), c.byref(found))
    if code == 0:
        free(c.byref(found))
        return
    if code != SUBLAYER_NOT_FOUND:
        check(code)
    layer.display = Display("Claude Fixed Exit", "Per-application outbound restrictions")
    layer.flags = 1
    layer.weight = 0x7f00
    check(add_layer(handle, c.byref(layer), None))


def own_filter_keys(handle):
    enum = P()
    check(enum_create(handle, None, c.byref(enum)))
    keys = []
    try:
        while True:
            batch, count = P(), U32()
            check(enum_page(handle, enum, 256, c.byref(batch), c.byref(count)))
            try:
                rows = c.cast(batch, c.POINTER(c.POINTER(Filter)))
                for i in range(count.value):
                    row = rows[i].contents
                    if bytes(row.sublayer) == GROUP.bytes_le:
                        keys.append(Guid.from_buffer_copy(bytes(row.key)))
            finally:
                if batch:
                    free(c.byref(batch))
            if count.value < 256:
                return keys
    finally:
        enum_close(handle, enum)


def blob_bytes(ptr):
    blob = c.cast(ptr, c.POINTER(Blob)).contents
    return c.string_at(blob.data, blob.size)


def verify(handle, wanted):
    saved = P()
    code = get_filter(handle, c.byref(wanted.key), c.byref(saved))
    if code == FILTER_NOT_FOUND:
        return False
    check(code)
    try:
        actual = c.cast(saved, c.POINTER(Filter)).contents
        if (actual.action.type != wanted.action.type or bytes(actual.layer) != bytes(wanted.layer)
                or bytes(actual.sublayer) != GROUP.bytes_le or actual.count != wanted.count
                or (actual.flags & 1) != wanted.flags or actual.flags & 32):
            return False
        def normalized(v):
            value = blob_bytes(v.value.value) if v.value.type == 12 else v.value.value
            return bytes(v.field), v.match, v.value.type, value
        return ({normalized(actual.conditions[i]) for i in range(actual.count)}
                == {normalized(wanted.conditions[i]) for i in range(wanted.count)})
    finally:
        free(c.byref(saved))


def rules(layer, port):
    if GROUP != STRICT_GROUP:
        return [("non-loopback", FLAGS, 8, 3, 1), ("shared-proxy", REMOTE_PORT, 0, 2, 10808)]
    if layer == LAYERS[1]:
        return [("all-ipv6", None, 0, 0, 0)]
    # Three disjoint reasons to deny; only TCP to exactly 127.0.0.1:port survives.
    return [("other-address", REMOTE_ADDRESS, 10, 3, 0x7f000001),
            ("other-protocol", PROTOCOL, 10, 1, 6), ("other-port", REMOTE_PORT, 10, 2, port),
            ("proxy-only", REMOTE_ADDRESS, 0, 3, 0x7f000001)]


def strict_ipv4_block_ids(path):
    ids = set()
    with engine() as handle:
        for name in ("other-address", "other-protocol", "other-port"):
            stable = f"{str(path).casefold()}|{LAYERS[0]}|{name}"
            key = Guid.of(uuid.uuid5(STRICT_GROUP, stable))
            saved = P()
            check(get_filter(handle, c.byref(key), c.byref(saved)))
            try:
                row = c.cast(saved, c.POINTER(Filter)).contents
                if (row.action.type != BLOCK or bytes(row.layer) != LAYERS[0].bytes_le
                        or bytes(row.sublayer) != STRICT_GROUP.bytes_le or row.flags & 32):
                    raise RuntimeError("Unexpected WFP block filter")
                ids.add(row.id)
            finally:
                free(c.byref(saved))
    return ids


def process_filters(handle, path, mode, port=10808):
    app = P()
    check(get_app(str(path), c.byref(app)))
    try:
        for layer in LAYERS:
            for name, key, match, value_type, value in rules(layer, port):
                conditions = [Condition(Guid.of(APP_ID), 0, Value(12, app))]
                if key:
                    conditions.append(Condition(Guid.of(key), match, Value(value_type, value)))
                if name == "proxy-only":
                    conditions.extend([Condition(Guid.of(PROTOCOL), 0, Value(1, 6)),
                                       Condition(Guid.of(REMOTE_PORT), 0, Value(2, port))])
                values = (Condition * len(conditions))(*conditions)
                item = Filter()
                stable = str(path).casefold() + "|" + str(layer) + "|" + name
                uid = (uuid.UUID(bytes_le=hashlib.sha256(stable.encode()).digest()[:16])
                       if GROUP == SESSION_GROUP else uuid.uuid5(GROUP, stable))
                item.key = Guid.of(uid)
                item.display = Display("Claude Fixed Exit: " + name, path.name)
                item.flags, item.layer, item.sublayer = int(GROUP != SESSION_GROUP), Guid.of(layer), Guid.of(GROUP)
                item.count, item.conditions = len(values), values
                item.action.type = 0x1002 if name == "proxy-only" else BLOCK
                if verify(handle, item):
                    continue
                if mode == "inspect":
                    raise RuntimeError("Missing effective app filter: " + name)
                check(add_filter(handle, c.byref(item), None, None))
                if not verify(handle, item):
                    raise RuntimeError("Filter read-back failed: " + name)
    finally:
        free(c.byref(app))


def main():
    global GROUP
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["install","inspect","remove"])
    parser.add_argument("paths", nargs="*", type=Path)
    parser.add_argument("--reader")
    parser.add_argument("--probe-only", action="store_true")
    parser.add_argument("--session", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--incident", action="store_true")
    parser.add_argument("--port", type=int, default=10808)
    args = parser.parse_args()
    if sum(map(bool, (args.session, args.strict, args.incident, args.probe_only))) > 1 or not 0 < args.port <= 65535:
        parser.error("invalid scope or proxy port")
    if args.strict:
        GROUP = STRICT_GROUP
    if args.incident:
        if args.mode != "remove":
            parser.error("incident scope only supports manual recovery")
        GROUP = INCIDENT_GROUP
    if args.session:
        if args.mode != "inspect" or args.probe_only:
            parser.error("session rules are managed by the protected session broker")
        GROUP = SESSION_GROUP
    if args.probe_only:
        GROUP = uuid.uuid5(GROUP, "temporary-loopback-test")
    if c.sizeof(P) != 8 or c.sizeof(Filter) != 200:
        raise RuntimeError("Requires the 64-bit Windows SDK struct layout")
    paths = [p.resolve(strict=True) for p in args.paths]
    if args.probe_only and any(p.name.lower() != "loopback-probe.exe" for p in paths):
        raise ValueError("Test scope requires the isolated probe binary")
    if not paths and args.mode != "remove":
        raise ValueError("At least one application is required")
    with engine() as handle:
        with (transaction(handle) if args.mode != "inspect" else contextlib.nullcontext()):
            if args.mode == "remove":
                for key in own_filter_keys(handle):
                    check(delete_filter(handle, c.byref(key)))
                code = delete_layer(handle, c.byref(Guid.of(GROUP)))
                if code != SUBLAYER_NOT_FOUND:
                    check(code)
            else:
                if args.mode == "install":
                    ensure_layer(handle)
                    if args.strict:
                        for key in own_filter_keys(handle):
                            check(delete_filter(handle, c.byref(key)))
                for path in paths:
                    process_filters(handle, path, args.mode, args.port)
        if args.mode == "install" and args.reader:
            grant_read(handle, args.reader)
    print(f"{args.mode} OK ({len(paths)} executable paths)")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        sys.exit(str(exc))
