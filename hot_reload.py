"""Local, opt-in handler updates. The listener and its event loop never change."""
from __future__ import annotations

import ast
import asyncio
import hashlib
import inspect
from pathlib import Path
import re
import stat
import sys
import tempfile
from types import ModuleType

MARKER = "hot-release"
FILES = ("auth_proxy.py", "status_proxy.py", "authd.py")
INTERVAL = 5


def _trusted(path: Path, directory: bool = False) -> None:
    meta = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise ValueError("untrusted installation path")


def publish(directory: Path, checkout: Path, revision: str) -> None:
    """Last step of a verified apply. Never expose a partly written release."""
    if not re.fullmatch("[0-9a-f]{40,64}", revision):
        raise ValueError("invalid revision")
    _trusted(directory, directory=True)
    records = [revision]
    for name in FILES:
        path = directory / name
        _trusted(path)
        source = path.read_bytes()
        if source != (checkout / name).read_bytes():
            raise ValueError("installed source differs from verified checkout")
        records.append(f"{hashlib.sha256(source).hexdigest()}  {name}")
    output = tempfile.NamedTemporaryFile(dir=directory, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            output.write(("\n".join(records) + "\n").encode("ascii"))
        temporary.chmod(0o644)
        temporary.replace(directory / MARKER)
    finally:
        temporary.unlink(missing_ok=True)


def _read_release(directory: Path):
    # No paths, imports or environment assignments are taken from the marker.
    for parent in (directory, *directory.parents):
        _trusted(parent, directory=True)
    marker = directory / MARKER
    _trusted(marker)
    revision, *records = marker.read_text(encoding="ascii").splitlines()
    if not re.fullmatch("[0-9a-f]{40,64}", revision) or len(records) != len(FILES):
        raise ValueError("invalid release marker")
    sources = {}
    for name, record in zip(FILES, records):
        path = directory / name
        _trusted(path)
        data = path.read_bytes()
        if record != f"{hashlib.sha256(data).hexdigest()}  {name}":
            raise ValueError("incomplete release")
        sources[name] = data
    return revision, sources


def _load(path: Path, source: bytes) -> ModuleType:
    # importlib.reload would mutate the globals of in-flight coroutines. Avoid
    # sys.modules and timestamp-based pyc reuse, including same-size updates.
    module = ModuleType(f"_pto_live_{path.stem}")
    module.__file__ = str(path)
    exec(compile(source, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def _candidate(initial: ModuleType, directory: Path):
    revision, sources = _read_release(directory)
    # An incompatible update of either side of the authd protocol must stay
    # staged on both sides. Check the declaration before executing new code.
    for component in ("auth_proxy.py", "authd.py"):
        tree = ast.parse(sources[component], filename=component)
        versions = [node.value for node in tree.body if isinstance(node, ast.Assign)
                    and any(isinstance(key, ast.Name) and key.id == "HOT_RELOAD_API"
                            for key in node.targets)]
        if len(versions) != 1 or ast.literal_eval(versions[0]) != initial.HOT_RELOAD_API:
            raise ValueError("incompatible release")
    name = Path(initial.__file__).name
    candidate = _load(directory / name, sources[name])
    if (candidate.HOT_RELOAD_API != initial.HOT_RELOAD_API
            or candidate.HOT_RELOAD_FIXED != initial.HOT_RELOAD_FIXED):
        raise ValueError("incompatible handler API")
    for field in initial.HOT_RELOAD_FIXED:
        if getattr(initial, field) != getattr(candidate, field):
            raise ValueError("startup settings changed")
    names = ["handle"]
    if name == "auth_proxy.py":
        names.append("handle_http")
        status = _load(directory / "status_proxy.py", sources["status_proxy.py"])
        inspect.signature(status.group_member).bind(None, None)
        if inspect.iscoroutinefunction(status.group_member):
            raise ValueError("invalid membership check")
        candidate.group_member = status.group_member
        if not candidate.WHITELIST_FILE.is_file():
            raise ValueError("missing whitelist")
        candidate.load_whitelist()
    for key in names:
        handler = getattr(candidate, key)
        if not inspect.iscoroutinefunction(handler):
            raise ValueError("invalid connection handler")
        inspect.signature(handler).bind(None, None)
    return revision, candidate


class Handlers:
    """Swap one reference on the event loop, never rebind a listening socket."""

    def __init__(self, initial: ModuleType):
        self.initial = self.current = initial
        self.directory = Path(initial.__file__).absolute().parent
        self.revision = None
        # The release may have been published after Python read the startup
        # module but before the listeners were created. Verify it once.
        self.seen = None
        self.whitelist_epoch = 0

    def reload_whitelist(self):
        self.current.load_whitelist()
        self.whitelist_epoch += 1

    def _stamp(self):
        try:
            info = (self.directory / MARKER).lstat()
        except OSError:
            return None
        return info.st_ino, info.st_mtime_ns, info.st_ctime_ns

    def client(self, reader, writer):
        return self.current.handle(reader, writer)

    def http(self, reader, writer):
        return self.current.handle_http(reader, writer)

    async def check(self):
        try:
            stamp = self._stamp()
            if stamp == self.seen:
                return
            self.seen = stamp
            if stamp is None:
                return
            epoch = self.whitelist_epoch
            revision, candidate = await asyncio.to_thread(_candidate, self.initial, self.directory)
            if stamp != self._stamp():
                return  # A newer deployment won. Pick it up on the next poll.
            if self.whitelist_epoch != epoch:
                # SIGHUP applied a newer policy while the candidate was loading.
                # Revalidate on the next poll without replacing the active policy.
                self.seen = None
                return
            if hasattr(self.initial, "_pam_pool"):
                # Keep the same concurrency bound and logout/cache semantics
                # across overlapping authd requests.
                candidate._pam_pool.shutdown(wait=False)
                candidate._pam_pool = self.initial._pam_pool
                candidate._CACHE_KEY = self.initial._CACHE_KEY
                candidate._cache = self.initial._cache
            self.current = candidate
            self.revision = revision
            self.initial.log(f"hot reload active for new connections: {revision[:12]}")
        except (Exception, SystemExit) as exc:
            # Configuration parsers can raise SystemExit. Never print arbitrary
            # candidate exceptions, which could include user data.
            self.initial.log(f"hot reload rejected ({type(exc).__name__}); keeping active handlers")

    async def watch(self):
        self.initial.log("hot reload enabled for verified connection handlers")
        while True:
            await asyncio.sleep(INTERVAL)
            await self.check()


if __name__ == "__main__":
    publish(Path(__file__).absolute().parent, Path(sys.argv[1]), sys.argv[2])
