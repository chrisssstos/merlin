"""Merlin buddy: Microsoft Agent Merlin in the screen corner.

- Left click (or his taskbar button): the Windows Terminal running your Claude sessions
  grows out of him and sits beside him. Again while it is in front: it shrinks back into him
  (it is parked off screen, not minimised, and comes back when Merlin quits).
- Drag: move him, the terminal comes along. Move the terminal: he comes along.
- Right click: your Claude tabs (pick one to switch to it), Hide Merlin, Quit Merlin.
  A hidden Merlin comes back when you click his taskbar button or start Merlin again.
- With more than one tab open, a small caption above his head shows the title of the tab you are on:
  for a few seconds when you switch tabs, and while the mouse is on him.
- He always stands next to the terminal, and gets out of the way while it is maximised or full screen.
- The terminal stays above other windows while it is open.
- While any Claude Code session is working he plays the "Processing" animation.
- The Claude terminal has no taskbar button of its own; Merlin's button stands for both.

Run:  pythonw merlin.pyw      (python merlin.pyw --status prints what he sees)
"""
import ctypes
import ctypes.wintypes as wt
import json
import os
import random
import sys
import tempfile
import time
import traceback
from datetime import datetime, timezone
import tkinter as tk

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECTS = os.path.join(os.path.expanduser("~"), ".claude", "projects")

SCALE = 2            # 1 = original 128px, 2 = 256px
MARGIN = 12          # gap from the screen corner
POLL_MS = 1000       # how often to check Claude
STALE_S = 15 * 60    # a transcript untouched this long counts as not working
TAIL_BYTES = 512 * 1024
ANIM_MS = 180        # terminal growing out of / shrinking into Merlin
CAPTION_MS = 4000    # how long the tab title shows after it changes
WORK_ANIM = "Processing"
IDLE_ANIMS = ["Blink"] * 6 + ["Idle1_1", "Idle1_2", "Idle1_3", "Idle1_4", "Idle2_1", "Idle2_2"]
KEY = "#ff00ff"      # window colour that Windows makes see-through
APP_ID = "MerlinBuddy"   # his taskbar identity
STATE_FILE = os.path.join(tempfile.gettempdir(), "merlin-state.json")   # what he thinks is going on
ERROR_FILE = os.path.join(tempfile.gettempdir(), "merlin-error.log")    # his last few errors
WAKE_FILE = os.path.join(tempfile.gettempdir(), "merlin-wake")  # starting Merlin again un-hides him

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32


# ---------- is Claude working? ----------

_cache = {}  # path -> ((mtime, size), working)


def _entry_state(d):
    """True = working, False = idle, None = this line says nothing."""
    if d.get("isSidechain"):
        return None
    t = d.get("type")
    if t == "system":
        if d.get("subtype") in ("turn_duration", "stop_hook_summary", "away_summary", "compact_boundary"):
            return False
        return None
    if d.get("isCompactSummary") or d.get("isMeta"):
        return None
    if t == "api-request":
        return True
    if t == "assistant":
        stop = (d.get("message") or {}).get("stop_reason")
        return stop in (None, "tool_use", "pause_turn")
    if t == "user":
        c = (d.get("message") or {}).get("content")
        if isinstance(c, list):
            text = " ".join(x.get("text", "") for x in c if isinstance(x, dict) and x.get("type") == "text")
        else:
            text = c if isinstance(c, str) else ""
        if "[Request interrupted" in text or text.lstrip().startswith("<local-command"):
            return False
        return True
    return None


def _age(d):
    """Seconds since this entry was written (0 if it carries no timestamp)."""
    try:
        ts = datetime.fromisoformat(d["timestamp"].replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - ts).total_seconds()
    except Exception:
        return 0


def _transcript_working(path, size):
    with open(path, "rb") as f:
        f.seek(max(0, size - TAIL_BYTES))
        lines = f.read().split(b"\n")
    if size > TAIL_BYTES:
        lines = lines[1:]  # first one is cut in half
    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
            state = _entry_state(d)
        except Exception:
            continue
        if state is None:
            continue
        if state and _age(d) > STALE_S:
            return False  # an old turn that never finished (killed or interrupted)
        return state
    return False


def working_sessions():
    """Paths of the transcripts whose session is mid-turn right now."""
    now = time.time()
    busy = []
    try:
        projects = [e.path for e in os.scandir(PROJECTS) if e.is_dir()]
    except OSError:
        return busy
    for proj in projects:
        try:
            entries = list(os.scandir(proj))
        except OSError:
            continue
        for e in entries:
            if not e.name.endswith(".jsonl"):
                continue
            try:
                st = e.stat()
            except OSError:
                continue
            if now - st.st_mtime > STALE_S:
                _cache.pop(e.path, None)
                continue
            key = (st.st_mtime, st.st_size)
            hit = _cache.get(e.path)
            if hit is None or hit[0] != key:
                try:
                    hit = (key, _transcript_working(e.path, st.st_size))
                except OSError:
                    continue
                _cache[e.path] = hit
            if hit[1]:
                busy.append(e.path)
    return busy


# ---------- find and raise the Claude terminal ----------

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


def _processes():
    """pid -> (parent pid, exe name)"""
    kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    kernel32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    snap = kernel32.CreateToolhelp32Snapshot(2, 0)
    procs = {}
    pe = PROCESSENTRY32W()
    pe.dwSize = ctypes.sizeof(pe)
    ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        procs[pe.th32ProcessID] = (pe.th32ParentProcessID, pe.szExeFile.lower())
        ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
    kernel32.CloseHandle(snap)
    return procs


def claude_terminal_pids():
    """Pids of Windows Terminal processes that host a claude.exe."""
    procs = _processes()
    found = set()
    for pid, (_, name) in procs.items():
        if name != "claude.exe":
            continue
        seen, cur = set(), pid
        while cur in procs and cur not in seen:
            seen.add(cur)
            cur = procs[cur][0]
            if cur in procs and procs[cur][1] == "windowsterminal.exe":
                found.add(cur)
                break
    return found


def claude_terminal_windows():
    """Top-level windows of the terminals that host Claude."""
    pids = claude_terminal_pids()
    hwnds = []
    if not pids:
        return hwnds
    proto = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def each(hwnd, _):
        pid = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in pids and user32.IsWindowVisible(hwnd) and user32.GetWindowTextLengthW(hwnd):
            hwnds.append(hwnd)
        return True

    user32.EnumWindows(proto(each), 0)
    return hwnds


class MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("rcMonitor", wt.RECT), ("rcWork", wt.RECT), ("dwFlags", wt.DWORD)]


class DWM_THUMBNAIL_PROPERTIES(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("dwFlags", wt.DWORD), ("rcDestination", wt.RECT), ("rcSource", wt.RECT),
                ("opacity", ctypes.c_ubyte), ("fVisible", wt.BOOL), ("fSourceClientAreaOnly", wt.BOOL)]


class GUID(ctypes.Structure):
    _fields_ = [("d1", wt.DWORD), ("d2", wt.WORD), ("d3", wt.WORD), ("d4", ctypes.c_ubyte * 8)]


dwmapi = ctypes.windll.dwmapi
ole32 = ctypes.windll.ole32
user32.MonitorFromPoint.argtypes = [wt.POINT, wt.DWORD]
user32.MonitorFromPoint.restype = wt.HANDLE
user32.GetMonitorInfoW.argtypes = [wt.HANDLE, ctypes.POINTER(MONITORINFO)]
user32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
user32.GetAncestor.argtypes = [wt.HWND, wt.UINT]
user32.GetAncestor.restype = wt.HWND
user32.GetForegroundWindow.restype = wt.HWND
user32.GetShellWindow.restype = wt.HWND
user32.SetForegroundWindow.argtypes = [wt.HWND]
user32.GetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int]
user32.GetWindowLongPtrW.restype = ctypes.c_ssize_t
user32.SetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_ssize_t]
user32.LoadImageW.restype = wt.HANDLE
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
dwmapi.DwmGetWindowAttribute.argtypes = [wt.HWND, wt.DWORD, ctypes.c_void_p, wt.DWORD]
dwmapi.DwmRegisterThumbnail.argtypes = [wt.HWND, wt.HWND, ctypes.POINTER(ctypes.c_void_p)]
dwmapi.DwmUnregisterThumbnail.argtypes = [ctypes.c_void_p]
dwmapi.DwmQueryThumbnailSourceSize.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.SIZE)]
dwmapi.DwmUpdateThumbnailProperties.argtypes = [ctypes.c_void_p, ctypes.POINTER(DWM_THUMBNAIL_PROPERTIES)]

_pads = {}  # hwnd -> invisible border (left, top, right, bottom)
AWAY = -32000  # a put-away terminal is parked here, off every screen, still running
MOVE = 0x0001 | 0x0004 | 0x0010  # SetWindowPos: keep size, keep z-order, do not activate


def work_area(x, y):
    """Usable screen rectangle (no taskbar) of the monitor at this point."""
    mi = MONITORINFO()
    mi.cbSize = ctypes.sizeof(mi)
    user32.GetMonitorInfoW(user32.MonitorFromPoint(wt.POINT(x, y), 2), ctypes.byref(mi))
    return mi.rcWork


def window_rect(hwnd):
    """Window rectangle; also remembers how much of it is invisible resize border."""
    r, vis = wt.RECT(), wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(r))
    if dwmapi.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(vis), ctypes.sizeof(vis)) == 0:
        _pads[hwnd] = (vis.left - r.left, vis.top - r.top, r.right - vis.right, r.bottom - vis.bottom)
    return r.left, r.top, r.right, r.bottom


def beside_pos(hwnd, w, h, mx, my, mw, mh):
    """Where a w x h window goes so it sits right next to Merlin, on the roomy side."""
    pad_l, pad_t, pad_r, pad_b = _pads.get(hwnd, (0, 0, 0, 0))
    wa = work_area(mx + mw // 2, my + mh // 2)
    if mx + mw // 2 > (wa.left + wa.right) // 2:
        x = max(mx - w + pad_r, wa.left - pad_l)        # to his left
    else:
        x = min(mx + mw - pad_l, wa.right - w + pad_r)  # to his right
    if my + mh // 2 > (wa.top + wa.bottom) // 2:
        y = max(my + mh - h + pad_b, wa.top - pad_t)    # bottoms level
    else:
        y = min(my - pad_t, wa.bottom - h + pad_b)      # tops level
    return x, y


def side_of(mx, my, mw, mh):
    """Which side of the terminal Merlin stands on, by the same rule as beside_pos:
    ("R" or "L", "B" or "T") = right or left of it, bottoms or tops level."""
    wa = work_area(mx + mw // 2, my + mh // 2)
    return ("R" if mx + mw // 2 > (wa.left + wa.right) // 2 else "L",
            "B" if my + mh // 2 > (wa.top + wa.bottom) // 2 else "T")


def place_beside(hwnd, merlin_rect):
    """Move a window (keeping its size) next to Merlin."""
    l, t, r, b = window_rect(hwnd)
    x, y = beside_pos(hwnd, r - l, b - t, *merlin_rect)
    user32.SetWindowPos(hwnd, None, x, y, 0, 0, MOVE)


def is_away(hwnd):
    """Parked off screen by Merlin (not minimised)."""
    r = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(r))
    return r.left <= AWAY + 2000 and not user32.IsIconic(hwnd)


def set_topmost(hwnd, on):
    """Keep a window above the others (or stop doing so)."""
    is_on = bool(user32.GetWindowLongPtrW(hwnd, -20) & 0x8)
    if is_on != on:
        user32.SetWindowPos(hwnd, wt.HWND(-1 if on else -2), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010)


def _com(ptr, index, *argtypes):
    """Method number `index` of a COM object, ready to call."""
    vtbl = ctypes.cast(ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p))[0], ctypes.POINTER(ctypes.c_void_p))
    fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, *argtypes)(vtbl[index])
    return lambda *args: fn(ptr, *args)


def _guid(text):
    g = GUID()
    ole32.CLSIDFromString(text, ctypes.byref(g))
    return g


_uia = None
_patterns = []   # COM objects behind the last terminal_tabs() answer


def terminal_tabs(hwnd):
    """The tabs of a Windows Terminal window, read through UI Automation:
    [(title, is the current tab, function that switches to it)]."""
    global _uia
    out = ctypes.POINTER(ctypes.c_void_p)
    if _uia is None:
        ole32.CoInitialize(None)
        _uia = ctypes.c_void_p()
        ole32.CoCreateInstance(ctypes.byref(_guid("{ff48dba4-60ef-4201-aa87-54103eef594e}")), None, 1,
                               ctypes.byref(_guid("{30cbe57d-d9d0-452a-ab13-7ac5ac4825ee}")), ctypes.byref(_uia))
    window, everything, found = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    tabs = []
    while _patterns:
        _com(_patterns.pop(), 2)()   # release; the switch functions handed out before are now dead
    if _com(_uia, 6, wt.HWND, out)(hwnd, ctypes.byref(window)) != 0 or not window:   # ElementFromHandle
        return tabs
    _com(_uia, 21, out)(ctypes.byref(everything))                                     # CreateTrueCondition
    _com(window, 6, ctypes.c_int, ctypes.c_void_p, out)(4, everything, ctypes.byref(found))  # FindAll descendants
    count = ctypes.c_int()
    if found:
        _com(found, 3, ctypes.POINTER(ctypes.c_int))(ctypes.byref(count))
    select_iid = _guid("{A8EFA66A-0FDA-421A-9194-38021F3578EA}")
    for i in range(count.value):
        item, kind = ctypes.c_void_p(), ctypes.c_int()
        _com(found, 4, ctypes.c_int, out)(i, ctypes.byref(item))
        _com(item, 21, ctypes.POINTER(ctypes.c_int))(ctypes.byref(kind))
        if kind.value == 50019:   # a tab
            name, pattern, selected = ctypes.c_wchar_p(), ctypes.c_void_p(), wt.BOOL()
            _com(item, 23, ctypes.POINTER(ctypes.c_wchar_p))(ctypes.byref(name))
            _com(item, 14, ctypes.c_int, ctypes.POINTER(GUID), out)(10010, ctypes.byref(select_iid), ctypes.byref(pattern))
            if pattern:
                _com(pattern, 6, ctypes.POINTER(wt.BOOL))(ctypes.byref(selected))
                _patterns.append(pattern)
                tabs.append((name.value or "tab", bool(selected.value), _com(pattern, 3)))
        _com(item, 2)()   # release
    for obj in (found, everything, window):
        if obj:
            _com(obj, 2)()
    return tabs


class PROPERTYKEY(ctypes.Structure):
    _fields_ = [("fmtid", GUID), ("pid", wt.DWORD)]


class PROPVARIANT(ctypes.Structure):   # only ever holds a text value here
    _fields_ = [("vt", ctypes.c_ushort), ("reserved", ctypes.c_ushort * 3),
                ("text", ctypes.c_wchar_p), ("unused", ctypes.c_void_p)]


def set_pin_details(hwnd, app_id, command, name, icon):
    """Tell Windows what "Pin to taskbar" on this window should create: the command that
    starts it again, its name and its icon. Without this a pin gets the python.exe icon."""
    shell32 = ctypes.windll.shell32
    shell32.SHGetPropertyStoreForWindow.argtypes = [wt.HWND, ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p)]
    store = ctypes.c_void_p()
    iid = _guid("{886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99}")   # IPropertyStore
    if shell32.SHGetPropertyStoreForWindow(hwnd, ctypes.byref(iid), ctypes.byref(store)) != 0 or not store:
        return False
    set_value = _com(store, 6, ctypes.POINTER(PROPERTYKEY), ctypes.POINTER(PROPVARIANT))
    ok = True
    # System.AppUserModel: 5 = ID, 2 = RelaunchCommand, 4 = RelaunchDisplayNameResource, 3 = RelaunchIconResource
    for pid, text in ((5, app_id), (2, command), (4, name), (3, icon)):
        key = PROPERTYKEY(_guid("{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}"), pid)
        value = PROPVARIANT()
        value.vt, value.text = 31, text   # VT_LPWSTR
        ok = set_value(ctypes.byref(key), ctypes.byref(value)) == 0 and ok
    _com(store, 7)()   # commit
    _com(store, 2)()   # release
    return ok


def plain_title(title):
    """Tab title without Claude's status mark in front."""
    first, _, rest = title.partition(" ")
    return rest if rest and len(first) == 1 and not first.isalnum() else title


class Taskbar:
    """Add or remove the taskbar button of a window (ITaskbarList)."""

    def __init__(self):
        self.ptr = ctypes.c_void_p()
        clsid, iid = GUID(), GUID()
        ole32.CLSIDFromString("{56FDF344-FD6D-11d0-958A-006097C9A090}", ctypes.byref(clsid))
        ole32.CLSIDFromString("{56FDF342-FD6D-11d0-958A-006097C9A090}", ctypes.byref(iid))
        ole32.CoInitialize(None)
        hr = ole32.CoCreateInstance(ctypes.byref(clsid), None, 1, ctypes.byref(iid), ctypes.byref(self.ptr))
        if hr != 0 or not self.ptr:
            self.ptr = None
            return
        vtbl = ctypes.cast(ctypes.cast(self.ptr, ctypes.POINTER(ctypes.c_void_p))[0], ctypes.POINTER(ctypes.c_void_p))
        init = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p)(vtbl[3])
        tab = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wt.HWND)
        self._add, self._delete = tab(vtbl[4]), tab(vtbl[5])
        init(self.ptr)

    def add(self, hwnd):
        if self.ptr:
            self._add(self.ptr, hwnd)

    def delete(self, hwnd):
        if self.ptr:
            self._delete(self.ptr, hwnd)


# ---------- the wizard ----------

class Merlin:
    def __init__(self):
        with open(os.path.join(HERE, "agent.json"), encoding="utf-8") as f:
            agent = json.load(f)
        self.fw, self.fh = agent["framesize"]
        self.anims = agent["animations"]

        self.root = root = tk.Tk()
        root.title("Merlin")
        root.overrideredirect(True)
        root.attributes("-topmost", True)
        root.attributes("-transparentcolor", KEY)
        root.configure(bg=KEY)
        self.w, self.h = w, h = self.fw * SCALE, self.fh * SCALE
        area = wt.RECT()
        user32.SystemParametersInfoW(48, 0, ctypes.byref(area), 0)  # work area (no taskbar)
        self.pos = (area.right - w - MARGIN, area.bottom - h - MARGIN)
        root.geometry(f"{w}x{h}+{self.pos[0]}+{self.pos[1]}")

        self.sheet = tk.PhotoImage(file=os.path.join(HERE, "map.png"))
        self.cache = {}
        self.label = tk.Label(root, bg=KEY, bd=0, highlightthickness=0, cursor="hand2")
        self.label.pack()

        # see-through sheet the shrinking / growing terminal picture is drawn on
        self.overlay = tk.Toplevel(root)
        self.overlay.overrideredirect(True)
        self.overlay.attributes("-topmost", True)
        self.overlay.attributes("-transparentcolor", KEY)
        self.overlay.configure(bg=KEY)
        self.overlay.withdraw()

        # caption above his head: the title of the terminal tab you are on
        self.caption = tk.Toplevel(root)
        self.caption.overrideredirect(True)
        self.caption.attributes("-topmost", True)
        self.caption.configure(bg="black")
        self.caption.geometry(f"+{AWAY}+{AWAY}")
        self.caption_label = tk.Label(self.caption, bg="#ffffe1", fg="black", font=("Segoe UI", 9),
                                      padx=6, pady=3, wraplength=self.w - 14)   # never wider than him
        self.caption_label.pack(padx=1, pady=1)
        self.title_text = None
        self.caption_on = False
        self.caption_timer = None

        self.menu = tk.Menu(root, tearoff=0)   # filled in each time it opens
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.label.bind("<ButtonPress-1>", self.on_press)
        self.label.bind("<B1-Motion>", self.on_drag)
        self.label.bind("<ButtonRelease-1>", self.on_release)
        self.label.bind("<Button-3>", self.show_menu)
        self.label.bind("<Enter>", lambda e: self.caption_show(None))
        self.label.bind("<Leave>", lambda e: self.caption_show(500))

        self.taskbar = Taskbar()
        self.untabbed = set()    # terminal windows whose taskbar button we removed
        self.setup_taskbar_button()

        self.working = False
        self.frames, self.idx, self.exiting = [], 0, False
        self.current = None      # name of the animation playing, None = resting
        self.queued = None       # one-off animation to play next
        self.timer = None
        self.busy = False        # a show / hide animation is running
        self.last_fg = None      # window that was in front before he was clicked
        self.was_fg = True       # he was the front window on the last look
        self.dragging = False    # the mouse is moving him
        self.hidden_at = None    # where he stood before "Hide Merlin"
        self.terms = []          # the Claude terminal windows, refreshed every second
        self.term_rect = None    # where the terminal was on the last look
        self.side = ("R", "B")   # he stands right of the terminal, bottoms level, until dragged elsewhere
        self.term_was_fg = False
        self.tucked = False      # out of sight because the terminal fills the screen
        self.busy_since = 0.0
        self.follow_ticks, self.follow_slowest = 0, 0.0   # since the last state write
        self.errors = []
        root.report_callback_exception = lambda *exc: self.oops("callback")
        self.play("Show")
        self.poll()
        self.watch_foreground()
        self.follow()

    # --- when something goes wrong ---
    def oops(self, where):
        """Note an error in a small log (each different one once) and carry on."""
        text = f"{where}: {traceback.format_exc()}"
        if text not in self.errors:
            self.errors.append(text)
            try:
                with open(ERROR_FILE, "w", encoding="utf-8") as f:
                    f.write("\n".join(self.errors[-10:]))
            except OSError:
                pass

    def write_state(self):
        state = {"time": time.strftime("%H:%M:%S"), "pos": self.pos, "side": self.side, "busy": self.busy,
                 "dragging": self.dragging, "hidden_at": self.hidden_at, "tucked": self.tucked,
                 "terms": self.terms, "term_rect": self.term_rect, "working": self.working,
                 "title": self.title_text, "errors": len(self.errors),
                 "follow_ticks": self.follow_ticks, "follow_slowest_ms": round(self.follow_slowest, 1)}
        self.follow_ticks, self.follow_slowest = 0, 0.0
        real = wt.RECT()
        user32.GetWindowRect(self.hwnd, ctypes.byref(real))
        state["window_at"] = (real.left, real.top)
        try:
            with open(STATE_FILE, "w", encoding="utf-8") as f:
                json.dump(state, f)
        except OSError:
            pass

    # --- his own taskbar button ---
    def setup_taskbar_button(self):
        self.root.update_idletasks()
        self.hwnd = user32.GetAncestor(self.root.winfo_id(), 2)
        ex = user32.GetWindowLongPtrW(self.hwnd, -20)
        user32.ShowWindow(self.hwnd, 0)
        user32.SetWindowLongPtrW(self.hwnd, -20, (ex & ~0x80) | 0x40000)  # a normal app window, not a tool window
        # minimisable, so a click on his taskbar button always does something we can notice
        user32.SetWindowLongPtrW(self.hwnd, -16, user32.GetWindowLongPtrW(self.hwnd, -16) | 0x20000)
        try:
            self.pin_ok = set_pin_details(self.hwnd, APP_ID, f'"{sys.executable}" "{os.path.abspath(__file__)}"',
                                          "Merlin", os.path.join(HERE, "merlin.ico"))
        except Exception:
            self.pin_ok = False
        user32.ShowWindow(self.hwnd, 5)
        self.set_icon()
        self.root.after(1000, self.set_icon)   # again once Tk has settled, or its feather icon wins

    def set_icon(self):
        ico = os.path.join(HERE, "merlin.ico")
        for which, size in ((1, 48), (0, 24)):   # big (taskbar, Alt+Tab) and small
            icon = user32.LoadImageW(None, ico, 1, size, size, 0x10)
            if icon:
                user32.SendMessageW(self.hwnd, 0x80, which, icon)

    def quit(self):
        if self.hidden_at:
            self.unhide()
        for hwnd in set(claude_terminal_windows()) | self.untabbed:
            if user32.IsWindow(hwnd):
                if is_away(hwnd):
                    place_beside(hwnd, self.rect())   # never leave it parked off screen
                set_topmost(hwnd, False)              # an ordinary window again
                self.taskbar.add(hwnd)                # with its own taskbar button back
        self.root.destroy()

    def rect(self):
        return self.pos[0], self.pos[1], self.w, self.h

    def put_window(self, x, y):
        """Move his window now. (Tk's own geometry call waits for a quiet moment that may not come.)"""
        user32.SetWindowPos(self.hwnd, None, x, y, 0, 0, MOVE)

    def move_to(self, x, y):
        self.pos = (x, y)
        if not self.tucked:
            self.put_window(x, y)
        self.place_caption()

    def show_title(self, text):
        if text != self.title_text:
            self.title_text = text
            if text:
                self.caption_label.configure(text=text)
                self.caption_show(CAPTION_MS)   # a new title: show it for a moment
            else:
                self.place_caption()

    def caption_show(self, hide_after):
        """Show the caption; hide it again after this many ms (None = stay)."""
        if self.caption_timer:
            self.root.after_cancel(self.caption_timer)
            self.caption_timer = None
        self.caption_on = True
        self.place_caption()
        if hide_after is not None:
            self.caption_timer = self.root.after(hide_after, self.caption_hide)

    def caption_hide(self):
        self.caption_timer = None
        self.caption_on = False
        self.place_caption()

    def place_caption(self):
        """Above his head (below if there is no room); off screen when there is nothing to say."""
        if not self.title_text or self.hidden_at or self.tucked or not self.caption_on:
            self.caption.geometry(f"+{AWAY}+{AWAY}")
            return
        self.caption.update_idletasks()
        w, h = self.caption.winfo_reqwidth(), self.caption.winfo_reqheight()
        mx, my, mw, mh = self.rect()
        wa = work_area(mx + mw // 2, my + mh // 2)
        x = max(min(mx + mw // 2 - w // 2, wa.right - w), wa.left)
        y = my - h - 4 if my - h - 4 >= wa.top else my + mh + 4
        self.caption.geometry(f"+{x}+{y}")

    # --- right-click menu ---
    def show_menu(self, e):
        menu = self.menu
        menu.delete(0, "end")
        try:
            tabs = [(hwnd,) + tab for hwnd in claude_terminal_windows() for tab in terminal_tabs(hwnd)]
        except Exception:
            tabs = []
        counts = {}
        for hwnd, title, current, _ in tabs:
            i = counts[hwnd] = counts.get(hwnd, -1) + 1
            menu.add_command(label=("\u2022 " if current else "   ") + title,
                             command=lambda h=hwnd, i=i: self.go_to_tab(h, i))
        if tabs:
            menu.add_separator()
        menu.add_command(label="Hide Merlin", command=self.hide)
        menu.add_command(label="Quit Merlin", command=self.quit)
        menu.tk_popup(e.x_root, e.y_root)

    def go_to_tab(self, hwnd, index):
        if self.busy:
            return
        tabs = terminal_tabs(hwnd)
        if index < len(tabs):
            tabs[index][2]()   # switch
            self.show_title(plain_title(tabs[index][0]))
        self.bring_out([hwnd])

    def hide(self):
        """Park him off screen; his taskbar button brings him back."""
        self.hidden_at = self.pos
        self.move_to(AWAY, AWAY)
        back = self.last_fg if self.last_fg and user32.IsWindow(self.last_fg) else user32.GetShellWindow()
        self.root.after(150, lambda: user32.SetForegroundWindow(back))   # once the menu has let go

    def unhide(self):
        x, y = self.hidden_at
        self.hidden_at = None
        self.move_to(x, y)

    # --- drawing ---
    def image_for(self, coords):
        key = tuple(map(tuple, coords))
        img = self.cache.get(key)
        if img is None:
            img = tk.PhotoImage(width=self.fw * SCALE, height=self.fh * SCALE)
            for x, y in reversed(coords):  # first listed sits on top
                img.tk.call(img, "copy", self.sheet, "-from", x, y, x + self.fw, y + self.fh,
                            "-zoom", SCALE, "-compositingrule", "overlay")
            self.cache[key] = img
        return img

    def draw(self, frame):
        coords = frame.get("images")
        if coords:
            self.label.configure(image=self.image_for(coords))

    # --- animation ---
    def play(self, name):
        if self.timer:
            self.root.after_cancel(self.timer)
        self.current, self.frames, self.idx, self.exiting = name, self.anims[name]["frames"], 0, False
        self.step()

    def step(self):
        frame = self.frames[self.idx]
        self.draw(frame)
        nxt = self.idx + 1
        if self.exiting and "exitBranch" in frame:
            nxt = frame["exitBranch"]
        elif "branching" in frame and not self.exiting:
            r = random.uniform(0, 100)
            for b in frame["branching"]["branches"]:
                if r <= b["weight"]:
                    nxt = b["frameIndex"]
                    break
                r -= b["weight"]
        done = nxt >= len(self.frames)
        self.idx = nxt
        self.timer = self.root.after(max(frame.get("duration", 0), 10), self.finished if done else self.step)

    def finished(self):
        self.timer = None
        if self.queued:
            name, self.queued = self.queued, None
            self.play(name)
        elif self.working:
            self.play(WORK_ANIM)
        else:
            self.rest()

    def rest(self):
        self.current = None
        self.draw(self.anims["RestPose"]["frames"][0])
        self.timer = self.root.after(random.randint(3000, 9000), lambda: self.play(random.choice(IDLE_ANIMS)))

    def interrupt(self):
        """Wrap up whatever is playing so the next thing can start."""
        if self.current is None:
            if self.timer:
                self.root.after_cancel(self.timer)
            self.finished()
        else:
            self.exiting = True

    # --- Claude state ---
    def poll(self):
        try:
            working = bool(working_sessions())
        except Exception:
            working = self.working
        if working != self.working:
            self.working = working
            if working and self.current != WORK_ANIM:
                self.interrupt()
            elif not working and self.current == WORK_ANIM:
                self.exiting = True
        try:
            self.tend_terminals()
        except Exception:
            self.oops("tend_terminals")
        self.write_state()
        self.root.after(POLL_MS, self.poll)

    def tend_terminals(self):
        """The Claude terminal has no taskbar button of its own (Merlin stands for both)
        and stays above other windows while it is open."""
        if os.path.exists(WAKE_FILE):   # Merlin was started again: come out of hiding
            os.remove(WAKE_FILE)
            if self.hidden_at:
                self.unhide()
        self.terms = claude_terminal_windows()
        title = None
        if self.terms and not user32.IsIconic(self.terms[0]) and not is_away(self.terms[0]):
            tabs = terminal_tabs(self.terms[0])
            for name, current, _ in tabs:
                if current and len(tabs) > 1:   # with one tab there is nothing to tell apart
                    title = plain_title(name)
        self.show_title(title)
        if self.caption_on:
            self.place_caption()   # keep it over his head wherever he has gone
        terms = set(self.terms)
        for hwnd in terms:
            self.taskbar.delete(hwnd)
            if not user32.IsIconic(hwnd) and not is_away(hwnd):
                set_topmost(hwnd, True)
        for hwnd in self.untabbed - terms:
            if user32.IsWindow(hwnd):
                self.taskbar.add(hwnd)   # no Claude in it any more
        self.untabbed = terms

    def watch_foreground(self):
        fg = user32.GetForegroundWindow()
        pid = wt.DWORD()
        user32.GetWindowThreadProcessId(fg, ctypes.byref(pid))
        if fg and pid.value != os.getpid():
            self.last_fg = fg
        mine = fg == self.hwnd
        if user32.IsIconic(self.hwnd):
            # his taskbar button was clicked while he was already in front: Windows minimised him
            user32.ShowWindow(self.hwnd, 4)
            self.taskbar_click()
        elif mine and not self.was_fg:
            # he just came to the front: his taskbar button (or Alt+Tab) unless the mouse is on him
            pt = wt.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            x, y, w, h = self.rect()
            if self.hidden_at or not (x <= pt.x < x + w and y <= pt.y < y + h):
                self.taskbar_click()
        self.was_fg = mine
        term_fg = fg in self.terms
        if term_fg and not self.term_was_fg:
            self.stay_above()   # clicking the terminal raised it over him
        self.term_was_fg = term_fg
        self.root.after(150, self.watch_foreground)

    def taskbar_click(self):
        if self.hidden_at:
            self.unhide()
        else:
            self.toggle()

    def follow(self):
        """When you move the terminal, Merlin goes with it."""
        start = time.perf_counter()
        try:
            self.follow_terminal()
        except Exception:
            self.oops("follow_terminal")
        self.follow_ticks += 1
        self.follow_slowest = max(self.follow_slowest, (time.perf_counter() - start) * 1000)
        self.root.after(16, self.follow)

    def follow_terminal(self):
        """Stand next to the terminal wherever it is: beside its corner when there is room,
        inside the corner when there is not, and out of sight while it fills the screen."""
        hwnd = self.terms[0] if self.terms else None
        if not hwnd or not user32.IsWindow(hwnd) or user32.IsIconic(hwnd) or is_away(hwnd):
            self.term_rect = None
            self.tuck(False)
            return
        new = self.term_rect = window_rect(hwnd)
        if self.dragging and not user32.GetAsyncKeyState(0x01) & 0x8000:
            self.dragging = False   # the mouse button is up; its release never reached us
        if self.busy and time.perf_counter() - self.busy_since > 2.0:
            self.busy = False       # a show / hide animation that never finished
            self.overlay.withdraw()
        if self.busy or self.dragging or self.hidden_at:
            return   # checked every time, not only when the terminal moved, so he can never be left behind
        pad_l, pad_t, pad_r, pad_b = _pads.get(hwnd, (0, 0, 0, 0))
        l, t, r, b = new[0] + pad_l, new[1] + pad_t, new[2] - pad_r, new[3] - pad_b   # the visible frame
        wa = work_area((l + r) // 2, (t + b) // 2)
        if l <= wa.left and t <= wa.top and r >= wa.right and b >= wa.bottom:
            self.tuck(True)    # maximised or full screen: get out of the way
            return
        self.tuck(False)
        fits_right, fits_left = r + self.w <= wa.right, l - self.w >= wa.left
        if self.side[0] == "R":
            x = r if fits_right else l - self.w if fits_left else wa.right - self.w
        else:
            x = l - self.w if fits_left else r if fits_right else wa.left
        y = b - self.h if self.side[1] == "B" else t
        y = max(wa.top, min(y, wa.bottom - self.h))
        if (x, y) != self.pos:
            self.move_to(x, y)
            self.stay_above()

    def tuck(self, away):
        """Park his window off screen while the terminal fills the screen; he keeps his spot."""
        if away != self.tucked:
            self.tucked = away
            x, y = (AWAY, AWAY) if away else self.pos
            self.put_window(x, y)
            self.place_caption()

    def stay_above(self):
        """Both are always-on-top windows; keep him (and his caption) the upper one."""
        self.root.lift()
        self.caption.lift()

    # --- the terminal ---
    def toggle(self):
        """Show the Claude terminal beside him, or put it away if it is on screen.
        It is always-on-top while he runs, so on screen means in view, with or without the focus."""
        if self.busy:
            return
        terms = claude_terminal_windows()
        if not terms:
            self.queued = "Confused"   # no Claude terminal open
            self.interrupt()
            return
        hidden = [h for h in terms if is_away(h) or user32.IsIconic(h)]
        if not hidden:
            self.put_away(terms)
        else:
            self.bring_out(terms)

    def bring_out(self, terms):
        merlin = self.rect()
        self.side = side_of(*merlin)
        growing = []   # (hwnd, where its window ends up)
        for hwnd in terms:
            if user32.IsIconic(hwnd) or user32.IsZoomed(hwnd):
                user32.ShowWindow(hwnd, 1)   # back to a normal window
            if is_away(hwnd):
                l, t, r, b = window_rect(hwnd)
                x, y = beside_pos(hwnd, r - l, b - t, *merlin)
                growing.append((hwnd, (x, y, x + r - l, y + b - t)))
            else:
                place_beside(hwnd, merlin)
                set_topmost(hwnd, True)
                user32.SetForegroundWindow(hwnd)
        self.term_rect = None

        def land():
            for hwnd, (x, y, _, _) in growing:
                user32.SetWindowPos(hwnd, None, x, y, 0, 0, MOVE)
                set_topmost(hwnd, True)
                user32.SetForegroundWindow(hwnd)
            self.term_rect = None

        if growing:
            self.slide(growing, opening=True, done=land)

    def put_away(self, terms):
        shrinking = [(hwnd, window_rect(hwnd)) for hwnd in terms]

        def park():
            for hwnd, _ in shrinking:
                user32.SetWindowPos(hwnd, None, AWAY, AWAY, 0, 0, MOVE)
            user32.SetForegroundWindow(user32.GetShellWindow())

        self.slide(shrinking, opening=False, started=park)

    def slide(self, items, opening, started=None, done=None):
        """Draw live pictures of the windows growing out of Merlin, or shrinking into him."""
        self.busy = True
        self.busy_since = time.perf_counter()
        mx, my, mw, mh = self.rect()
        cx, cy = mx + mw // 2, my + mh // 2
        wa = work_area(cx, cy)
        ox, oy = wa.left, wa.top
        self.overlay.geometry(f"{wa.right - wa.left}x{wa.bottom - wa.top}+{ox}+{oy}")
        self.overlay.deiconify()
        self.overlay.update_idletasks()
        self.root.lift()
        dest = user32.GetAncestor(self.overlay.winfo_id(), 2)
        thumbs = []
        for hwnd, (l, t, r, b) in items:
            thumb = ctypes.c_void_p()
            if dwmapi.DwmRegisterThumbnail(dest, hwnd, ctypes.byref(thumb)) != 0:
                continue
            size = wt.SIZE()
            dwmapi.DwmQueryThumbnailSourceSize(thumb, ctypes.byref(size))
            if size.cx and abs(size.cx - (r - l)) > 2:   # the picture leaves out the invisible border
                pl, pt_, pr, pb = _pads.get(hwnd, (0, 0, 0, 0))
                l, t, r, b = l + pl, t + pt_, r - pr, b - pb
            thumbs.append((thumb, (l, t, r, b)))
        state = {"t0": time.perf_counter()}

        def cleanup():
            for thumb, _ in thumbs:
                dwmapi.DwmUnregisterThumbnail(thumb)
            self.overlay.withdraw()
            self.busy = False

        def frame(first=False):
            k = 0.0 if first else min(1.0, (time.perf_counter() - state["t0"]) * 1000 / ANIM_MS)
            s = 1 - (1 - k) ** 2 if opening else 1 - k * k   # size: 0 = a dot on Merlin, 1 = full
            for thumb, (l, t, r, b) in thumbs:
                p = DWM_THUMBNAIL_PROPERTIES()
                p.dwFlags = 0x1 | 0x4 | 0x8   # destination, opacity, visible
                p.rcDestination = wt.RECT(int(cx + (l - cx) * s) - ox, int(cy + (t - cy) * s) - oy,
                                          int(cx + (r - cx) * s) - ox, int(cy + (b - cy) * s) - oy)
                p.opacity, p.fVisible = 255, True
                dwmapi.DwmUpdateThumbnailProperties(thumb, ctypes.byref(p))
            if first:
                if started:
                    started()
                state["t0"] = time.perf_counter()
            if k < 1.0:
                self.root.after(8, frame)
            elif done:
                done()
                self.root.after(80, cleanup)   # let the real window appear under the picture first
            else:
                cleanup()

        frame(first=True)

    # --- mouse ---
    def on_press(self, e):
        self.press = (e.x_root, e.y_root, *self.pos)
        self.dragged = False
        self.dragging = True
        # terminals that are on screen travel with him
        self.riders = [h for h in claude_terminal_windows()
                       if not user32.IsIconic(h) and not user32.IsZoomed(h) and not is_away(h)]

    def on_drag(self, e):
        px, py, wx, wy = self.press
        dx, dy = e.x_root - px, e.y_root - py
        if self.dragged or abs(dx) > 4 or abs(dy) > 4:
            self.dragged = True
            self.move_to(wx + dx, wy + dy)
            self.side = side_of(*self.rect())
            for hwnd in self.riders:
                place_beside(hwnd, self.rect())
            self.term_rect = None

    def on_release(self, e):
        self.dragging = False
        self.term_rect = None
        if not self.dragged:
            self.toggle()
        elif self.last_fg and user32.IsWindow(self.last_fg):
            user32.SetForegroundWindow(self.last_fg)   # hand the keyboard back after a drag


def main():
    if "--status" in sys.argv:
        busy = working_sessions()
        print("working" if busy else "idle")
        for p in busy:
            print("  ", p)
        print("claude terminals:", sorted(claude_terminal_pids()))
        for path in (STATE_FILE, ERROR_FILE):
            if os.path.exists(path):
                print(f"--- {path}")
                print(open(path, encoding="utf-8").read())
        return
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = wt.HANDLE
    main.mutex = k32.CreateMutexW(None, False, "MerlinBuddyOnlyOne")
    if ctypes.get_last_error() == 183:   # he is already running: wake him instead of starting a twin
        open(WAKE_FILE, "w").close()
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # per monitor, so positions are right on both screens
    except Exception:
        pass
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)  # own taskbar identity
    except Exception:
        pass
    Merlin().root.mainloop()


if __name__ == "__main__":
    main()
