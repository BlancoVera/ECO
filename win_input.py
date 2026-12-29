import ctypes
from ctypes import wintypes
import threading
import time
from typing import Any

user32 = ctypes.WinDLL("user32", use_last_error=True)

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x01000

KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
KEYEVENTF_SCANCODE = 0x0008

MAPVK_VK_TO_VSC = 0
ULONG_PTR = wintypes.WPARAM

_HOLD_LOCK = threading.Lock()
_HELD_VKS: set[int] = set()
_HELD_MOUSE_BUTTONS: set[str] = set()

MOUSE_BUTTON_FLAGS: dict[str, tuple[int, int]] = {
    "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
    "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
    "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
}

VK_MAP: dict[str, int] = {
    "Backspace": 0x08,
    "Tab": 0x09,
    "Enter": 0x0D,
    "Shift": 0x10,
    "Ctrl": 0x11,
    "Alt": 0x12,
    "CapsLock": 0x14,
    "Escape": 0x1B,
    "Space": 0x20,
    "PageUp": 0x21,
    "PageDown": 0x22,
    "End": 0x23,
    "Home": 0x24,
    "ArrowLeft": 0x25,
    "ArrowUp": 0x26,
    "ArrowRight": 0x27,
    "ArrowDown": 0x28,
    "PrintScreen": 0x2C,
    "Insert": 0x2D,
    "Delete": 0x2E,
    "Win": 0x5B,
    "AltGr": 0xA5,
    "F1": 0x70,
    "F2": 0x71,
    "F3": 0x72,
    "F4": 0x73,
    "F5": 0x74,
    "F6": 0x75,
    "F7": 0x76,
    "F8": 0x77,
    "F9": 0x78,
    "F10": 0x79,
    "F11": 0x7A,
    "F12": 0x7B,
}

EXTENDED_VKS: set[int] = {
    0x21, 0x22, 0x23, 0x24,
    0x25, 0x26, 0x27, 0x28,
    0x2C, 0x2D, 0x2E,
    0x5B, 0x5C, 0xA3, 0xA5,
}

MEDIA_VK_MAP: dict[str, int] = {
    "VolumeMute": 0xAD,
    "VolumeDown": 0xAE,
    "VolumeUp": 0xAF,
    "MediaNext": 0xB0,
    "MediaPrev": 0xB1,
    "MediaStop": 0xB2,
    "MediaPlayPause": 0xB3,
}

# Atajos seguros para navegación web, edición y gestión básica de ventanas
SHORTCUT_COMBOS: dict[str, list[str]] = {
    "Alt+Tab": ["Alt", "Tab"],
    "Alt+ArrowLeft": ["Alt", "ArrowLeft"],
    "Alt+ArrowRight": ["Alt", "ArrowRight"],
    "Ctrl+Tab": ["Ctrl", "Tab"],
    "Ctrl+Shift+Tab": ["Ctrl", "Shift", "Tab"],
    "Ctrl+T": ["Ctrl", "T"],
    "Ctrl+W": ["Ctrl", "W"],
    "Ctrl+Shift+T": ["Ctrl", "Shift", "T"],
    "Ctrl+L": ["Ctrl", "L"],
    "Ctrl+F": ["Ctrl", "F"],
    "Ctrl+A": ["Ctrl", "A"],
    "Ctrl+X": ["Ctrl", "X"],
    "Ctrl+C": ["Ctrl", "C"],
    "Ctrl+V": ["Ctrl", "V"],
    "Ctrl+Z": ["Ctrl", "Z"],
    "Ctrl+Y": ["Ctrl", "Y"],
}


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _anonymous_ = ("_union",)
    _fields_ = [
        ("type", wintypes.DWORD),
        ("_union", _INPUT_UNION),
    ]


user32.SendInput.argtypes = (wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int)
user32.SendInput.restype = wintypes.UINT
user32.MapVirtualKeyW.argtypes = (wintypes.UINT, wintypes.UINT)
user32.MapVirtualKeyW.restype = wintypes.UINT


def _send_inputs(inputs: list[INPUT]) -> None:
    if not inputs:
        return
    arr = (INPUT * len(inputs))(*inputs)
    sent = user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))
    if sent != len(inputs):
        err = ctypes.get_last_error()
        raise OSError(f"SendInput inyectó {sent}/{len(inputs)} eventos (WinError={err})")


def _resolve_vk(key_name: str) -> int:
    if key_name in VK_MAP:
        return VK_MAP[key_name]
    if len(key_name) == 1:
        upper = key_name.upper()
        if "A" <= upper <= "Z" or "0" <= upper <= "9":
            return ord(upper)
        if upper == "Ñ":
            return 0xC0
    raise ValueError(f"Tecla no mapeada a VK: {key_name!r}")


def _make_scancode_input(vk: int, key_up: bool = False) -> INPUT:
    scan = user32.MapVirtualKeyW(vk, MAPVK_VK_TO_VSC)
    flags = KEYEVENTF_SCANCODE
    if vk in EXTENDED_VKS:
        flags |= KEYEVENTF_EXTENDEDKEY
    if key_up:
        flags |= KEYEVENTF_KEYUP

    if scan == 0:
        vk_flags = KEYEVENTF_KEYUP if key_up else 0
        if vk in EXTENDED_VKS:
            vk_flags |= KEYEVENTF_EXTENDEDKEY
        return INPUT(
            type=INPUT_KEYBOARD,
            ki=KEYBDINPUT(wVk=vk, wScan=0, dwFlags=vk_flags, time=0, dwExtraInfo=0),
        )

    return INPUT(
        type=INPUT_KEYBOARD,
        ki=KEYBDINPUT(wVk=0, wScan=scan, dwFlags=flags, time=0, dwExtraInfo=0),
    )


def _make_vk_input(vk: int, key_up: bool = False) -> INPUT:
    flags = KEYEVENTF_KEYUP if key_up else 0
    return INPUT(
        type=INPUT_KEYBOARD,
        ki=KEYBDINPUT(wVk=vk, wScan=0, dwFlags=flags, time=0, dwExtraInfo=0),
    )


def move_mouse(dx: float, dy: float) -> None:
    ix = int(round(dx))
    iy = int(round(dy))
    if ix == 0 and iy == 0:
        return
    evt = INPUT(
        type=INPUT_MOUSE,
        mi=MOUSEINPUT(dx=ix, dy=iy, mouseData=0, dwFlags=MOUSEEVENTF_MOVE, time=0, dwExtraInfo=0),
    )
    _send_inputs([evt])


def click_mouse(button: str, action: str) -> None:
    pair = MOUSE_BUTTON_FLAGS.get(button)
    if pair is None:
        raise ValueError(f"Botón no soportado: {button!r}")
    down_flag, up_flag = pair

    if action == "down":
        flags = [down_flag]
    elif action == "up":
        flags = [up_flag]
    elif action == "click":
        flags = [down_flag, up_flag]
    else:
        raise ValueError(f"Acción de clic no soportada: {action!r}")

    evts = [
        INPUT(
            type=INPUT_MOUSE,
            mi=MOUSEINPUT(dx=0, dy=0, mouseData=0, dwFlags=f, time=0, dwExtraInfo=0),
        )
        for f in flags
    ]
    _send_inputs(evts)

    if action == "down":
        with _HOLD_LOCK:
            _HELD_MOUSE_BUTTONS.add(button)
    elif action == "up":
        with _HOLD_LOCK:
            _HELD_MOUSE_BUTTONS.discard(button)

def scroll_mouse(dx: float, dy: float) -> None:
    evts: list[INPUT] = []
    iy = int(round(dy * 3))
    ix = int(round(dx * 3))
    if iy != 0:
        evts.append(
            INPUT(
                type=INPUT_MOUSE,
                mi=MOUSEINPUT(
                    dx=0,
                    dy=0,
                    mouseData=ctypes.c_uint32(iy).value,
                    dwFlags=MOUSEEVENTF_WHEEL,
                    time=0,
                    dwExtraInfo=0,
                ),
            )
        )
    if ix != 0:
        evts.append(
            INPUT(
                type=INPUT_MOUSE,
                mi=MOUSEINPUT(
                    dx=0,
                    dy=0,
                    mouseData=ctypes.c_uint32(ix).value,
                    dwFlags=MOUSEEVENTF_HWHEEL,
                    time=0,
                    dwExtraInfo=0,
                ),
            )
        )
    _send_inputs(evts)


def send_unicode_text(text: str, submit: bool = False) -> None:
    utf16_bytes = text.encode("utf-16-le")
    units = [
        int.from_bytes(utf16_bytes[i : i + 2], "little")
        for i in range(0, len(utf16_bytes), 2)
    ]
    evts: list[INPUT] = []
    vk_enter = VK_MAP["Enter"]

    for code_unit in units:
        if code_unit == 0x000A:
            evts.append(_make_scancode_input(vk_enter, key_up=False))
            evts.append(_make_scancode_input(vk_enter, key_up=True))
            continue
        if code_unit == 0x000D:
            continue
        evts.append(
            INPUT(
                type=INPUT_KEYBOARD,
                ki=KEYBDINPUT(
                    wVk=0, wScan=code_unit, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0
                ),
            )
        )
        evts.append(
            INPUT(
                type=INPUT_KEYBOARD,
                ki=KEYBDINPUT(
                    wVk=0,
                    wScan=code_unit,
                    dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time=0,
                    dwExtraInfo=0,
                ),
            )
        )

    if submit:
        evts.append(_make_scancode_input(vk_enter, key_up=False))
        evts.append(_make_scancode_input(vk_enter, key_up=True))

    _send_inputs(evts)


def press_key(code: str) -> None:
    vk = _resolve_vk(code)
    _send_inputs([_make_scancode_input(vk, key_up=False), _make_scancode_input(vk, key_up=True)])


def release_all_inputs() -> None:
    with _HOLD_LOCK:
        vks_to_release = list(_HELD_VKS)
        _HELD_VKS.clear()
        buttons_to_release = list(_HELD_MOUSE_BUTTONS)
        _HELD_MOUSE_BUTTONS.clear()

    evts: list[INPUT] = []
    for vk in vks_to_release:
        evts.append(_make_scancode_input(vk, key_up=True))

    for btn in buttons_to_release:
        pair = MOUSE_BUTTON_FLAGS.get(btn)
        if pair is None:
            continue
        _, up_flag = pair
        evts.append(
            INPUT(
                type=INPUT_MOUSE,
                mi=MOUSEINPUT(dx=0, dy=0, mouseData=0, dwFlags=up_flag, time=0, dwExtraInfo=0),
            )
        )

    if evts:
        try:
            _send_inputs(evts)
        except OSError:
            pass


def press_media_key(code: str) -> None:
    vk = MEDIA_VK_MAP.get(code)
    if vk is None:
        raise ValueError(f"Tecla multimedia no soportada: {code!r}")
    _send_inputs([_make_vk_input(vk, key_up=False), _make_vk_input(vk, key_up=True)])


def press_key_tap(
    code: str | None,
    key_label: str | None,
    char_out: str | None,
    modifiers: list[str],
) -> None:
    system_mods = [m for m in modifiers if m in {"Ctrl", "Alt", "Win", "AltGr"}]
    if char_out and not system_mods and not code:
        send_unicode_text(char_out, submit=False)
        return

    mod_vks = [_resolve_vk(m) for m in modifiers]
    target_token = code or key_label
    if not target_token:
        raise ValueError("key_tap requiere 'code' o 'key'.")
    target_vk = _resolve_vk(target_token)

    pressed_vks: list[int] = []
    try:
        for m_vk in mod_vks:
            _send_inputs([_make_scancode_input(m_vk, key_up=False)])
            pressed_vks.append(m_vk)
        if pressed_vks:
            time.sleep(0.01)

        _send_inputs([_make_scancode_input(target_vk, key_up=False)])
        time.sleep(0.01)
        _send_inputs([_make_scancode_input(target_vk, key_up=True)])
    finally:
        for m_vk in reversed(pressed_vks):
            try:
                _send_inputs([_make_scancode_input(m_vk, key_up=True)])
            except OSError:
                pass


def press_shortcut(name: str) -> None:
    combo = SHORTCUT_COMBOS.get(name)
    if not combo:
        raise ValueError(f"Atajo no soportado: {name!r}")

    vks = [_resolve_vk(part) for part in combo]
    mod_vks = vks[:-1]
    main_vk = vks[-1]

    pressed_vks: list[int] = []
    try:
        for m_vk in mod_vks:
            _send_inputs([_make_scancode_input(m_vk, key_up=False)])
            pressed_vks.append(m_vk)
        time.sleep(0.015)
        _send_inputs([_make_scancode_input(main_vk, key_up=False)])
        time.sleep(0.015)
        _send_inputs([_make_scancode_input(main_vk, key_up=True)])
    finally:
        for m_vk in reversed(pressed_vks):
            try:
                _send_inputs([_make_scancode_input(m_vk, key_up=True)])
            except OSError:
                pass


def dispatch_event(event: dict[str, Any]) -> None:
    etype = event.get("type")
    if etype == "move":
        move_mouse(float(event["dx"]), float(event["dy"]))
    elif etype == "click":
        click_mouse(str(event["button"]), str(event["action"]))
    elif etype == "scroll":
        scroll_mouse(float(event["dx"]), float(event["dy"]))
    elif etype == "text":
        send_unicode_text(str(event["content"]), submit=bool(event.get("submit", False)))
    elif etype == "key":
        press_key(str(event["code"]))
    elif etype == "release_all":
        release_all_inputs()
    elif etype == "key_tap":
        press_key_tap(
            code=event.get("code"),
            key_label=event.get("key"),
            char_out=event.get("char"),
            modifiers=list(event.get("modifiers") or []),
        )
    elif etype == "shortcut":
        press_shortcut(str(event["name"]))
    elif etype == "media":
        press_media_key(str(event["code"]))
    else:
        raise ValueError(f"Tipo de evento no soportado: {etype!r}")