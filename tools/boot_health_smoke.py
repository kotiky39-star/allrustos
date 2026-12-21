"""WP16.4 input/read-only diagnostic smoke, not trial/rollback acceptance."""
import re

from shell_prompt import ROOT_PROMPT_EXPECT, starts_root_prompt

READY = 'boot-health: window drawn; click, then press K'
MOUSE = 'boot-health: mouse press and release observed; press K'
KEY = 'boot-health: keyboard press and release observed'
ROOT = 'boot-health: root file bytes and EOF match'
OBSERVED = 'boot-health: current session observed; no boot state changed'
TIMEOUT = 'boot-health: incomplete timeout; no boot state changed'
CANCEL = 'boot-health: incomplete cancelled; no boot state changed'

STEPS = {
    'boot health diagnostics: current session': OBSERVED,
    'boot health diagnostics: missing input timeout': TIMEOUT,
    'boot health diagnostics: user cancellation': CANCEL,
}


def _text(m):
    return m.text()[m.offset:]


def _begin(m, milliseconds):
    m.mark()
    m.type(f'boot-health --timeout-ms {milliseconds}\n')
    return m.wait_for(READY, 10)


def _pointer(m):
    shp = re.search(r'\bFramebuffer (\d+)x(\d+) stride ', m.text())
    if not shp:
        raise ValueError('framebuffer dimensions unavailable')
    w, h = map(int, shp.groups())
    if not (640 <= w <= 4096 and 480 <= h <= 4096):
        raise ValueError('framebuffer geometry outside smoke profile')
    # Saturate to the origin at stock PS/2 sensitivity, then move well
    # inside the actual window (120,120) + (416,226), off the titlebar.
    m.mouse_move(-w, -h)
    m.mouse_move(300, 240)
    m.mouse_click()


def _finished(m, expected, rc):
    if not m.wait_for(expected, 12) or not m.wait_for(ROOT_PROMPT_EXPECT, 10):
        return False
    lines = _text(m).splitlines()
    if lines.count(ROOT) != 1 or lines.count(READY) != 1 or lines.count(expected) != 1:
        return False
    if not lines.index(ROOT) < lines.index(READY) < lines.index(expected):
        return False
    after = lines[lines.index(expected)+1:]
    prompt = next((i for i,line in enumerate(after) if starts_root_prompt(line)), None)
    if prompt is None:
        return False
    exits = [line for line in after[:prompt] if line.startswith('[exit code ')]
    return exits == ([] if rc == 0 else ['[exit code 3]'])


def check_guest(m, report):
    expected = list(STEPS.items())
    try:
        started = _begin(m, 20000)
        if started:
            _pointer(m)
        click = started and m.wait_for(MOUSE, 10)
        if click:
            m.type('k')
        ok = click and _finished(m, OBSERVED, 0)
        if ok:
            lines = _text(m).splitlines()
            ok = lines.count(MOUSE) == lines.count(KEY) == 1 and lines.index(READY) < lines.index(MOUSE) < lines.index(KEY) < lines.index(OBSERVED)
        report(expected[0][0], ok, OBSERVED)
        started = _begin(m, 1500)
        ok = started and _finished(m, TIMEOUT, 3)
        ok = ok and all(line not in _text(m) for line in (OBSERVED, MOUSE, KEY))
        report(expected[1][0], ok, TIMEOUT)
        started = _begin(m, 20000)
        if started:
            _pointer(m)
        click = started and m.wait_for(MOUSE, 10)
        if click:
            m.chord('esc')
        ok = click and _finished(m, CANCEL, 3)
        ok = ok and OBSERVED not in _text(m) and KEY not in _text(m)
        report(expected[2][0], ok, CANCEL)
    except (OSError, ValueError) as err:
        print(f'WP16.4 diagnostic could not complete: {err}')
        # Leave no path to a full-suite success without these tests.
        report('boot health diagnostics: harness error', False, str(err))
