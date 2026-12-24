"""Real guest screenshots of the synthetic local request preview."""
from pathlib import Path
import tempfile
import time
from shell_prompt import ROOT_PROMPT_EXPECT, starts_root_prompt
from wp124_visual import capture, crop, difference

PAGE1='assistant-preview: page 1/2 bytes 0..620; offline'
PAGE2='assistant-preview: page 2/2 bytes 620..1067; offline'
CLOSED='assistant-preview: closed; nothing sent'
BAD='assistant-preview: refused input must be UTF-8; nothing sent'
CANARY='SYNTHETIC-DEMO-NOT-A-KEY-7X'
STEPS={
    'assistant preview: native paging and restore':'native preview body frames changed and restored',
    'assistant preview: close without sending':CLOSED,
    'assistant preview: invalid UTF-8 refused':BAD,
}
W,H=1024,768
BODY=(194,260,496,160)
PANEL_SAMPLE=(189,256,1,1)


def body_region(frame):
    return crop(frame,W,H,*BODY)


def proved_frames(first, second, restored):
    if any(crop(frame,W,H,*PANEL_SAMPLE)!=b'\x1c\x20\x30' for frame in (first,second,restored)):
        raise ValueError('native preview panel was not displayed')
    a,b,c=map(body_region,(first,second,restored))
    changed,peak,_=difference(a,b)
    if a!=c or changed<64 or peak<32:
        raise ValueError(f'wrong page transition, changed={changed}, peak={peak}, restored={a==c}')
    return changed


def snapshot(m, seq, dest, first=None, previous=None):
    """Wait for a coherent fresh scan-out, not merely a draw return."""
    deadline=time.monotonic()+7
    prior=None
    last_error=None
    while time.monotonic()<deadline:
        try:
            frame=capture(m,W,H,timeout=max(0.1,deadline-time.monotonic()))
        except (OSError,ValueError) as err:
            # Усечённый screendump под нагрузкой хоста (SMP=8 KVM: 608256 из
            # 2359296 байт) — транзиентный сбой захвата, а не кадра гостя.
            # Повторяем до дедлайна; panel/distinct/restored/stable не ослаблены,
            # а prior сбрасываем: стабильность нужна по двум подряд захватам.
            last_error=err
            prior=None
            time.sleep(0.08)
            continue
        region=body_region(frame)
        panel=crop(frame,W,H,*PANEL_SAMPLE)==b'\x1c\x20\x30'
        distinct=previous is None or difference(previous,region)[0]>=64
        recovered=first is None or region==first
        if panel and distinct and recovered and prior==region:
            (dest/f'{seq}.ppm').write_bytes(b'P6\n1024 768\n255\n'+frame)
            return frame
        prior=region
        time.sleep(0.08)
    raise ValueError(f'preview frame {seq} not observed'
                     +(f'; last capture error: {last_error}' if last_error else ''))


def _expect_return(m, prefix, status):
    if not m.wait_for(prefix,10) or not m.wait_for(ROOT_PROMPT_EXPECT,10):
        return False
    lines=m.text()[m.offset:].splitlines()
    if lines.count(prefix)!=1:
        return False
    after=lines[lines.index(prefix)+1:]
    prompt=next((i for i,line in enumerate(after) if starts_root_prompt(line)),None)
    if prompt is None:
        return False
    codes=[line for line in after[:prompt] if line.startswith('[exit code ')]
    return codes==([] if status==0 else [f'[exit code {status}]'])


def check_guest(m, report):
    steps=list(STEPS.items())
    evidence=Path(tempfile.mkdtemp(prefix='assistant-preview-',dir='build')).resolve()
    opened=False
    pages=False
    try:
        m.mark()
        m.type('assistant-preview /askpreview/long.txt\n')
        opened=m.wait_for(PAGE1,10)
        if not opened:
            raise ValueError('no native page receipt')
        # In the stock 1024x768 guest, clamp to top-left at stock sensitivity
        # and click inside the window but above the body crop.
        m.mouse_move(-W,-H)
        m.mouse_move(242,224)
        m.mouse_click()
        p1=snapshot(m,'page-1',evidence)
        m.mark()
        m.type('n')
        if not m.wait_for(PAGE2,10):
            raise ValueError('next page receipt missing')
        p2=snapshot(m,'page-2',evidence,previous=body_region(p1))
        m.mark()
        m.type('p')
        if not m.wait_for(PAGE1,10):
            raise ValueError('previous page receipt missing')
        restored=snapshot(m,'page-restored',evidence,first=body_region(p1))
        changed=proved_frames(p1,p2,restored)
        pages=True
        print(f'assistant preview: {changed} body pixels changed; restored exact; evidence {evidence}')
    except (OSError,ValueError) as err:
        print(f'assistant preview: visual proof failed: {err}')
    report(steps[0][0],pages,steps[0][1])
    closed=False
    if opened:
        m.mark()
        m.chord('esc')
        closed=_expect_return(m,CLOSED,0)
    report(steps[1][0],closed,CLOSED)
    m.mark()
    m.type('assistant-preview /askpreview/invalid.txt\n')
    refused=_expect_return(m,BAD,2)
    refused=refused and 'assistant-preview: page ' not in m.text()[m.offset:]
    report(steps[2][0],refused,BAD)
