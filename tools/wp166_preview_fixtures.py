#!/usr/bin/env python3
"""Independent Python JSON fixtures; no prompts from users or network."""
import json
from pathlib import Path
import sys

HERE=Path(__file__).parent
INPUTS=HERE/'fixtures/askpreview'
EXPECTED=HERE/'wp166-oracle'
CANARY='SYNTHETIC-DEMO-NOT-A-KEY-7X'
SHORT=(f'{CANARY}\nQuote: "preview" \\ slash\t NUL \0 ESC \x1b.\r\n'
       'Unicode: Привет 🧪 \u202e \u007f \u0080\n').encode()
LONG=(f'{CANARY}\n' + 'SECTION-ONE: alpha zebra 1234567890\n' * 13 +
      'SECTION-TWO: bravo oranges 9876543210\n' * 13).encode()
INPUT={'short.txt':SHORT,'long.txt':LONG,'invalid.txt':b'Bad UTF-8: \x80\xff\n'}
MODEL='gpt-6.3-astra'


def body(raw):
    obj={'model':MODEL,'input':raw.decode('utf-8'),'store':False}
    return json.dumps(obj,ensure_ascii=True,separators=(',',':')).encode('ascii')


ORACLE={'short.json':body(SHORT),'long.json':body(LONG)}
assert len(LONG)<=1024
assert 620 < len(ORACLE['long.json']) <= 1240
if len(sys.argv)==2 and sys.argv[1]=='--write':
    for dest,files in [(INPUTS,INPUT),(EXPECTED,ORACLE)]:
        dest.mkdir(parents=True,exist_ok=True)
        for name,value in files.items():
            (dest/name).write_bytes(value)
elif len(sys.argv)!=1:
    raise SystemExit('usage: wp166_preview_fixtures.py [--write]')
for dest,files in [(INPUTS,INPUT),(EXPECTED,ORACLE)]:
    # WP16.7: рядом с preview-фикстурами лежит проект для изолированной
    # копии (proj/ + edited.txt); в корень образа их класть нельзя —
    # меняются плитки рабочего стола WP15.12.
    extra={'proj','edited.txt'} if dest==INPUTS else set()
    assert {p.name for p in dest.iterdir()}==files.keys()|extra
    for name,value in files.items():
        assert (dest/name).read_bytes()==value,name
assert (INPUTS/'proj/main.txt').read_bytes()==b'line one\nline two\n'
assert (INPUTS/'proj/sub/util.txt').read_bytes()==b'util\n'
assert (INPUTS/'edited.txt').read_bytes()==b'line one\nline 2 changed\n'
assert json.loads(ORACLE['short.json'])['input']==SHORT.decode('utf-8')
assert json.loads(ORACLE['long.json'])['input']==LONG.decode('utf-8')
print(f'Independent Python JSON envelopes exact; 544x344 preview has 2 pages ({len(ORACLE["long.json"])} bytes, split 620)')
