"""Compare the standalone browser with the CLI using synthetic profiles."""
import json
import os
import subprocess
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

folder = Path(__file__).resolve().parent
reference = json.loads(subprocess.check_output(['node', 'review.cjs', '--example'], cwd=folder))
with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=os.getenv('CHROMIUM') or None)
    p = b.new_page(viewport={'width':1280,'height':900})
    errors = []
    p.set_default_timeout(7000)
    p.on('pageerror', lambda e: errors.append(str(e)))
    p.on('request', lambda req: errors.append(req.url) if not req.url.startswith(('file:', 'blob:', 'data:')) else None)
    p.goto((folder/'index.html').as_uri())

    def click(label):
        p.get_by_role('button', name=label, exact=True).click()
    def download(label):
        with p.expect_download() as event:
            click(label)
        return Path(event.value.path()).read_bytes()
    def load(side,buf):
        p.set_input_files('#open-'+side,{'name':'profile.json','mimeType':'application/json','buffer':buf})

    assert p.locator('#matrix select').count()==16
    click('Try example')
    assert json.loads(download('Save report'))==reference
    assert p.locator('.finding.high').count()>=1
    p.locator('#files summary').click()
    first,second=download('Save current'),download('Save proposed')
    for width in (1280,1024,768,390,320):
        p.set_viewport_size({'width':width,'height':900})
        assert p.evaluate('document.documentElement.scrollWidth<=window.innerWidth')
        if os.getenv('KOKESHI_QA') and width in [1280,390]:
            p.screenshot(path=str(Path(os.environ['KOKESHI_QA'])/('permission-'+str(width)+'.png')))
    click('Start over')
    expect(p.locator('#decision')).to_have_text('No changes selected')
    load('current',first)
    expect(p.locator('#notice')).to_contain_text('Opened the current')
    load('proposed',second)
    expect(p.locator('#notice')).to_contain_text('Opened the proposed')
    assert json.loads(download('Save report'))==dict(reference,example=False)
    for buf in (b'{"PRIVATE_SAMPLE":42}',b'\xef\xbb\xbf'+first,b'X'*8193,first[:-1]+b',"files":"none"}'):
        load('proposed',buf)
        expect(p.locator('#notice')).to_contain_text('No changes made')
        assert 'PRIVATE_SAMPLE' not in p.locator('body').inner_text()
        assert download('Save proposed')==second
    click('Copy current to proposed')
    assert download('Save proposed')==first
    p.select_option('#proposed-messages','send')
    expect(p.locator('#counts')).to_contain_text('1 broader')
    p.emulate_media(media='print')
    expect(p.locator('#paper')).to_contain_text('Send messages')
    expect(p.locator('#matrix')).to_be_hidden()
    assert p.evaluate('localStorage.length')==0
    assert not errors,errors
    b.close()
print('Browser and CLI report parity, exports, malformed profiles, layout, print and local-only checks passed.')
