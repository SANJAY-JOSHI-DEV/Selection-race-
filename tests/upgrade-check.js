// Upgrade safety check: creates a race with the OLDEST version of the app, then
// loads every later version (and the working copy) on the same origin, with the
// service worker enabled, and fails if any target or tick disappears.
//
//   node tests/upgrade-check.js            (needs Playwright + Python 3)
const { chromium } = require('playwright');
const { spawn, execSync } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');

const repo = path.resolve(__dirname, '..');
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'selrace-upg-'));
const commits = execSync('git log --reverse --format=%h -- app.js', { cwd: repo }).toString().trim().split('\n');
const dirs = commits.map(c => { const d = path.join(work, c); fs.mkdirSync(d); execSync(`git archive ${c} | tar -x -C ${d}`, { cwd: repo, shell: '/bin/bash' }); return [c, d]; });
dirs.push(['working-copy', repo]);

let srv;
const serve = dir => new Promise(r => { if (srv) srv.kill(); srv = spawn('python3', ['-m', 'http.server', '8771'], { cwd: dir, stdio: 'ignore' }); setTimeout(r, 900); });

(async () => {
  const ctx = await chromium.launchPersistentContext(path.join(work, 'profile'), { viewport: { width: 390, height: 844 } });
  await ctx.route('**/vendor/peerjs.min.js', r => r.fulfill({ contentType: 'application/javascript', body: '' }));
  await ctx.route('https://ntfy.sh/**', r => r.abort());
  const p = ctx.pages()[0] || await ctx.newPage();
  const count = () => p.evaluate(() => {
    const o = JSON.parse(localStorage.getItem('selrace:v1') || 'null');
    if (!o || !o.doc) return { targets: 0, ticks: 0 };
    const ticks = Object.values(o.doc.done || {}).reduce((n, row) => n + Object.values(row).filter(e => e.on).length, 0);
    return { targets: Object.values(o.doc.targets).filter(t => !t.deleted).length, ticks };
  });
  let fail = false;
  await serve(dirs[0][1]);
  await p.goto('http://localhost:8771/'); await p.waitForTimeout(600);
  await p.fill('#onboard input[type=text], #onboard input:not([type])', 'Tester');
  await p.click('#onboard .btn-block, #onboard .btn');
  await p.click('#addBtn'); await p.click('.seg button:nth-child(2)');
  await p.fill('textarea', 'One\nTwo\nThree\nFour\nFive'); await p.click('.sheet .btn-ink.btn-block'); await p.waitForTimeout(300);
  await p.click('.node[data-i="0"]'); await p.click('.sheet .btn-me'); await p.waitForTimeout(400);
  const base = await count();
  console.log(dirs[0][0], 'created', base);
  for (const [name, dir] of dirs.slice(1)) {
    await serve(dir);
    for (let n = 1; n <= 3; n++) {
      await p.goto('http://localhost:8771/'); await p.waitForTimeout(1500);
      const c = await count();
      const onboarding = await p.evaluate(() => !document.querySelector('#onboard').hidden);
      const ok = c.targets === base.targets && c.ticks === base.ticks && !onboarding;
      if (!ok) fail = true;
      console.log(ok ? 'ok  ' : 'FAIL', name, 'load', n, c, onboarding ? '(showed onboarding!)' : '');
    }
  }
  await ctx.close(); srv.kill();
  fs.rmSync(work, { recursive: true, force: true });
  console.log(fail ? '\nUPGRADE CHECK FAILED — data was lost' : '\nAll versions kept every target and tick.');
  process.exit(fail ? 1 : 0);
})();
