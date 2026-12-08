// Run against local HTML with mocked APIs; no Apple account or device is used.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '..');
const output = path.resolve(process.argv[2] || 'ui-verification');
const state = {
  version: 'fixture', boot: 'fixture', setup: { vpn: true, paired: false, signed_in: false,
    email: '', team: 'TEAM', device_name: '测试设备', free: true },
  settings: { setup_done: false, theme: 'system', anisette: '', anisette_servers: [] },
  installed: [], updates: [], device_apps: [], app_ids: { list: [], left: 10, max: 10, free: true },
  anisette_defaults: [], task: null, question: null, log: [],
};

async function mount(browser, file, initial, viewport) {
  const page = await browser.newPage({ viewport });
  const errors = [], actions = [];
  const model = structuredClone(initial);
  page.on('pageerror', error => errors.push(error.message));
  await page.route('https://baristore.test/**', async route => {
    const url = route.request().url();
    if (url.endsWith('/api/state')) return route.fulfill({ json: model });
    if (url.endsWith('/api/catalog')) return route.fulfill({ json: { apps: [], sources: [], suggested: [] } });
    if (url.endsWith('/api/action')) {
      actions.push(route.request().postDataJSON());
      return route.fulfill({ json: { ok: true, message: '' } });
    }
    if (url.endsWith('/logo.svg')) return route.fulfill({ contentType: 'image/svg+xml', body: fs.readFileSync(path.join(root, 'assets/baristore.svg')) });
    return route.fulfill({ contentType: 'text/html', body: fs.readFileSync(path.join(root, 'ui', file)) });
  });
  await page.goto('https://baristore.test/fixture/');
  return { page, model, errors, actions };
}

async function storePage(browser) {
  const { page, model, errors, actions } = await mount(browser, 'index.html', state, { width: 390, height: 844 });
  try {
    await page.getByRole('button', { name: '开始配对', exact: true }).click();
    assert(actions.some(action => action.action === 'pair'));
    model.setup.paired = true;
    model.setup.signed_in = true;
    model.settings.setup_done = true;
    await page.evaluate(() => poll());
    await page.locator('input.search').focus();
    await page.getByRole('button', { name: '选项', exact: true }).click();
    const heading = await page.locator('header.top h1').boundingBox();
    assert(heading.width > 100 && heading.height < 50, 'Chinese heading must stay on one line');
    assert.equal(await page.locator('header.top h1').textContent(), '选项', 'A focused old search field must not keep the previous view');
    await page.getByRole('button', { name: '深色', exact: true }).click();
    assert(actions.some(action => action.action === 'settings' && action.settings.theme === 'dark'));
    await page.screenshot({ path: path.join(output, 'store-phone.png'), fullPage: true });
    await page.setViewportSize({ width: 820, height: 1180 });
    await page.evaluate(() => { switchTab('apps'); });
    assert(await page.evaluate(() => timeLeft(Date.now() / 1000 + 90000).text.startsWith('剩余')));
    assert(await page.evaluate(() => { shown = BATCH * 9; switchTab('featured'); return shown === BATCH; }), 'Returning starts at the first catalog batch');
    assert(await page.evaluate(() => {
      const oldSet = window.setTimeout, oldClear = window.clearTimeout;
      const waits = new Set(); let next = 1000;
      window.setTimeout = () => { waits.add(++next); return next; };
      window.clearTimeout = id => waits.delete(id);
      try {
        const img = { parentNode: { classList: { remove() {} } }, classList: { add() {} }, dataset: { src: 'fixture' } };
        loadPic(img); img.onload(); return waits.size === 0;
      } finally { window.setTimeout = oldSet; window.clearTimeout = oldClear; }
    }), 'Completed pictures release their timeout and old view');
    await page.evaluate(() => { $('#root').innerHTML = ''; window.dispatchEvent(new Event('pageshow')); });
    assert(await page.locator('input.search').isVisible(), JSON.stringify({ reason: 'A resumed empty page must redraw even with identical state',
      errors, page: await page.evaluate(() => ({ html: $('#root').innerHTML.slice(0, 100), state: !!S, tab, active: document.activeElement.tagName })) }));
    const imported = page.waitForResponse(response => response.url().endsWith('/api/action')
      && response.request().postDataJSON()?.action === 'import_certificate');
    await page.evaluate(() => { openSheet({ kind: 'p12', name: 'fixture.p12', base64: 'fixture' }); importP12(); });
    await imported;
    assert(actions.some(action => action.action === 'import_certificate' && action.password === ''), 'Blank-password certificates reach the importer');
    await page.screenshot({ path: path.join(output, 'store-ipad.png'), fullPage: true });
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
}

async function recoveryPage(browser) {
  const initial = { task: { title: '安装三合一', step: '检查本机配对及开发者模式', done: false }, pairing_code: '', question: null };
  const { page, model, errors, actions } = await mount(browser, 'recovery.html', initial, { width: 390, height: 844 });
  try {
    const stop = page.getByRole('button', { name: '退出安装', exact: true });
    await page.getByText('检查本机配对及开发者模式', { exact: true }).waitFor();
    assert(await stop.isVisible() && await page.locator('#form').isHidden());
    model.question = { id: 1, kind: 'choice', title: '连接本机设备', message: '暂时无法连接本机。',
      options: ['重试本机连接', '已关闭蜂窝数据，继续'] };
    await page.getByRole('button', { name: '已关闭蜂窝数据，继续', exact: true }).click();
    assert(actions.some(action => action.id === 1 && action.value === '已关闭蜂窝数据，继续'));
    model.question = { id: 2, kind: 'password', title: '登录 Apple', message: '输入测试账号密码', options: [] };
    const input = page.getByLabel('登录 Apple', { exact: true });
    await input.fill('fixture-secret');
    assert.equal(await input.getAttribute('type'), 'password');
    await page.getByRole('button', { name: '继续', exact: true }).click();
    assert(actions.some(action => action.id === 2 && action.value === 'fixture-secret'));
    model.question = { id: 3, kind: 'code', title: '双重认证验证码', message: '请输入验证码', options: ['sms'] };
    await page.getByRole('button', { name: '改用短信验证码', exact: true }).click();
    assert(actions.some(action => action.id === 3 && action.value === 'sms'));
    await page.screenshot({ path: path.join(output, 'recovery-phone.png'), fullPage: true });
    const phoneStop = await stop.boundingBox();
    assert(phoneStop.width < (await page.locator('section').first().boundingBox()).width / 2);
    assert(Math.abs(phoneStop.x + phoneStop.width / 2 - page.viewportSize().width / 2) <= 1, 'Exit must be centered on phone');
    await page.setViewportSize({ width: 820, height: 1180 });
    await page.emulateMedia({ colorScheme: 'dark' });
    model.question = null;
    model.task = { ...model.task, step: '正在用已保存的证书签名', progress: 47 };
    await page.getByText('正在用已保存的证书签名', { exact: true }).waitFor();
    const style = await stop.evaluate(element => ({ color: getComputedStyle(element).color, height: element.offsetHeight }));
    assert.equal(style.color, 'rgb(255, 177, 186)');
    const tabletStop = await stop.boundingBox();
    assert(style.height >= 44 && tabletStop.width < 140);
    assert(Math.abs(tabletStop.x + tabletStop.width / 2 - page.viewportSize().width / 2) <= 1, 'Exit must be centered on tablet');
    await page.screenshot({ path: path.join(output, 'recovery-ipad-dark.png'), fullPage: true });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    page.on('dialog', dialog => dialog.accept());
    await stop.click();
    assert(actions.some(action => action.action === 'close'));
    model.task = { ...model.task, done: true, error: '已取消安装。' };
    model.question = null;
    await page.getByText('已取消安装。', { exact: true }).waitFor();
    assert(await stop.isVisible());
    await stop.click();
    await page.getByText('可关闭此页面，返回 Open Minis 后重试。', { exact: true }).waitFor();
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
}

(async () => {
  fs.mkdirSync(output, { recursive: true });
  const browser = await chromium.launch({ headless: true,
    ...(process.env.BARISTORE_TEST_BROWSER ? { executablePath: process.env.BARISTORE_TEST_BROWSER } : {}) });
  try {
    await storePage(browser);
    await recoveryPage(browser);
    console.log('Phone/tablet UI, Chinese labels, action values, masked password, SMS, cancellation and layout verified');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
