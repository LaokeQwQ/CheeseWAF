// A deterministic browser review against a local frontend. The only data are
// fixtures below; never read a developer session or contact an upstream API.
// Start Vite, then: UI_BROWSER=msedge node scripts/preview-overview.mjs
import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const base = 'http://127.0.0.1:' + (process.env.UI_PORT ?? '5173');
const out = process.env.UI_OUTPUT || '../output/playwright/overview';
mkdirSync(out, { recursive: true });
const browser = await chromium.launch({ headless: true, channel: process.env.UI_BROWSER || undefined });
const errors = [];
const sites = ['shop', 'api', 'console', 'docs', 'pay', 'auth', 'cdn', 'partners'].map((id, i) => ({
  id,
  name: id + '.example.com',
  domains: [id + '.example.com'],
  upstreams: ['10.2.0.' + (12 + i) + ':8080'],
  enabled: i !== 7,
  waf_mode: i === 4 || i === 6 ? 'monitor' : 'block',
  waf_enabled: true,
  listen_port: 443,
  enable_ssl: true,
}));

// Minute totals from oldest to newest, not production logs.
// prettier-ignore
const buckets = [6,7,8,8,10,8,7,8,10,16,13,24,30,18,15,16,12,9,7,11,9,10,12,14,13,11,13,15,24,26,32,34,30,21,22,15,12,16,13,14,11,9,10,8,7,10,11,16,24,19,14,16,13,12,16,18,23,21,22,19];
const rows = [];
// prettier-ignore
const categories = ['sqli','xss','bot','sqli','rce','xss','bot','sqli','xss','sqli','ssrf','rce','sqli','bot','sqli','xss','sqli','ssrf','bot','sqli','xss','rce'];
const countries = ['US', 'CN', 'JP', 'DE', 'FR', 'SG', 'GB', 'CA'];
const paths = ['/v1/orders', '/search', '/v2/auth', '/catalog', '/products', '/login', '/account', '/v1/items'];
const now = Date.parse('2026-12-26T09:40:56.600Z');
let k = 0;
for (let minute = 59; minute >= 0; minute--) {
  const size = buckets[minute];
  for (let j = 0; j < size; j++) {
    const row = rows.length;
    const i = (k * 7 + 1) % sites.length;
    const detected = j < Math.floor(size / 6) + (minute % 6 === 5 ? 2 : 0);
    const category = detected ? categories[k % categories.length] : '';
    const action = !detected ? 'pass' : k % 7 === 2 ? 'challenge' : k % 11 === 3 ? 'log' : 'block';
    if (detected) k++;
    rows.push({
      id: 'request-' + row,
      trace_id: 'cf' + (0x12acb0e7 + 5300333 * row).toString(16),
      timestamp: new Date(now - (59 - minute) * 60000 - Math.floor(((j + 0.48) * 60000) / size)).toISOString(),
      action,
      category,
      client_ip: ['192.0.2.', '198.51.100.', '203.0.113.'][row % 3] + (((87 * k) % 249) + 1),
      site_id: sites[i].id,
      method: i % 3 ? 'GET' : 'POST',
      uri: paths[i],
      status_code: action === 'block' ? 403 : 200,
      country: countries[i],
      severity: detected ? 'medium' : '',
      latency: 1800000 + (j % 5) * 310000,
      detector_id: detected ? 'semantic' : '',
      message: '',
    });
  }
}
async function mock(route, spec) {
  const { pathname, searchParams: params } = new URL(route.request().url());
  if (pathname === '/api/realtime/events') return route.fulfill({ status: 204 });
  let data = {};
  if (pathname === '/api/auth/session')
    data = { user: { id: 'op', subject: 'op', username: 'Admin', role: 'admin', scopes: ['*'] } };
  else if (pathname === '/api/monitor')
    data = {
      snapshot: {
        requests: rows.length,
        blocked: rows.filter((row) => row.action === 'block').length,
        sites: sites.length,
        process_count: 3,
        memory_alloc: 198800000,
        generated_at: new Date(now).toISOString(),
        uptime_seconds: 930000,
        disk_usage: { data: 891234567, logs: 2234567890 },
        host: {
          os: spec.os || 'linux',
          cpu_count: 8,
          cpu_percent: 24.3,
          load1: 1.46,
          memory_total: 17179869184,
          memory_used: 6453700000,
          memory_percent: 37.6,
          disk_total: 549755813888,
          disk_used: 125633010000,
          disk_percent: 22.9,
          swap_total: spec.swap ? 2147483648 : 0,
          swap_used: spec.swap ? 241840128 : 0,
          swap_percent: spec.swap ? 11.3 : 0,
        },
      },
      alerts: [
        {
          rule_id: 'traffic',
          name: '拦截率升高',
          message: '最近 5 分钟的拦截率超过设定阈值',
          value: 16,
          threshold: 15,
          severity: 'warning',
          starts_at: new Date(now - 120000).toISOString(),
        },
        {
          rule_id: 'origin',
          name: '上游响应变慢',
          message: '部分站点的上游响应时间超过 300 ms',
          value: 352,
          threshold: 300,
          severity: 'high',
          starts_at: new Date(now - 360000).toISOString(),
        },
      ],
    };
  else if (pathname === '/api/monitor/notifiers')
    data = {
      count: 2,
      providers: [
        { id: 'on-call', type: 'email', name: '值班邮箱', enabled: true, configured: true },
        { id: 'operations', type: 'webhook', name: '运维群', enabled: false, configured: false },
      ],
    };
  else if (pathname === '/api/logs') {
    const filtered = rows.filter(
      (entry) =>
        ['site_id', 'category', 'action', 'trace_id', 'id'].every(
          (key) => !params.get(key) || entry[key] === params.get(key),
        ) &&
        (params.get('kind') !== 'security' || entry.action !== 'pass') &&
        (params.get('kind') !== 'access' || entry.action === 'pass') &&
        (!params.get('start') || entry.timestamp >= params.get('start')) &&
        (!params.get('end') || entry.timestamp <= params.get('end')),
    );
    const before = params.get('before');
    const page = before ? filtered.filter((entry) => entry.timestamp < before) : filtered;
    const subset = spec.mode === 'empty' ? [] : spec.mode === 'sample' ? page.slice(0, 240) : page;
    data = {
      items: subset.slice(0, Number(params.get('limit')) || 50),
      total: spec.mode === 'empty' ? 0 : filtered.length,
    };
  } else if (pathname === '/api/sites') data = sites;
  else if (pathname === '/api/version') data = { version: '0.4.5-beta', channel: 'dev' };
  else if (pathname === '/api/notifications' || pathname === '/api/audit') data = { items: [], total: 0 };
  else if (pathname === '/health') data = { status: 'ok', uptime_seconds: 930000 };
  return route.fulfill({ json: { data } });
}
async function capture(page, name) {
  await page.mouse.move(1, 1);
  await page.evaluate(() => document.fonts.ready);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0, name);
  assert.equal(
    await page.locator('.console-body').evaluate((el) => el.scrollWidth - el.clientWidth),
    0,
    name + ': workspace overflow',
  );
  await page.screenshot({ path: join(out, name + '.png'), fullPage: true, animations: 'disabled' });
}

async function checkRail(page, id) {
  const workspace = page.locator('.console-body');
  for (const end of [false, true]) {
    const scroll = await workspace.evaluate((main, toEnd) => {
      main.scrollTop = toEnd ? main.scrollHeight : 0;
      const rail = document.querySelector('.console-rail');
      const foot = rail.querySelector('.console-foot');
      const bottom = document.elementFromPoint(5, innerHeight - 1);
      return {
        pageHeight: document.documentElement.scrollHeight,
        height: innerHeight,
        rail: rail.getBoundingClientRect().bottom,
        foot: foot.getBoundingClientRect().bottom,
        covered: foot.contains(bottom),
        reached: Math.abs(main.scrollTop + main.clientHeight - main.scrollHeight) <= 1,
      };
    }, end);
    assert.equal(scroll.pageHeight, scroll.height, id + ': only the workspace can scroll');
    assert.equal(scroll.rail, scroll.height, id + ': rail must reach the last pixel');
    assert.equal(scroll.foot, scroll.height, id + ': connection area must stay on the bottom edge');
    assert.ok(scroll.covered, id + ': the last row must be painted by the rail footer');
    if (end) assert.ok(scroll.reached, id + ': last workspace row is unreachable');
  }
  if (id.startsWith('1360-')) await capture(page, id + '-scrolled');
  await workspace.evaluate((main) => {
    main.scrollTop = 0;
  });
}

async function checkDesktop(page) {
  const slider = page.locator('.overview-chart-control');
  await slider.hover({ position: { x: 214, y: 95 } });
  await page.locator('.overview-inspect').waitFor();
  await page.screenshot({ path: join(out, 'inspect.png'), fullPage: true });
  await slider.press('Home');
  await slider.press('ArrowRight');
  assert.equal(await slider.getAttribute('aria-valuenow'), '1');
  await slider.press('Escape');
  await page.locator('.overview-ranks [data-category=sqli] a').click();
  const results = page.locator('.log-list a');
  await results.first().waitFor();
  const { searchParams } = new URL(page.url());
  assert.equal(searchParams.get('category'), 'sqli');
  assert.equal(Date.parse(searchParams.get('end')) - Date.parse(searchParams.get('start')), 3600000);
  await capture(page, 'filtered-events');
  await checkRail(page, 'filtered-events');
  const original = await results.first().getAttribute('href');
  await page.locator('.log-pager button').last().click();
  await results.first().waitFor();
  assert.notEqual(await results.first().getAttribute('href'), original);
  await page.locator('.log-pager button').first().click();
  await results.first().waitFor();
  assert.equal(await results.first().getAttribute('href'), original);
  await results.first().click();
  await page.locator('.record-facts').waitFor();
  await capture(page, 'event-detail');
  await page.locator('.record-back').click();
  await results.first().waitFor();
  assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), Object.fromEntries(searchParams));
  await page.locator('.log-reset').click();
  await page.waitForURL(base + '/logs');
  await page.locator('.console-navigation a[href="/sites"]').click();
  await page.locator('.site-row').first().waitFor();
  await capture(page, 'sites');
  await page.locator('.site-directory-search input').fill('10.2.0.12');
  assert.equal(await page.locator('.site-row').count(), 1);
  await page.locator('.site-identity button').click();
  await page.locator('.site-connections').waitFor();
  await page.locator('.console-navigation a[href="/monitor"]').click();
  await page.locator('.monitoring-channels tbody').waitFor();
  await capture(page, 'monitor');
  await page.locator('.console-navigation a[href="/"]').click();
  await page.locator('.overview-scope').click();
  await page.getByRole('option', { name: 'api.example.com' }).click();
  await page.locator('.overview-period').click();
  await page.locator('.overview-picker button').first().click();
  await page.locator('.overview-readings a').first().click();
  await results.first().waitFor();
  const params = new URL(page.url()).searchParams;
  assert.equal(params.get('site_id'), 'api');
  assert.equal(Date.parse(params.get('end')) - Date.parse(params.get('start')), 1800000);
  await page.goBack();
  await page.locator('.overview-traffic').waitFor();
  assert.equal(new URL(page.url()).searchParams.get('period'), '30');
  assert.equal(await page.locator('.overview-scope').textContent(), 'api.example.com');
}

async function checkMobile(page) {
  const toggle = page.locator('.console-brand button');
  await toggle.press('Enter');
  const close = page.locator('.console-drawer-title button');
  await close.waitFor();
  assert.equal(await close.evaluate((el) => document.activeElement === el), true);
  await capture(page, 'mobile-drawer');
  await page.keyboard.press('Escape');
  await close.waitFor({ state: 'hidden' });
  assert.equal(await toggle.evaluate((el) => document.activeElement === el), true);
  await page.locator('.console-search input').click();
  await page.keyboard.press('Tab');
  assert.equal(await page.locator('.console-search').getAttribute('data-focused'), 'false');
  await page.locator('.overview-events li a').first().click();
  await page.locator('.record-facts').waitFor();
  await capture(page, 'mobile-detail');
  await page.locator('.record-back').click();
  await page.locator('.log-list a').first().waitFor();
  await capture(page, 'mobile-events');
}

// Start offline, then let a manual click restore the configuration. Only the
// options GET can repeat. No form is ever submitted by this smoke test.
async function checkSignIn() {
  const ctx = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    locale: 'zh-CN',
    colorScheme: 'dark',
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(8000);
  page.on('pageerror', (err) => errors.push(['sign-in', err.message]));
  let unavailable = true;
  let loads = 0;
  try {
    await ctx.route('**/*', (route) => {
      const { origin, pathname } = new URL(route.request().url());
      if (origin !== base) return route.abort();
      if (pathname === '/api/auth/login-options') {
        loads++;
        return unavailable
          ? route.fulfill({ status: 502, json: { error: 'Bad Gateway' } })
          : route.fulfill({
              json: {
                data: { captcha: { enabled: false }, branding: { product_version: '0.4.5-beta', show_version: true } },
              },
            });
      }
      if (pathname === '/api/auth/passkey/options') return route.fulfill({ json: { data: { enabled: true } } });
      if (pathname.startsWith('/api/')) return route.fulfill({ json: { data: {} } });
      return route.continue();
    });
    await page.goto(base + '/login');
    const alert = page.locator('.login-options-error');
    const button = alert.locator('button');
    await button.waitFor();
    const detail = await alert.locator('p').innerText();
    assert.equal(detail, '控制台 API 网关无法连接后端服务（HTTP 502）');
    await page.screenshot({ path: join(out, 'login-disconnected.png') });
    await alert.locator('.animate-spin').waitFor();
    assert.equal(
      await alert.locator('.animate-spin').evaluate((el) => getComputedStyle(el).animationName),
      'signin-retry',
    );
    assert.equal(await alert.evaluate((el) => getComputedStyle(el, '::after').content), 'none');
    assert.equal(loads, 2);
    await alert.locator('.animate-spin').waitFor({ state: 'hidden' });
    unavailable = false;
    await button.click();
    await alert.waitFor({ state: 'hidden' });
    await page.locator('.signin-actions button').nth(1).waitFor();
    const canvas = page.locator('.signin-drawing canvas');
    await page.screenshot({ path: join(out, 'login-dark.png') });
    const controls = page.locator('.signin-preferences [role=combobox]');
    const rotation = () => canvas.getAttribute('data-globe-rotation');
    const firstRotation = await rotation();
    await controls.first().click();
    await page.getByRole('option').nth(1).click();
    await page.waitForFunction(
      () => document.documentElement.dataset.theme === 'light' && !document.documentElement.dataset.preferenceMotion,
    );
    assert.notEqual(firstRotation, await rotation(), 'globe must rotate');
    await page.screenshot({ path: join(out, 'login-light.png') });
    await controls.last().click();
    await page.getByRole('option', { name: 'English' }).click();
    await page.waitForFunction(
      () => document.documentElement.lang === 'en' && !document.documentElement.dataset.preferenceMotion,
    );
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.setViewportSize({ width: 390, height: 844 });
    await canvas.waitFor({ state: 'hidden' });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0);
    await page.screenshot({ path: join(out, 'login-mobile.png'), fullPage: true });
    assert.equal(loads, 3);
    console.log('OK sign-in');
  } finally {
    await ctx.close();
  }
}

// prettier-ignore
const cases = [
  [1440, 1063, 'light'], [1440, 1120, 'dark', 'zh-CN', true],
  [1360, 768, 'light'], [1536, 900, 'light'], [1025, 600, 'light', 'en-US'],
  [390, 844, 'light'], [390, 844, 'dark', 'zh-CN', true], [1024, 900, 'light'],
  [1280, 840, 'light', 'en-US'], [320, 680, 'light', 'en-US', true, 'windows'],
  [768, 1024, 'dark', 'en-US'], [1100, 820, 'light'], [1366, 800, 'dark', 'en-US'],
  [390, 844, 'light','zh-CN',false,'linux','sample'], [1920,1080,'light'], [360,800,'dark','en-US'],
  [1170, 820, 'light', 'zh-CN', false, 'linux','empty'], [1440, 1063, 'light', 'zh-CN', false, 'linux','sample'],
];
async function render([width, height, theme, language = 'zh-CN', swap = false, os = 'linux', mode = 'full']) {
  const id = [width, theme, language, mode].join('-');
  const ctx = await browser.newContext({
    viewport: { width, height },
    locale: language,
    timezoneId: 'Asia/Shanghai',
    colorScheme: theme === 'dark' ? 'dark' : 'light',
    reducedMotion: 'reduce',
  });
  try {
    await ctx.addInitScript(
      (settings) => localStorage.setItem('cheesewaf-ui', JSON.stringify({ state: settings, version: 0 })),
      { theme, language },
    );
    await ctx.route('**/*', (route) => {
      const url = new URL(route.request().url());
      if (url.origin !== base) return route.abort();
      if (/^\/(api\/|health)/.test(url.pathname)) return mock(route, { swap, os, mode });
      return route.continue();
    });
    await ctx.routeWebSocket('**/api/realtime/ws', () => {});
    const p = await ctx.newPage();
    await p.clock.setFixedTime(now + 2300);
    p.setDefaultTimeout(12000);
    p.on('pageerror', (error) => errors.push([id, error.message]));
    p.on('console', (msg) => {
      if (msg.type() === 'error') errors.push([id, msg.text().slice(0, 170)]);
    });
    await p.goto(base, { waitUntil: 'domcontentloaded' });
    await p.locator('.overview-status[data-state="online"]').waitFor();
    await p
      .locator(mode === 'empty' ? '.overview-events .overview-blank' : '.overview-events li a')
      .first()
      .waitFor();
    await capture(p, id);
    assert.equal(await p.locator('.host-meter').count(), swap ? 5 : 4);
    if (width > 1024) await checkRail(p, id);
    if (mode !== 'empty') {
      assert.equal(await p.locator('.overview-ranks li svg:first-child').count(), 5);
      assert.equal(await p.locator('.overview-events li').count(), 6);
    }
    if (mode === 'sample') assert.equal(await p.locator('.overview-heading .overview-sample').count(), 1);
    if (width === 1440 && theme === 'light' && mode === 'full') await checkDesktop(p);
    if (width === 390 && theme === 'light' && mode === 'full') await checkMobile(p);
    console.log('OK', id);
  } catch (e) {
    errors.push([id, e.stack.slice(0, 650)]);
    await ctx
      .pages()[0]
      ?.screenshot({ path: join(out, id + '-fail.png'), fullPage: true })
      .catch(() => {});
  } finally {
    await ctx.close();
  }
}
try {
  for (let i = 0; i < cases.length; i += 3) await Promise.all(cases.slice(i, i + 3).map(render));
  await checkSignIn();
} finally {
  await browser.close();
}
if (errors.length) {
  console.error(JSON.stringify(errors.slice(0, 10)));
  process.exitCode = 1;
}
