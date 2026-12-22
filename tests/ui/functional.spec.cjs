const { test, expect } = require('@playwright/test');

test('account pause and enable do not submit editor fields', async ({ page }) => {
  await login(page);
  await page.locator('.account-row').filter({ hasText: 'Александр Константинопольский' }).click();
  let editor = page.locator('.account-list > details[open]');
  const name = await editor.getByLabel('Имя', { exact: true }).inputValue();
  await editor.getByLabel('Имя', { exact: true }).fill('Несохранённое имя');
  await editor.getByRole('button', { name: 'Приостановить', exact: true }).click();
  editor = page.locator('.account-list > details[open]');
  await expect(editor.getByLabel('Имя', { exact: true })).toHaveValue(name);
  await editor.getByRole('button', { name: 'Включить', exact: true }).click();
  await expect(page.locator('.account-list > details[open]').getByRole('button', { name: 'Приостановить', exact: true })).toBeVisible();
});

test('AmneziaVPN handoff, clipboard fallback, retry and cleanup', async ({ page }) => {
  await login(page);
  await page.goto('/admin/users/+79990000001/devices');
  await page.evaluate(() => {
    document.addEventListener('click', event => {
      if (event.target.id === 'connect-link') { event.preventDefault(); window.handoff = event.target.href; }
    });
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: async () => { throw new Error('Denied'); } } });
  });
  const button = page.getByRole('button', { name: 'Установить', exact: true }).first();
  await page.route('**/device/1/connect', route => route.fulfill({ status: 503, body: '{}' }));
  await button.click();
  await expect(page.locator('#connect-retry')).toBeVisible();
  await page.unroute('**/device/1/connect');
  await page.getByRole('button', { name: 'Повторить', exact: true }).click();
  await expect(page.locator('#connect-link')).toHaveAttribute('href', /^vpn:\/\/[A-Za-z0-9_-]+$/);
  expect(await page.evaluate(() => window.handoff)).toMatch(/^vpn:\/\//);
  await page.getByRole('button', { name: 'Скопировать ключ' }).click();
  await expect(page.locator('#connect-key')).toHaveValue(/^vpn:\/\//);
  await page.keyboard.press('Escape');
  await expect(button).toBeFocused();
  await expect(page.locator('#connect-link')).not.toHaveAttribute('href');
  await expect(page.locator('#connect-key')).toHaveValue('');
});
async function login(page) {
  await page.request.get('/fixture/reset-sessions');
  await page.goto('/');
  await page.getByLabel('Логин или телефон').fill('admin');
  await page.getByLabel('Пароль', { exact: true }).fill('visual-test-password');
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
  if (new URL(page.url()).pathname === '/security') await page.goto('/fixture/complete-login');
  await expect(page).toHaveURL(/\/admin$/);
}

test('recovery response is visible and code can only be consumed once', async ({ page }) => {
  await login(page);
  await page.locator('.account-row').filter({ hasText: 'Мария' }).click();
  const account = (await page.locator('.account-list > details[open]').getAttribute('id')).slice('account-'.length);
  await page.locator('.account-list > details[open]').getByRole('button', { name: 'Восстановление', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Одноразовое восстановление' })).toBeVisible();
  const code = await page.locator('pre').textContent();
  expect(code.length).toBeGreaterThan(30);
  await page.goto('/login/recovery');
  await page.getByLabel('ID аккаунта').fill(account);
  await page.getByLabel('Одноразовый код администратора').fill(code);
  await page.getByRole('button', { name: 'Продолжить' }).click();
  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByRole('heading', { name: 'Сессии', exact: true })).toHaveCount(0);
  await page.goto('/login/recovery');
  await page.getByLabel('ID аккаунта').fill(account);
  await page.getByLabel('Одноразовый код администратора').fill(code);
  await page.getByRole('button', { name: 'Продолжить' }).click();
  await expect(page.getByRole('alert')).toHaveText('Код восстановления недоступен');
});

test('modal keyboard focus returns to the initiating device', async ({ page }) => {
  await login(page);
  await page.goto('/device/1/routing');
  await page.goto('/admin/users/+79990000001/devices');
  const button = page.getByRole('button', { name: 'QR', exact: true }).first();
  await button.click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveAccessibleName('QR: Рабочий ноутбук');
  await page.keyboard.press('Escape');
  await expect(button).toBeFocused();
  const remove = page.getByRole('button', { name: 'Удалить', exact: true }).first();
  await remove.click();
  await page.getByRole('button', { name: 'Отмена', exact: true }).click();
  await expect(remove).toBeFocused();
});

test('login error preserves identifier and auto-detection explains next step', async ({ page }) => {
  await page.request.get('/fixture/reset-sessions');
  await page.goto('/');
  await page.getByLabel('Логин или телефон').fill('+79990000001');
  await expect(page.locator('#login-hint')).toContainText('звонком');
  await page.getByLabel('Логин или телефон').fill('admin');
  await page.getByLabel('Пароль', { exact: true }).fill('invalid-password');
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
  await expect(page.locator('[name=identifier]')).toHaveValue('admin');
  await expect(page.locator('[name=identifier]')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('[name=password]')).toHaveValue('');
});

test('role draft survives the storage key upgrade', async ({ page }) => {
  await login(page);
  await page.goto('/admin/roles/user/edit');
  const field = page.locator('#role-user').getByLabel('Название', { exact: true });
  await field.fill('Черновик до обновления');
  await page.evaluate(() => {
    const key = 'form-draft:/admin/roles/save:user';
    const value = sessionStorage.getItem(key);
    if (!value) throw new Error('Missing role draft');
    sessionStorage.setItem('aas-draft:/admin/roles/save:user', value);
    sessionStorage.setItem('aas-draft:/accounts/new:', JSON.stringify({ ...JSON.parse(value), at: 1 }));
    sessionStorage.setItem('unrelated', 'keep');
    sessionStorage.removeItem(key);
  });
  await page.goto('/admin/roles/user/edit?resume=1');
  await expect(field).toHaveValue('Черновик до обновления');
  expect(await page.evaluate(() => Object.keys(sessionStorage).filter(key => key.includes('-draft:')))).toEqual([]);
  expect(await page.evaluate(() => sessionStorage.getItem('unrelated'))).toBe('keep');
});

test('role draft resumes after confirmation without repeating POST', async ({ page }) => {
  await login(page);
  await page.goto('/admin/roles/user/edit');
  await page.locator('#role-user').getByLabel('Название', { exact: true }).fill('Черновик роли');
  await page.request.get('/fixture/state/reauth');
  await page.locator('#role-user').getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(page).toHaveURL(/\/security\/confirm$/);
  await page.getByRole('link', { name: 'Перейти ко входу' }).click();
  await page.locator('[name=identifier]').fill('admin');
  await page.locator('[name=password]').fill('visual-test-password');
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
  if (new URL(page.url()).pathname === '/security') await page.goto('/fixture/complete-login');
  await expect(page).toHaveURL(/\/admin\/roles\/user\/edit\?resume=1$/);
  await expect(page.locator('#role-user').getByLabel('Название', { exact: true })).toHaveValue('Черновик роли');
  await page.goto('/admin/roles');
  await expect(page.getByRole('heading', { name: 'Пользователь', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Черновик роли', exact: true })).toHaveCount(0);
});

test('passkey enrollment asks for fresh login and returns without replaying', async ({ page }) => {
  await login(page);
  await page.goto('/security');
  const enroll = page.locator('form[data-passkey=enroll]');
  await enroll.getByLabel('Название', { exact: true }).fill('Personal key');
  await page.request.get('/fixture/state/reauth');
  let starts = 0;
  let finishes = 0;
  page.on('request', request => {
    if (request.url().endsWith('/security/passkeys/start')) starts++;
    if (request.url().endsWith('/security/passkeys/finish')) finishes++;
  });
  await enroll.getByRole('button').click();
  await expect(page).toHaveURL(/\/security\/confirm$/);
  await expect(page.getByRole('heading', { name: 'Повторный вход для защиты аккаунта' })).toBeVisible();
  await page.getByRole('link', { name: 'Перейти ко входу' }).click();
  await page.locator('[name=identifier]').fill('admin');
  await page.locator('[name=password]').fill('visual-test-password');
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
  if (new URL(page.url()).pathname === '/security') await page.goto('/fixture/complete-login');
  await expect(page).toHaveURL(/\/security\?resume=1$/);
  await expect(enroll.getByRole('button')).toBeEnabled();
  expect(starts).toBe(1);
  expect(finishes).toBe(0);
});

test('passkey enrollment explains an HTML service error', async ({ page }) => {
  await login(page);
  await page.goto('/security');
  await page.route('**/security/passkeys/start', route => route.fulfill({
    status: 503, contentType: 'text/html', body: '<!doctype html><title>Unavailable</title>'
  }));
  const enroll = page.locator('form[data-passkey=enroll]');
  await enroll.getByLabel('Название', { exact: true }).fill('Personal key');
  await enroll.getByRole('button').click();
  await expect(enroll.getByRole('status')).toHaveText('Не удалось подтвердить ключ. Обновите страницу и повторите.');
  await expect(enroll.getByRole('button')).toBeEnabled();
});

test('theme tokens meet text and focus contrast', async ({ page }) => {
  await page.goto('/fixture/components');
  const colors = await page.evaluate(() => {
    const root = getComputedStyle(document.documentElement);
    return Object.fromEntries(['--muted', '--bg', '--card', '--focus', '--red'].map(name => [name, root.getPropertyValue(name).trim()]));
  });
  function luminance(hex) {
    if (hex.length === 4) hex = '#' + [...hex.slice(1)].map(x => x + x).join('');
    const components = hex.slice(1).match(/../g).map(x => Number.parseInt(x, 16) / 255).map(x => x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
    return components[0] * 0.2126 + components[1] * 0.7152 + components[2] * 0.0722;
  }
  const contrast = (a, b) => (Math.max(luminance(a), luminance(b)) + 0.05) / (Math.min(luminance(a), luminance(b)) + 0.05);
  expect(contrast(colors['--muted'], colors['--bg'])).toBeGreaterThanOrEqual(4.5);
  expect(contrast(colors['--muted'], colors['--card'])).toBeGreaterThanOrEqual(4.5);
  expect(contrast(colors['--focus'], colors['--card'])).toBeGreaterThanOrEqual(3);
  expect(contrast('#ffffff', colors['--red'])).toBeGreaterThanOrEqual(4.5);
});

test('device cards show live connection and transfer speed without routing summary', async ({ page }) => {
  await login(page);
  let sample = 0;
  await page.route('**/routing/status*', route => {
    sample += 1;
    return route.fulfill({ json: {
      message: 'Настройки применены на VPN-сервере.',
      exits: {},
      devices: {'1': {connected: true, download: 1_048_576 + sample * 307_200, upload: 524_288 + sample * 61_440, observed_at: 1000 + sample}},
    }});
  });
  await page.goto('/admin/users/+79990000001/devices');
  await page.evaluate(() => refreshRoutingStatus());
  await page.evaluate(() => refreshRoutingStatus());
  const live = page.locator('[data-device-state="1"]');
  await expect(live.locator('[data-device-connection]')).toHaveText('Подключён');
  await expect(live.locator('[data-device-download]')).toHaveText('300 КБ/с');
  await expect(live.locator('[data-device-upload]')).toHaveText('60,0 КБ/с');
  await expect(page.getByText(/Назначен:|Используется:/)).toHaveCount(0);
});

async function openNavigation(page) {
  const menu = page.getByRole('button', { name: /^Меню/ });
  if (await menu.isVisible()) await menu.click();
}

test('navigation links select their destination and keep the same content width', async ({ page }) => {
  await login(page);
  const dimensions = [];
  for (const [label, path, heading] of [
    ['Мои устройства', '/cabinet', 'Мои устройства'],
    ['Пользователи', '/admin', 'Пользователи'],
    ['Альтернативные выходы', '/admin/ru-exits', 'Альтернативные выходы'],
    ['Маршрутизация', '/admin/routing', 'Маршрутизация'],
    ['Роли и доступ', '/admin/roles', 'Роли и доступ'],
    ['Способы входа', '/admin/login-methods', 'Способы входа'],
    ['Безопасность профиля', '/security', 'Безопасность профиля'],
  ]) {
    await openNavigation(page);
    await page.getByRole('link', { name: label, exact: true }).click();
    expect(new URL(page.url()).pathname).toBe(path);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(heading);
    const active = page.locator('[aria-current=page]');
    await expect(active).toHaveCount(1);
    if (path === '/security') await expect(active).toHaveAccessibleName(label);
    else await expect(active).toHaveText(label);
    await expect(active).toHaveCSS('background-color', 'rgb(185, 28, 28)');
    dimensions.push(await page.locator('main').evaluate(node => ({ width: node.getBoundingClientRect().width, left: node.getBoundingClientRect().left })));
  }
  for (const dimension of dimensions) expect(dimension).toEqual(dimensions[0]);
  await page.getByRole('link', { name: 'Безопасность профиля', exact: true }).click();
  await expect(page.locator('[aria-current=page]')).toHaveText('Безопасность профиля');
  await openNavigation(page);
  await page.locator('.admin-nav').getByRole('link', { name: 'Пользователи', exact: true }).click();
  await page.locator('.account-row').filter({ hasText: 'Александр Константинопольский' }).click();
  const editor = await page.locator('main').evaluate(node => ({ width: node.getBoundingClientRect().width, left: node.getBoundingClientRect().left }));
  expect(editor).toEqual(dimensions[0]);
  await expect(page.locator('[aria-current=page]')).toHaveText('Пользователи');
  await page.locator('.account-list > details[open]').getByRole('link', { name: 'Устройства', exact: true }).click();
  await expect(page.locator('[aria-current=page]')).toHaveText('Пользователи');
});

test('all entity lists use the same keyboard-operated disclosure', async ({ page }) => {
  await login(page);
  for (const [path, selector] of [['/admin', '.account-list > details'], ['/admin/roles', '#role-user'], ['/admin/ru-exits', '#exit-1'], ['/admin/login-methods', '#method-totp']]) {
    await page.goto(path);
    const editor = page.locator(selector).first();
    const summary = editor.locator(':scope > summary');
    await expect(editor).not.toHaveAttribute('open', '');
    await summary.focus();
    await page.keyboard.press('Enter');
    await expect(editor).toHaveAttribute('open', '');
    expect(new URL(page.url()).pathname).toBe(path);
    await expect(editor.locator('.editor-body')).toBeVisible();
    await summary.click();
    await expect(editor.locator('.editor-body')).toBeHidden();
  }
});

test('built-in global switches persist and rejected changes preserve other cards', async ({ page }) => {
  await page.request.get('/fixture/state/reset');
  await login(page);
  await page.request.get('/fixture/state/optional-mfa');
  try {
    for (const method of ['totp', 'webauthn']) {
      await page.goto('/admin/login-methods');
      const card = page.locator('#method-' + method);
      await card.locator('summary').click();
      await card.getByRole('checkbox', { name: 'Разрешить для всего сервиса' }).uncheck();
      await card.getByRole('button', { name: 'Сохранить', exact: true }).click();
      await expect(card.locator('.badge')).toHaveText('Выключен');
    }
    const password = page.locator('#method-password');
    await password.locator('summary').click();
    await password.getByRole('checkbox').uncheck();
    await password.getByRole('button', { name: 'Сохранить', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('способа входа');
    await expect(password).toHaveAttribute('open', '');
    await expect(password.locator('.badge')).toHaveText('Включён');
    await expect(page.locator('#method-totp .badge')).toHaveText('Выключен');
    await page.goto('/security');
    await expect(page.getByRole('heading', { name: 'Приложение-аутентификатор (TOTP)', exact: true })).toHaveCount(0);
    await expect(page.getByRole('heading', { name: 'Ключи и passkeys', exact: true })).toHaveCount(0);
  } finally { await page.request.get('/fixture/state/reset'); }
});


test('role permissions and profile forms are visible with consistent actions', async ({ page }) => {
  await page.request.get('/fixture/state/reset');
  await login(page);
  await page.goto('/admin/roles');
  await expect(page.locator('details[id^=role-]')).toHaveCount(3);
  const role = page.locator('#role-administrator');
  await role.locator('summary').click();
  await expect(role.getByRole('group', { name: 'Аккаунты', exact: true })).toBeVisible();
  await expect(role.getByRole('group', { name: 'Основные способы входа', exact: true })).toBeVisible();
  await expect(role.getByRole('group', { name: 'Второй фактор', exact: true })).toBeVisible();
  await expect(role.locator('details')).toHaveCount(0);
  await expect(role.getByRole('checkbox', { name: 'Обязательная 2FA', exact: true })).toBeChecked();
  await expect(role.getByRole('checkbox', { name: 'Обязательная 2FA', exact: true })).toBeDisabled();
  await page.getByRole('link', { name: 'Безопасность профиля', exact: true }).click();
  await expect(page.locator('main details')).toHaveCount(0);
  await expect(page.locator('.admin-nav a[href="/security"]')).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Подтвердить вход заново' })).toHaveCount(0);
  await expect(page.locator('.profile-link')).toHaveAttribute('aria-current', 'page');
  await expect(page.getByRole('link', { name: 'Вернуться к разделам', exact: true })).toHaveCount(0);
  await expect(page.getByText(/резервных кодов:/)).toHaveCount(0);
  await openNavigation(page);
  await page.getByRole('link', { name: 'Пользователи', exact: true }).click();
  await expect(page).toHaveURL(/\/admin$/);
});


test('disabled role methods explain their state and survive saving', async ({ page }) => {
  await page.request.get('/fixture/state/reset');
  await login(page);
  await page.request.get('/fixture/state/role-disabled-methods');
  try {
    await page.goto('/admin/roles/user/edit');
    const role = page.locator('#role-user');
    const key = role.locator('input[type=checkbox][name=secondary][value=webauthn]');
    const label = role.locator('label:has(input[name=secondary][value=webauthn])');
    await expect(key).toBeDisabled();
    await expect(key).toBeChecked();
    await expect(role.getByText('Глобально отключённые способы', { exact: false })).toHaveCount(0);
    await label.hover();
    await expect(page.getByRole('tooltip')).toHaveText('Отключено глобально');
    await page.keyboard.press('Escape');
    await expect(page.getByRole('tooltip')).toHaveCount(0);
    await expect(key).toHaveAccessibleDescription('Отключено глобально');
    await role.getByRole('button', { name: 'Сохранить', exact: true }).click();
    await expect(page).toHaveURL(/roles\/user\/edit$/);
    await expect(key).toBeDisabled();
    await expect(key).toBeChecked();
    await page.reload();
    await expect(key).toBeChecked();
  } finally { await page.request.get('/fixture/state/reset'); }
});

test('account role multiselect supports keyboard, draft and one save', async ({ page }) => {
  await login(page);
  await page.locator('.account-row').filter({ hasText: 'Мария' }).click();
  const initialCard = page.locator('.account-list > details[open]');
  const account = (await initialCard.getAttribute('id')).slice('account-'.length);
  await page.goto('/accounts/' + account + '/edit');
  const card = page.locator('.account-list > details[open]');
  const roles = card.locator('.account-roles');
  const control = roles.getByRole('button', { name: /^Роли/ });
  await control.focus();
  await page.keyboard.press('Enter');
  const administrator = roles.getByRole('checkbox', { name: 'Администратор', exact: true });
  await expect(administrator).toBeFocused();
  await page.keyboard.press('Space');
  await page.keyboard.press('Escape');
  await expect(control).toBeFocused();
  await card.getByLabel('Лимит устройств').fill('4');
  await page.request.get('/fixture/state/reauth');
  await card.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(page).toHaveURL(/\/security\/confirm$/);
  await page.getByRole('link', { name: 'Перейти ко входу' }).click();
  await page.locator('[name=identifier]').fill('admin');
  await page.locator('[name=password]').fill('visual-test-password');
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
  if (new URL(page.url()).pathname === '/security') await page.goto('/fixture/complete-login');
  await expect(page).toHaveURL(new RegExp('/accounts/' + account + '/edit\\?resume=1$'));
  await expect(control).toContainText('Администратор, Пользователь');
  await expect(card.getByLabel('Лимит устройств')).toHaveValue('4');
  await expect(card.locator(':scope > summary')).not.toContainText('Администратор');
  await card.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(card.locator(':scope > summary')).toContainText('Администратор');
  await control.click();
  await administrator.uncheck();
  await page.keyboard.press('Escape');
  await card.getByLabel('Лимит устройств').fill('3');
  await card.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(control).toHaveText('Пользователь');
});

test('OIDC browser return preserves linking session and allows later login', async ({ page }) => {
  await page.request.get('/fixture/state/reset');
  await login(page);
  await page.request.get('/fixture/state/oidc-unlinked');
  await page.goto('/security');
  await page.getByRole('button', { name: 'Привязать аккаунт', exact: true }).click();
  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByText('Аккаунт привязан', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Выйти', exact: true }).click();
  await page.getByRole('button', { name: 'Войти через OpenID Connect', exact: true }).click();
  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Настройте второй фактор');
  await page.goto('/fixture/complete-login');
  await expect(page).toHaveURL(/\/admin$/);
  await page.request.get('/fixture/state/reset');
});

test('call confirmation polls automatically and recovers without starting another call', async ({ page }) => {
  await page.request.get('/fixture/state/reset');
  await page.goto('/');
  let checks = 0;
  let retries = 0;
  page.on('request', request => { if (request.url().endsWith('/retry')) retries++; });
  await page.route('**/login/verify/*/status', route => {
    checks++;
    return route.fulfill({ status: checks === 1 ? 503 : 200, contentType: 'application/json',
      body: JSON.stringify(checks < 3 ? { state: 'pending' } : { location: '/fixture/phone-login/+79990000001' }) });
  });
  await page.goto('/fixture/confirmation/phone');
  await expect(page.getByRole('button', { name: 'Подтвердить', exact: true })).toHaveCount(0);
  await expect(page.locator('[data-call-retry]')).toBeHidden();
  await expect(page).toHaveURL(/\/cabinet$/, { timeout: 15000 });
  expect(checks).toBe(3);
  expect(retries).toBe(0);
});

test('expired call offers a new attempt without repeating a POST automatically', async ({ page }) => {
  await page.request.get('/fixture/state/reset');
  await page.goto('/');
  await page.route('**/login/verify/*/status', route => route.fulfill({ status: 410, contentType: 'application/json', body: '{}' }));
  await page.goto('/fixture/confirmation/phone');
  await expect(page.getByRole('status')).toContainText('Время подтверждения истекло');
  await expect(page.getByRole('button', { name: 'Начать заново' })).toBeVisible();
});

test('telephone fields submit international numbers and country search keeps keyboard focus', async ({ page }) => {
  await page.request.get('/fixture/login-options/phone');
  try {
    await page.goto('/');
    const input = page.getByLabel('Телефон', { exact: true });
    await expect(page.locator('.iti')).toHaveCount(1);
    await input.fill('9990000001');
    expect(await input.evaluate(node => new FormData(node.form).get('identifier'))).toBe('+79990000001');
    const country = page.locator('.iti__selected-country');
    await country.click();
    await expect(page.locator('.iti__search-input')).toBeFocused();
    await page.locator('.iti__search-input').fill('Германия');
    await expect(page.locator('.iti__country:visible')).toHaveCount(1);
    await page.keyboard.press('Enter');
    await input.fill('15123456789');
    expect(await input.evaluate(node => new FormData(node.form).get('identifier'))).toBe('+4915123456789');
    await country.click();
    await page.keyboard.press('Escape');
    await expect(country).toBeFocused();
    await page.route('**/login', route => {
      expect(new URLSearchParams(route.request().postData()).get('identifier')).toBe('+79990000001');
      return route.fulfill({ contentType: 'text/html; charset=utf-8', body: '<p>Phone accepted</p>' });
    });
    await input.fill('+79990000001');
    await input.press('Enter');
    await expect(page.getByText('Phone accepted')).toBeVisible();
    await page.unroute('**/login');
  } finally { await page.request.get('/fixture/login-options/restore'); }
  await login(page);
  for (const path of ['/accounts/new', '/fixture/phone-login/+79990000001']) {
    await page.goto(path);
    if (path.includes('phone-login')) await page.goto('/security');
    const phones = page.locator('input[type=tel]');
    expect(await phones.count()).toBeGreaterThan(0);
    for (const phone of await phones.all()) {
      await expect(phone.locator('..')).toHaveClass(/iti/);
      expect(await phone.getAttribute('autocomplete')).toBe('tel');
    }
    if (path === '/accounts/new') {
      await phones.first().fill('+4915123456789');
      await page.goto('/accounts/new?resume=1');
      expect(await page.locator('input[type=tel]').evaluate(node => new FormData(node.form).get('phone'))).toBe('+4915123456789');
      await expect(page.locator('.iti__selected-country')).toHaveAccessibleName(/Германия/);
    }
  }
});
